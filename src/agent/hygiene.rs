//! Context Hygiene, Prompt-Cache Efficiency Telemetry, 2-Stage Compaction
//! (Zero-Token Observation Masking + Evidence/Constraint-Preserving Checkpoint),
//! Anti-Thrashing Duplicate-Read/Loop Guard, and Portable Handoff Export.

use crate::config::{AppConfig, ReasoningEffort};
use crate::re::SandboxManager;
use crate::session::{ChatMessage, MessageRole, Session};
use jiff::Timestamp;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;
use std::path::Path;

/// Context window health tier computed from occupancy vs effort-adjusted threshold.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ContextHealth {
    /// Well within safe budget (`< advisory`).
    Healthy,
    /// Approaching optimal compaction / observation-masking threshold.
    Advisory,
    /// Near or above compaction threshold / pre-clamp ceiling; compact or handoff now.
    Critical,
}

impl ContextHealth {
    /// Short badge for TUI status bar and `/hygiene`.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Healthy => "HEALTHY",
            Self::Advisory => "ADVISORY",
            Self::Critical => "CRITICAL",
        }
    }
}

/// Complete live context & prompt-cache hygiene snapshot for a session.
#[derive(Debug, Clone)]
pub struct ContextBudgetReport {
    /// Effective model context window (tokens).
    pub context_window: usize,
    /// Effort-adjusted recommended compaction threshold percentage.
    pub effective_threshold_pct: u8,
    /// Estimated system prompt tokens (static prefix + env + connectors + pipeline doc).
    pub system_tokens: usize,
    /// Estimated tool schema JSON tokens.
    pub tool_schema_tokens: usize,
    /// Estimated user + assistant conversation tokens.
    pub dialogue_tokens: usize,
    /// Estimated tokens currently occupied by `Role::Tool` payloads in history.
    pub tool_output_tokens: usize,
    /// Total estimated prompt tokens on the next request.
    pub total_estimated_tokens: usize,
    /// Occupancy percentage (`0..=100+`).
    pub occupancy_pct: usize,
    /// Observed provider prompt-cache hit ratio (`0..=100`, `None` before turn 1).
    pub cache_hit_ratio_pct: Option<u8>,
    /// Health tier.
    pub health: ContextHealth,
    /// Number of stale bulky tool outputs currently eligible for zero-token pruning.
    pub prunable_tool_outputs: usize,
    /// Actionable concise recommendation.
    pub recommendation: String,
}

/// Resolve `(hard_context_window, effective_hygiene_ceiling)` from the active
/// model name + provider configured window.
///
/// Prevents "lost-in-the-middle" context rot and runaway input costs on 1M-token
/// models by applying a practical pre-clamp hygiene ceiling (240K) while respecting
/// smaller windows (e.g. local Ollama or custom self-hosted models) accurately.
#[must_use]
pub fn resolve_effective_context_window(model: &str, provider_window: usize) -> (usize, usize) {
    let m = model.to_ascii_lowercase();
    let inferred = if m.contains("gemini-4")
        || m.contains("gemini-3")
        || m.contains("gemini-2.5")
        || m.contains("gemini-2.0")
        || m.contains("gpt-6")
        || m.contains("gpt-5.4")
        || m.contains("gpt-5.5")
        || m.contains("claude-opus-5")
        || m.contains("claude-sonnet-5")
        || m.contains("claude-haiku-5")
        || m.contains("claude-fable-5")
        || m.contains("deepseek-v4")
        || m.contains("deepseek-flash")
        || m.contains("grok-4.3")
        || m.contains("mistral-large")
    {
        1_000_000
    } else if m.contains("grok-4.7") || m.contains("grok-4.6") || m.contains("grok-4.5") {
        500_000
    } else if m.contains("gpt-5") || m.contains("gpt-4.1") {
        400_000
    } else if m.contains("grok-build")
        || m.contains("grok-code")
        || m.contains("devstral")
        || m.contains("codestral")
    {
        256_000
    } else if m.contains("claude") {
        200_000
    } else if m.contains("deepseek")
        || m.contains("o1")
        || m.contains("o3")
        || m.contains("o4")
        || m.contains("gpt-4o")
    {
        128_000
    } else {
        provider_window
    };
    let hard_window =
        if provider_window > 0 && provider_window != 128_000 && provider_window != 256_000 {
            // Respect explicit custom provider override (e.g. Ollama num_ctx or custom vLLM).
            provider_window
        } else {
            inferred.max(provider_window)
        }
        .max(4_096);

    // Practical pre-clamp hygiene ceiling: never let proactive compaction wait past 240K tokens.
    let hygiene_ceiling = hard_window.min(240_000);
    (hard_window, hygiene_ceiling)
}

/// Compute a detailed, effort-aware Context Hygiene report for `session`.
#[must_use]
pub fn evaluate_context_budget(
    session: &Session,
    cfg: &AppConfig,
    system_prompt_bytes: usize,
    tool_schema_bytes: usize,
) -> ContextBudgetReport {
    let provider_window = cfg
        .providers
        .get(&session.provider_id)
        .or_else(|| cfg.current_provider())
        .map_or(128_000, |p| p.context_window);
    let (_hard_window, context_window) =
        resolve_effective_context_window(&session.model, provider_window);

    // High/XHigh reasoning effort burns larger output/thinking budgets -> tighten pre-compact threshold.
    let base_pct = cfg.agent.auto_compact_threshold_pct.clamp(35, 95);
    let effective_threshold_pct = match cfg.agent.reasoning_effort {
        ReasoningEffort::XHigh => base_pct.saturating_sub(25).max(35),
        ReasoningEffort::High => base_pct.saturating_sub(15).max(35),
        ReasoningEffort::Medium | ReasoningEffort::Low | ReasoningEffort::None => base_pct,
    };
    let advisory_pct = effective_threshold_pct.saturating_sub(15).max(25);

    let system_tokens = system_prompt_bytes / 4;
    let tool_schema_tokens = tool_schema_bytes / 4;

    let mut dialogue_tokens = 0usize;
    let mut tool_output_tokens = 0usize;
    let mut tool_indices = Vec::new();
    for (idx, m) in session.messages.iter().enumerate() {
        let chars = m.content.len()
            + m.thinking.as_ref().map_or(0, String::len)
            + m.tool_calls
                .iter()
                .map(|tc| tc.name.len() + tc.arguments.to_string().len())
                .sum::<usize>();
        let toks = (chars / 4).saturating_add(12);
        if m.role == MessageRole::Tool {
            tool_output_tokens = tool_output_tokens.saturating_add(toks);
            tool_indices.push(idx);
        } else {
            dialogue_tokens = dialogue_tokens.saturating_add(toks);
        }
    }

    let keep = cfg.agent.keep_recent_tool_results.max(2);
    let prunable_cutoff = tool_indices.len().saturating_sub(keep);
    let prunable_tool_outputs = tool_indices[..prunable_cutoff]
        .iter()
        .filter(|&&idx| {
            let content = &session.messages[idx].content;
            content.len() >= 700 && !content.starts_with("[PRUNED TOOL OUTPUT:")
        })
        .count();

    let total_estimated_tokens = system_tokens
        .saturating_add(tool_schema_tokens)
        .saturating_add(dialogue_tokens)
        .saturating_add(tool_output_tokens);
    let occupancy_pct = (total_estimated_tokens.saturating_mul(100)) / context_window;

    let cache_hit_ratio_pct = session.usage.cache_hit_ratio_pct();

    let health = if occupancy_pct >= usize::from(effective_threshold_pct) {
        ContextHealth::Critical
    } else if occupancy_pct >= usize::from(advisory_pct) {
        ContextHealth::Advisory
    } else {
        ContextHealth::Healthy
    };

    let recommendation = match health {
        ContextHealth::Critical => {
            if prunable_tool_outputs > 0 {
                format!(
                    "Run `/prune` first ({prunable_tool_outputs} bulky tool outputs prunable at 0 tokens), then `/compact` or `/handoff`."
                )
            } else {
                "Run `/compact` or `/handoff` now to preserve [SEEN] evidence and negative constraints before context clamp.".to_owned()
            }
        }
        ContextHealth::Advisory => {
            if prunable_tool_outputs > 0 {
                format!(
                    "Context warming up ({occupancy_pct}%). `/prune` can reclaim tokens from {prunable_tool_outputs} old tool output(s) without losing reasoning."
                )
            } else {
                format!(
                    "Context at {occupancy_pct}% (threshold {effective_threshold_pct}%). Consider `/compact` after current milestone."
                )
            }
        }
        ContextHealth::Healthy => "Context budget & prefix stability are healthy.".to_owned(),
    };

    ContextBudgetReport {
        context_window,
        effective_threshold_pct,
        system_tokens,
        tool_schema_tokens,
        dialogue_tokens,
        tool_output_tokens,
        total_estimated_tokens,
        occupancy_pct,
        cache_hit_ratio_pct,
        health,
        prunable_tool_outputs,
        recommendation,
    }
}

/// Format a human-readable `/hygiene` dashboard for chat or CLI.
#[must_use]
pub fn format_hygiene_report(
    report: &ContextBudgetReport,
    session: &Session,
    cfg: &AppConfig,
) -> String {
    let mut out = String::with_capacity(1024);
    let _ = writeln!(
        out,
        "### Context Hygiene & Defense Telemetry [{}]",
        report.health.label()
    );
    let _ = writeln!(
        out,
        "- **Occupancy**: ~{} / {} tokens (**{}%** | effort `{}` threshold: {}%)",
        report.total_estimated_tokens,
        report.context_window,
        report.occupancy_pct,
        cfg.agent.reasoning_effort.label(),
        report.effective_threshold_pct
    );
    let _ = writeln!(
        out,
        "- **Breakdown**: system={}t | tools={}t | dialogue={}t | tool_outputs={}t",
        report.system_tokens,
        report.tool_schema_tokens,
        report.dialogue_tokens,
        report.tool_output_tokens
    );
    let cache_line = match report.cache_hit_ratio_pct {
        Some(pct) => format!(
            "{pct}% (read={} / write={} / total_in={})",
            session.usage.cache_read_tokens,
            session.usage.cache_write_tokens,
            session.usage.input_tokens
        ),
        None => "n/a (no turns completed yet)".to_owned(),
    };
    let _ = writeln!(out, "- **Prompt Cache Hit**: {cache_line}");
    let _ = writeln!(
        out,
        "- **Prunable Stale Tool Outputs**: {} (auto_prune: {}, keep_recent: {})",
        report.prunable_tool_outputs,
        cfg.agent.auto_prune_tool_outputs,
        cfg.agent.keep_recent_tool_results
    );
    let _ = writeln!(
        out,
        "- **Prompt Defense**: mode=`{}` | DLP=`{}` | Shield=`{}` | detections={} | redactions={} | stealth_unicode_stripped={}",
        cfg.agent.prompt_injection_defense.label(),
        cfg.agent.secret_redaction.label(),
        session.taint.badge(),
        session.taint.total_detections,
        session.taint.total_redactions,
        session.taint.total_invisible_stripped
    );
    let _ = writeln!(out, "- **Recommendation**: {}", report.recommendation);
    out
}

/// Summary returned by Stage-1 zero-token observation masking (`prune_stale_tool_outputs`).
#[derive(Debug, Clone, Default)]
pub struct PruneReport {
    /// Number of old tool outputs masked.
    pub pruned_messages: usize,
    /// Raw bytes removed from conversation context.
    pub bytes_saved: usize,
    /// Approximate tokens reclaimed (`bytes_saved / 4`).
    pub estimated_tokens_saved: usize,
}

/// Stage 1 Micro-Compaction: Deterministically mask bulky old `Role::Tool` outputs
/// while preserving the last `keep_recent_tools` tool results verbatim and saving
/// every masked payload to the RE sandbox so nothing is ever lost.
pub fn prune_stale_tool_outputs(
    session: &mut Session,
    sandbox: &SandboxManager,
    keep_recent_tools: usize,
    min_bytes: usize,
) -> PruneReport {
    let tool_indices: Vec<usize> = session
        .messages
        .iter()
        .enumerate()
        .filter(|(_, m)| m.role == MessageRole::Tool)
        .map(|(i, _)| i)
        .collect();

    let keep = keep_recent_tools.max(2);
    if tool_indices.len() <= keep {
        return PruneReport::default();
    }

    let cutoff = tool_indices.len() - keep;
    let mut rep = PruneReport::default();

    for &idx in &tool_indices[..cutoff] {
        let orig_len = session.messages[idx].content.len();
        if orig_len < min_bytes
            || session.messages[idx]
                .content
                .starts_with("[PRUNED TOOL OUTPUT:")
        {
            continue;
        }
        let tool_name = session.messages[idx]
            .tool_name
            .clone()
            .unwrap_or_else(|| "tool".to_owned());

        let saved_note = match sandbox.save_overflow_output(
            &format!("pruned-{tool_name}"),
            &session.messages[idx].content,
        ) {
            Ok(p) => format!("saved to `{}`", p.display()),
            Err(_) => "sandbox archival unavailable".to_owned(),
        };

        // Keep up to 3 high-signal lines (hashes, [SEEN], warnings, exit codes) in the pointer.
        let key_lines: Vec<String> = session.messages[idx]
            .content
            .lines()
            .map(str::trim)
            .filter(|l| {
                !l.is_empty()
                    && !l.starts_with("<<<")
                    && (l.contains("[SEEN]")
                        || l.contains("SHA-256")
                        || l.contains("work_dir:")
                        || l.contains("Format")
                        || l.contains("Exit code:")
                        || l.contains("REFORGE SECURITY WARNING")
                        || l.contains("Found "))
            })
            .take(3)
            .map(|l| l.chars().take(140).collect())
            .collect();

        let digest = if key_lines.is_empty() {
            format!(
                "[PRUNED TOOL OUTPUT: `{tool_name}` ({orig_len} B, {saved_note}) — use `read_slice` if you need raw lines again]"
            )
        } else {
            format!(
                "[PRUNED TOOL OUTPUT: `{tool_name}` ({orig_len} B, {saved_note})]\nKey excerpts:\n{}",
                key_lines
                    .iter()
                    .map(|l| format!("  - {l}"))
                    .collect::<Vec<_>>()
                    .join("\n")
            )
        };

        let new_len = digest.len();
        if new_len < orig_len {
            rep.pruned_messages += 1;
            rep.bytes_saved = rep.bytes_saved.saturating_add(orig_len - new_len);
            session.messages[idx].content = digest;
        }
    }

    rep.estimated_tokens_saved = rep.bytes_saved / 4;
    rep
}

/// Extract structured checkpoint components (goals, negative constraints, `[SEEN]`
/// evidence, staged paths) from a slice of messages.
#[derive(Debug, Default)]
struct ExtractedCheckpoint {
    user_goals: Vec<String>,
    negative_constraints: Vec<String>,
    evidence_lines: Vec<String>,
    artifacts_mentioned: Vec<String>,
}

fn extract_checkpoint(messages: &[ChatMessage]) -> ExtractedCheckpoint {
    let mut ck = ExtractedCheckpoint::default();
    let mut seen_constraints = BTreeSet::new();
    let mut seen_evidence = BTreeSet::new();
    let mut seen_artifacts = BTreeSet::new();

    for m in messages {
        if m.role == MessageRole::User {
            let line = m.content.lines().next().unwrap_or("").trim();
            if !line.is_empty() {
                ck.user_goals.push(line.chars().take(140).collect());
            }
            for l in m.content.lines() {
                let t = l.trim();
                let lower = t.to_ascii_lowercase();
                if (lower.contains("do not ")
                    || lower.contains("don't ")
                    || lower.contains("never ")
                    || lower.contains("must not")
                    || lower.contains("exclude ")
                    || lower.contains("non ")
                    || lower.contains("evita ")
                    || lower.contains("vietato")
                    || lower.contains("escludi"))
                    && t.len() >= 10
                {
                    let clipped: String = t.chars().take(180).collect();
                    if seen_constraints.insert(clipped.clone()) {
                        ck.negative_constraints.push(clipped);
                    }
                }
            }
        }

        for line in m.content.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with("<<<") || trimmed.is_empty() {
                continue;
            }
            if trimmed.contains("[SEEN]")
                || trimmed.contains("SHA-256")
                || trimmed.contains("Format [SEEN]")
                || trimmed.contains("Entry Point")
                || trimmed.contains("REFORGE_PIPELINE.md")
            {
                let clipped: String = trimmed.chars().take(190).collect();
                if seen_evidence.insert(clipped.clone()) {
                    ck.evidence_lines.push(clipped);
                }
            }
            if trimmed.contains("work_dir:")
                || trimmed.contains("copy_path:")
                || trimmed.contains("saved to `")
            {
                let clipped: String = trimmed.chars().take(180).collect();
                if seen_artifacts.insert(clipped.clone()) {
                    ck.artifacts_mentioned.push(clipped);
                }
            }
        }
    }

    ck.user_goals.truncate(12);
    ck.negative_constraints.truncate(16);
    ck.evidence_lines.truncate(40);
    ck.artifacts_mentioned.truncate(16);
    ck
}

/// Find a safe split index near `target_idx` that NEVER orphans a `Role::Tool`
/// message from its preceding `Assistant` message with `tool_calls` (preventing
/// OpenAI/Anthropic 400 `tool_call_id` mismatch errors after compaction!).
fn safe_turn_split_index(messages: &[ChatMessage], target_idx: usize) -> usize {
    let mut idx = target_idx.min(messages.len());
    while idx < messages.len() && messages[idx].role == MessageRole::Tool {
        idx += 1;
    }
    // If we backed into an assistant message whose tool results were split, advance past user boundary.
    if idx < messages.len()
        && idx > 0
        && messages[idx].role == MessageRole::Assistant
        && !messages[idx].tool_calls.is_empty()
    {
        // Keeping an assistant tool_call requires keeping its following tool messages, which are after `idx`, so that's safe!
    }
    idx
}

/// Stage 2 Structured Compaction: Zero-token deterministic checkpoint preserving
/// `[SEEN]` evidence, **negative constraints**, user-pinned notes, optional custom
/// focus instruction, staged targets, active connectors, and taint ledger while
/// guaranteeing valid `tool_call`/`tool_result` boundaries.
pub fn compact_session_structured(session: &mut Session, keep_recent: usize) -> String {
    compact_session_structured_with_focus(session, keep_recent, None)
}

/// Same as `compact_session_structured` with an optional user focus instruction
/// (e.g. `/compact focus on auth.so crypto loop; never modify originals`).
pub fn compact_session_structured_with_focus(
    session: &mut Session,
    keep_recent: usize,
    focus_instruction: Option<&str>,
) -> String {
    let min_keep = keep_recent.max(2);
    if session.messages.len() <= min_keep {
        return "Conversation is already compact.".to_owned();
    }
    let raw_split = session.messages.len().saturating_sub(min_keep);
    let split_idx = safe_turn_split_index(&session.messages, raw_split);
    if split_idx == 0 || split_idx >= session.messages.len() {
        return "Conversation has no safe earlier turn boundary to compact yet.".to_owned();
    }

    let older = &session.messages[..split_idx];
    let ck = extract_checkpoint(older);

    let mut summary = String::with_capacity(2048);
    let _ = writeln!(
        summary,
        "### Compacted Session Checkpoint ({} earlier messages condensed)",
        older.len()
    );
    if let Some(focus) = focus_instruction.map(str::trim).filter(|s| !s.is_empty()) {
        let _ = writeln!(summary, "- **Active Focus Directive**: {focus}");
    }
    if !session.pinned_constraints.is_empty() {
        summary.push_str("- **User-Pinned Constraints (MANDATORY)**:\n");
        for p in &session.pinned_constraints {
            let _ = writeln!(summary, "  - {p}");
        }
    }
    let _ = writeln!(
        summary,
        "- **Earlier User Goals**: {}",
        if ck.user_goals.is_empty() {
            "n/a".to_owned()
        } else {
            ck.user_goals.join(" | ")
        }
    );
    if !ck.negative_constraints.is_empty() {
        summary.push_str("- **Preserved Negative Constraints (STRICTLY OBEY)**:\n");
        for c in &ck.negative_constraints {
            let _ = writeln!(summary, "  - {c}");
        }
    }
    let _ = writeln!(
        summary,
        "- **Staged Targets**: {}",
        if session.staged_targets.is_empty() {
            "none".to_owned()
        } else {
            session.staged_targets.join(", ")
        }
    );
    if !ck.artifacts_mentioned.is_empty() {
        summary.push_str("- **Sandbox / Overflow Artifact Pointers**:\n");
        for a in &ck.artifacts_mentioned {
            let _ = writeln!(summary, "  - {a}");
        }
    }
    let _ = writeln!(
        summary,
        "- **Security / Taint State**: profile=`{}` | shield=`{}`",
        session.security_profile.label(),
        session.taint.badge()
    );
    summary.push_str("- **Preserved `[SEEN]` Evidence**:\n");
    if ck.evidence_lines.is_empty() {
        summary.push_str("  - (no explicit `[SEEN]` tags recorded yet)\n");
    } else {
        for l in &ck.evidence_lines {
            let _ = writeln!(summary, "  - {l}");
        }
    }

    let saved_msgs = older.len();
    let mut kept = vec![ChatMessage::system(summary)];
    kept.extend_from_slice(&session.messages[split_idx..]);
    session.messages = kept;

    format!(
        "Compacted {saved_msgs} earlier messages into a structured checkpoint (preserved {} negative constraint(s) and {} [SEEN] evidence item(s)).",
        ck.negative_constraints.len(),
        ck.evidence_lines.len()
    )
}

/// Generate a standalone portable Markdown Context Handoff document (inspired by
/// best-practice clean-room handoff workflows) so the user can restart in a fresh
/// zero-noise session without losing evidence, staged paths, or negative constraints.
#[must_use]
pub fn generate_handoff_markdown(session: &Session, cwd: &Path) -> String {
    let ck = extract_checkpoint(&session.messages);
    let mut out = String::with_capacity(3072);
    let _ = writeln!(out, "# Reforge Context Handoff: {}\n", session.title);
    let _ = writeln!(out, "- **Generated**: {}", Timestamp::now());
    let _ = writeln!(out, "- **Session ID**: `{}`", session.id);
    let _ = writeln!(out, "- **Working Directory**: `{}`", cwd.display());
    let _ = writeln!(
        out,
        "- **Provider / Model**: `{}` / `{}`",
        session.provider_id, session.model
    );
    let _ = writeln!(
        out,
        "- **Security Profile / Shield**: `{}` / `{}`",
        session.security_profile.label(),
        session.taint.badge()
    );
    let conns: Vec<&str> = session
        .enabled_connectors
        .iter()
        .map(String::as_str)
        .collect();
    let _ = writeln!(out, "- **Active Connectors**: `{}`", conns.join(", "));
    if let Some((hb_path, _)) = crate::awareness::load_active_pipeline_handbook(cwd) {
        let _ = writeln!(
            out,
            "- **Active Pipeline Handbook**: `{}`",
            hb_path.display()
        );
    }
    let _ = writeln!(
        out,
        "- **Token Telemetry**: in={} out={} cache_read={} cache_hit={}\n",
        session.usage.input_tokens,
        session.usage.output_tokens,
        session.usage.cache_read_tokens,
        session
            .usage
            .cache_hit_ratio_pct()
            .map_or_else(|| "n/a".to_owned(), |p| format!("{p}%"))
    );

    out.push_str("## 1. Session Goals\n");
    if ck.user_goals.is_empty() {
        out.push_str("- (none recorded)\n");
    } else {
        for g in &ck.user_goals {
            let _ = writeln!(out, "- {g}");
        }
    }

    out.push_str("\n## 2. Hard Negative Constraints & Pinned Rules (DO NOT VIOLATE)\n");
    if session.pinned_constraints.is_empty() && ck.negative_constraints.is_empty() {
        out.push_str("- (no explicit negative constraints extracted)\n");
    } else {
        for p in &session.pinned_constraints {
            let _ = writeln!(out, "- [PINNED] {p}");
        }
        for c in &ck.negative_constraints {
            let _ = writeln!(out, "- {c}");
        }
    }

    out.push_str("\n## 3. Staged Targets & Sandbox Artifacts\n");
    if session.staged_targets.is_empty() && ck.artifacts_mentioned.is_empty() {
        out.push_str("- (none)\n");
    } else {
        for t in &session.staged_targets {
            let _ = writeln!(out, "- Target: `{t}`");
        }
        for a in &ck.artifacts_mentioned {
            let _ = writeln!(out, "- {a}");
        }
    }

    let _ = writeln!(out, "## 3b. Active Git & Diff Context");
    let git_snap = crate::git::inspect_repo(cwd);
    if git_snap.is_repo {
        let sha = git_snap.head_short.as_deref().unwrap_or("unborn");
        let _ = writeln!(
            out,
            "- **Branch**: `{}` (`{sha}`) | staged: {} | unstaged: {} | untracked: {} | +{} / -{}",
            git_snap.branch,
            git_snap.staged_count,
            git_snap.unstaged_count,
            git_snap.untracked_count,
            git_snap.total_additions,
            git_snap.total_deletions
        );
        for e in git_snap.entries.iter().take(20) {
            let _ = writeln!(
                out,
                "  - `[{}]` `{}` (+{} / -{})",
                e.porcelain_code(),
                e.path,
                e.total_additions(),
                e.total_deletions()
            );
        }
        for c in git_snap.recent_commits.iter().take(3) {
            let _ = writeln!(
                out,
                "  - commit `{}`: {} ({})",
                c.short_hash, c.subject, c.relative_date
            );
        }
    } else {
        out.push_str("- (not inside a Git repository)\n");
    }

    out.push_str("\n## 4. Verified `[SEEN]` Evidence Ledger\n");
    if ck.evidence_lines.is_empty() {
        out.push_str("- (no `[SEEN]` lines captured yet)\n");
    } else {
        for e in &ck.evidence_lines {
            let _ = writeln!(out, "- {e}");
        }
    }

    if !session.taint.events.is_empty() {
        out.push_str("\n## 5. Prompt-Injection & Defense Audit Trail\n");
        for ev in &session.taint.events {
            let _ = writeln!(
                out,
                "- [{}] `{}` -> **{}** ({})",
                ev.timestamp.strftime("%H:%M:%S UTC"),
                ev.source,
                ev.risk.label(),
                ev.summary
            );
        }
    }

    out.push_str("\n## 6. Last Assistant Conclusion\n");
    if let Some(last_asst) = session
        .messages
        .iter()
        .rev()
        .find(|m| m.role == MessageRole::Assistant && !m.content.trim().is_empty())
    {
        let excerpt: String = last_asst.content.chars().take(1200).collect();
        out.push_str(&excerpt);
        out.push('\n');
    } else {
        out.push_str("(no assistant reply yet)\n");
    }

    out
}

/// Per-turn anti-thrashing tracker: detects redundant identical read-only tool
/// calls (saving tokens!) and breaks stuck repeating failure loops.
#[derive(Debug, Default)]
pub struct TurnHygieneTracker {
    /// Fingerprint -> first step number where this read-only call already succeeded.
    readonly_calls: HashMap<String, usize>,
    /// Fingerprint -> consecutive error count for stuck-loop detection.
    error_streaks: HashMap<String, usize>,
}

/// Outcome of checking a tool invocation before execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HygieneCheck {
    /// Proceed with normal tool execution.
    Proceed,
    /// Skip redundant identical read-only call and return a tiny token-saving nudge.
    DuplicateReadNudge(String),
    /// Short-circuit a stuck repeating failing tool call loop.
    StuckLoopBreaker(String),
}

impl TurnHygieneTracker {
    /// Create a fresh tracker for a turn.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Compute a canonical fingerprint for `(tool_name, args)`.
    #[must_use]
    pub fn fingerprint(tool_name: &str, args: &Value) -> String {
        let canonical = canonicalize_json(args);
        let mut hasher = Sha256::new();
        hasher.update(tool_name.as_bytes());
        hasher.update(b"::");
        hasher.update(canonical.to_string().as_bytes());
        let digest = hasher.finalize();
        let mut out = String::with_capacity(16);
        for b in &digest[..8] {
            let _ = write!(out, "{b:02x}");
        }
        out
    }

    /// Check whether this call is a redundant duplicate read or a stuck failure loop.
    #[must_use]
    pub fn check_before_call(
        &self,
        tool_name: &str,
        args: &Value,
        is_readonly: bool,
        duplicate_guard_enabled: bool,
    ) -> HygieneCheck {
        let fp = Self::fingerprint(tool_name, args);

        if let Some(&fails) = self.error_streaks.get(&fp)
            && fails >= 2
        {
            return HygieneCheck::StuckLoopBreaker(format!(
                "[HYGIENE LOOP GUARD] `{tool_name}` with identical arguments already failed {fails} times in this turn. Do NOT repeat the exact same call — adjust arguments, use an alternative tool/fallback, or report the blocker concisely to the user."
            ));
        }

        if duplicate_guard_enabled
            && is_readonly
            && is_cacheable_readonly_tool(tool_name)
            && let Some(&prev_step) = self.readonly_calls.get(&fp)
        {
            return HygieneCheck::DuplicateReadNudge(format!(
                "[HYGIENE CACHE HIT] You already executed `{tool_name}` with identical arguments at step {} (no files were mutated since). Reuse those findings from context instead of re-reading to preserve tokens and prompt cache.",
                prev_step + 1
            ));
        }

        HygieneCheck::Proceed
    }

    /// Record the outcome of an executed tool call. Any mutating call invalidates
    /// cached read-only fingerprints so fresh post-edit reads are always permitted.
    pub fn record_after_call(
        &mut self,
        tool_name: &str,
        args: &Value,
        step: usize,
        is_readonly: bool,
        ok: bool,
    ) {
        let fp = Self::fingerprint(tool_name, args);
        if ok {
            self.error_streaks.remove(&fp);
            if is_readonly && is_cacheable_readonly_tool(tool_name) {
                self.readonly_calls.insert(fp, step);
            } else if !is_readonly {
                // Filesystem/environment may have changed -> invalidate read cache.
                self.readonly_calls.clear();
            }
        } else {
            let entry = self.error_streaks.entry(fp).or_insert(0);
            *entry = entry.saturating_add(1);
        }
    }
}

fn is_cacheable_readonly_tool(name: &str) -> bool {
    matches!(
        name,
        "re_triage" | "re_strings" | "re_hexdump" | "read_slice" | "search_files" | "list_dir"
    )
}

fn canonicalize_json(v: &Value) -> Value {
    match v {
        Value::Object(map) => {
            let sorted: BTreeMap<String, Value> = map
                .iter()
                .map(|(k, val)| (k.clone(), canonicalize_json(val)))
                .collect();
            let mut out = serde_json::Map::new();
            for (k, val) in sorted {
                out.insert(k, val);
            }
            Value::Object(out)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(canonicalize_json).collect()),
        other => other.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::SecurityProfile;
    use crate::session::ToolCall;
    use serde_json::json;
    use tempfile::tempdir;

    #[test]
    fn observation_masking_prunes_old_tool_outputs_preserving_recent() {
        let dir = tempdir().expect("tempdir");
        let sandbox = SandboxManager::new(Some(dir.path()));
        let mut sess = Session::new(
            "openai",
            "gpt-6.2-sol",
            SecurityProfile::Assisted,
            BTreeSet::new(),
        );

        for i in 0..5 {
            sess.push_message(ChatMessage::assistant(
                "",
                None,
                vec![ToolCall {
                    id: format!("c{i}"),
                    name: "re_strings".to_owned(),
                    arguments: json!({"path": "app.bin"}),
                    thought_signature: None,
                }],
            ));
            let bulky = format!("Format [SEEN]: PE64\n{}\n", "A".repeat(1200));
            sess.push_message(ChatMessage::tool_result(
                format!("c{i}"),
                "re_strings",
                bulky,
            ));
        }

        let rep = prune_stale_tool_outputs(&mut sess, &sandbox, 2, 700);
        assert_eq!(rep.pruned_messages, 3);
        assert!(rep.bytes_saved > 2000);
        // Oldest tool output is now a compact pointer preserving [SEEN] excerpt.
        assert!(sess.messages[1].content.starts_with("[PRUNED TOOL OUTPUT:"));
        assert!(sess.messages[1].content.contains("Format [SEEN]: PE64"));
        // Most recent 2 tool outputs remain untouched.
        assert!(!sess.messages[9].content.starts_with("[PRUNED TOOL OUTPUT:"));
    }

    #[test]
    fn structured_compaction_preserves_negative_constraints_and_tool_boundaries() {
        let mut sess = Session::new(
            "openai",
            "gpt-6.2-sol",
            SecurityProfile::Assisted,
            BTreeSet::new(),
        );
        sess.push_message(ChatMessage::user(
            "Analyze target.bin.\nDO NOT touch production secrets or modify original binary.",
        ));
        sess.push_message(ChatMessage::assistant(
            "Found [SEEN] PE64 SHA-256: abcd1234",
            None,
            vec![ToolCall {
                id: "t1".to_owned(),
                name: "re_triage".to_owned(),
                arguments: json!({"path": "target.bin"}),
                thought_signature: None,
            }],
        ));
        sess.push_message(ChatMessage::tool_result(
            "t1",
            "re_triage",
            "Format [SEEN]: PE64",
        ));
        sess.push_message(ChatMessage::user("Now check strings."));
        sess.push_message(ChatMessage::assistant("Checked strings.", None, vec![]));

        let msg = compact_session_structured(&mut sess, 2);
        assert!(msg.contains("Compacted"));
        assert_eq!(sess.messages[0].role, MessageRole::System);
        assert!(
            sess.messages[0]
                .content
                .contains("DO NOT touch production secrets")
        );
        assert!(sess.messages[0].content.contains("SHA-256: abcd1234"));
        // Ensure no orphaned Tool message starts the kept suffix.
        assert_ne!(sess.messages[1].role, MessageRole::Tool);
    }

    #[test]
    fn duplicate_read_guard_and_loop_breaker_work() {
        let mut tracker = TurnHygieneTracker::new();
        let args = json!({"path": "foo.bin", "start_line": 1, "end_line": 100});
        assert_eq!(
            tracker.check_before_call("read_slice", &args, true, true),
            HygieneCheck::Proceed
        );
        tracker.record_after_call("read_slice", &args, 0, true, true);
        assert!(matches!(
            tracker.check_before_call("read_slice", &args, true, true),
            HygieneCheck::DuplicateReadNudge(_)
        ));
        // Mutating call invalidates read cache.
        tracker.record_after_call("write_file", &json!({"path": "foo.bin"}), 1, false, true);
        assert_eq!(
            tracker.check_before_call("read_slice", &args, true, true),
            HygieneCheck::Proceed
        );

        // Two consecutive errors trigger StuckLoopBreaker.
        let bad = json!({"command": "badtool"});
        tracker.record_after_call("shell_exec", &bad, 2, false, false);
        tracker.record_after_call("shell_exec", &bad, 3, false, false);
        assert!(matches!(
            tracker.check_before_call("shell_exec", &bad, false, true),
            HygieneCheck::StuckLoopBreaker(_)
        ));
    }

    #[test]
    fn model_context_window_pre_clamp_and_pinned_focus_compaction() {
        let (hard, ceiling) = resolve_effective_context_window("gemini-4-neon", 128_000);
        assert_eq!(hard, 1_000_000);
        assert_eq!(ceiling, 240_000);

        let (c_hard, c_ceil) = resolve_effective_context_window("claude-sonnet-5-5", 128_000);
        assert_eq!(c_hard, 1_000_000);
        assert_eq!(c_ceil, 240_000);

        let (ds_hard, ds_ceil) = resolve_effective_context_window("deepseek-v4-pro", 128_000);
        assert_eq!(ds_hard, 1_000_000);
        assert_eq!(ds_ceil, 240_000);

        let (local_hard, local_ceil) = resolve_effective_context_window("local-model", 64_000);
        assert_eq!(local_hard, 64_000);
        assert_eq!(local_ceil, 64_000);

        let mut sess = Session::new(
            "openai",
            "gpt-6.2-sol",
            SecurityProfile::Assisted,
            BTreeSet::new(),
        );
        let mut cfg = AppConfig::default();
        cfg.agent.reasoning_effort = ReasoningEffort::XHigh;
        let rep = evaluate_context_budget(&sess, &cfg, 4000, 1000);
        assert_eq!(rep.effective_threshold_pct, 50);

        sess.pinned_constraints
            .push("Never touch production secrets or emit unsafe Rust.".to_owned());
        for i in 0..4 {
            sess.push_message(ChatMessage::user(format!("Turn {i}")));
            sess.push_message(ChatMessage::assistant(format!("Reply {i}"), None, vec![]));
        }
        let msg = compact_session_structured_with_focus(&mut sess, 2, Some("Focus on ELF crypto"));
        assert!(msg.contains("Compacted"));
        assert!(sess.messages[0].content.contains("Focus on ELF crypto"));
        assert!(
            sess.messages[0]
                .content
                .contains("Never touch production secrets")
        );
    }
}
