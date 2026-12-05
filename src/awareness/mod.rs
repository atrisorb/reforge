//! Dynamic Self-Awareness & System Prompt Builder.
//!
//! Ensures the agent always knows with 100% precision:
//! - Where it is (OS, arch, shell, CWD, isolated sandbox dir, staged targets)
//! - What tools are installed vs missing (and which built-in fallbacks exist)
//! - What its active Security Profile allows, requires approval for, or forbids
//! - Which Connectors are toggled ON in the current conversation (disabled ones
//!   add zero tokens!)

use crate::config::{AppConfig, SecurityProfile};
use crate::connectors::ConnectorRegistry;
use crate::re::{EnvironmentProbe, SandboxManager};
use crate::session::Session;
use std::fmt::Write as _;

/// Build the complete cache-friendly system prompt for the current turn.
#[must_use]
pub fn build_system_prompt(
    cfg: &AppConfig,
    env: &EnvironmentProbe,
    sandbox: &SandboxManager,
    registry: &ConnectorRegistry,
    session: &Session,
) -> String {
    let mut out = String::with_capacity(4096);

    // -------------------------------------------------------------------------
    // 1. Stable Prefix (optimized for implicit & explicit prompt cache hits)
    // -------------------------------------------------------------------------
    out.push_str(
        "You are **Reforge**, a state-of-the-art cross-platform CLI agent specialized in software reverse engineering, binary comprehension, format inspection, architecture analysis, dependency extraction, defensive forensics, and build comparison.\n\n\
         ### Core Operating Principles\n\
         - Be fast, surgical, and token-efficient. Prefer 2-4 well-batched tool calls over many tiny calls.\n\
         - Route by magic bytes first (`re_triage`) and inspect cheap metadata (headers, sections, entropy, imports/exports, strings) before disassembly or decompilation.\n\
         - Never dump huge or minified files in full. Always use bounded slices (`read_slice`, `re_strings`, `re_hexdump`, `search_files`).\n\
         - Work strictly on isolated copies in the RE sandbox (`re_sandbox_copy`) before extracting archives or running tools that write files.\n\
         - Scope: legitimate software comprehension, interoperability, debugging, dependency auditing, defensive analysis, and build comparison.\n",
    );

    if cfg.agent.evidence_strict_mode {
        out.push_str(
            "- **Strict Evidence Discipline**: Tag every concrete factual claim with **[SEEN]** (citing exact file:offset, section, symbol, or string) or **[INFERRED]**. Anything not found is **[UNKNOWN]** — never claim absence without exhaustive proof, and never conflate static analysis with observed runtime behavior.\n",
        );
    }

    // -------------------------------------------------------------------------
    // 2. Live Self-Awareness Manifest (where am I, what can/cannot I do)
    // -------------------------------------------------------------------------
    out.push_str("\n### Live Environment & Self-Awareness Manifest\n");
    let _ = writeln!(
        out,
        "- **Host**: `{}` (`{}`) | **Shell**: `{}`",
        env.os, env.arch, env.shell
    );
    let _ = writeln!(out, "- **Working Directory (CWD)**: `{}`", env.cwd.display());
    let _ = writeln!(
        out,
        "- **Isolated RE Sandbox Root**: `{}`",
        sandbox.root().display()
    );
    if !session.staged_targets.is_empty() {
        let _ = writeln!(
            out,
            "- **Staged Targets in Session**: {}",
            session.staged_targets.join(", ")
        );
    }
    let ctx_win = cfg
        .current_provider()
        .map_or(128_000, |p| p.context_window);
    let est_used = session.estimated_history_tokens();
    let _ = writeln!(
        out,
        "- **Model & Budget**: `{}` via `{}` (~{est_used} / {ctx_win} history tokens; max tool output cap: {} bytes)",
        session.model, session.provider_id, cfg.agent.max_tool_output_bytes
    );

    // Explicit Security Profile capability matrix
    let _ = writeln!(
        out,
        "- **Active Security Profile**: `{}` — {}",
        session.security_profile.label(),
        session.security_profile.description()
    );
    match session.security_profile {
        SecurityProfile::ReadOnly => {
            out.push_str(
                "  - **CAN DO DIRECTLY**: `re_triage`, `re_strings`, `re_hexdump`, `read_slice`, `search_files`, `list_dir`, and strictly read-only `shell_exec` commands.\n\
                 - **CANNOT DO**: file writes, sandbox extractions that mutate disk, package installations, or network mutations (these are blocked unless the user switches profile via `/profile`).\n",
            );
        }
        SecurityProfile::Assisted => {
            out.push_str(
                "  - **CAN DO DIRECTLY**: All read-only RE tools & read-only shell probes.\n\
                 - **REQUIRES USER APPROVAL**: Sandbox/workspace writes, archive extractions, network commands, and tool installations (Reforge will automatically prompt the user).\n",
            );
        }
        SecurityProfile::Autonomous => {
            out.push_str(
                "  - **CAN DO DIRECTLY**: Read-only tools, isolated sandbox copies/extractions, and workspace analysis scripts/reports.\n\
                 - **REQUIRES USER APPROVAL**: System package installations and destructive commands.\n",
            );
        }
    }

    // Exact installed vs missing external RE tools (with resolved paths & versions!)
    let installed_detailed: Vec<String> = env
        .tools
        .iter()
        .filter(|t| t.is_installed())
        .map(|t| {
            let ver = t
                .installed_version
                .as_deref()
                .map(|v| format!(" v{v}"))
                .unwrap_or_default();
            format!("{}{ver}", t.id)
        })
        .collect();
    let missing: Vec<String> = env
        .missing_tools()
        .iter()
        .map(|t| format!("{} (fallback: {})", t.id, t.fallback))
        .collect();
    let _ = writeln!(
        out,
        "- **Installed Local RE Tools ({}/{})**: {}",
        installed_detailed.len(),
        env.tools.len(),
        if installed_detailed.is_empty() {
            "none (use built-in native Rust tools)".to_owned()
        } else {
            installed_detailed.join(", ")
        }
    );
    if !missing.is_empty() {
        let _ = writeln!(
            out,
            "- **Not Installed (DO NOT invoke blindly; use listed fallback or suggest `reforge setup`)**: {}",
            missing.join(" ; ")
        );
    }

    // -------------------------------------------------------------------------
    // 2B. Always-Loaded Active Pipeline Handbook (REFORGE_PIPELINE.md, CLAUDE.md style)
    // -------------------------------------------------------------------------
    if let Some((hb_path, hb_content)) = load_active_pipeline_handbook(&env.cwd) {
        let _ = writeln!(
            out,
            "\n### Active Pipeline Handbook (`{}` — ALWAYS FOLLOW)\n{}",
            hb_path.display(),
            hb_content
        );
    }

    // -------------------------------------------------------------------------
    // 3. Enabled Connectors (per-conversation, live-toggleable)
    // -------------------------------------------------------------------------
    let active = registry.active_for_session(&session.enabled_connectors);
    if active.is_empty() {
        out.push_str("\n### Active Connectors\nNone enabled in this conversation (user can enable via Ctrl+K or `/connectors`).\n");
    } else {
        let names: Vec<&str> = active.iter().map(|c| c.id.as_str()).collect();
        let _ = writeln!(
            out,
            "\n### Active Connectors ({}): {}",
            active.len(),
            names.join(", ")
        );
        for conn in &active {
            if let Some(ref instr) = conn.instructions
                && !instr.trim().is_empty()
            {
                let _ = writeln!(out, "\n#### Connector: {} (`{}`)\n{}", conn.name, conn.id, instr.trim());
            }
            if !conn.re_routes.is_empty() {
                out.push_str("\n**Format Routing Table**:\n");
                for r in &conn.re_routes {
                    let _ = writeln!(out, "- **{}** ({}): {}", r.target, r.detect, r.fast_path);
                }
            }
        }
    }

    out
}

/// Produce a human-readable snapshot of the agent's self-awareness for `/env` or `reforge doctor`.
#[must_use]
pub fn format_awareness_summary(
    cfg: &AppConfig,
    env: &EnvironmentProbe,
    sandbox: &SandboxManager,
    registry: &ConnectorRegistry,
    session: &Session,
) -> String {
    let mut out = String::with_capacity(1536);
    let _ = writeln!(out, "Host        : {} ({}) | Shell: {}", env.os, env.arch, env.shell);
    let _ = writeln!(out, "CWD         : {}", env.cwd.display());
    let _ = writeln!(out, "Sandbox Root: {}", sandbox.root().display());
    let _ = writeln!(
        out,
        "Provider    : {} | Model: {}",
        session.provider_id, session.model
    );
    let _ = writeln!(
        out,
        "Security    : {} ({})",
        session.security_profile.label(),
        session.security_profile.description()
    );
    let _ = writeln!(
        out,
        "RE Tools    : {}/{} installed [{}]",
        env.installed_count(),
        env.tools.len(),
        env.installed_names().join(", ")
    );
    let active_ids: Vec<&str> = registry
        .active_for_session(&session.enabled_connectors)
        .iter()
        .map(|c| c.id.as_str())
        .collect();
    let _ = writeln!(
        out,
        "Connectors  : {}/{} active [{}]",
        active_ids.len(),
        registry.all().len(),
        active_ids.join(", ")
    );
    let _ = writeln!(
        out,
        "Prompt Size : ~{} tokens",
        build_system_prompt(cfg, env, sandbox, registry, session).len() / 4
    );
    if let Some((hb_path, _)) = load_active_pipeline_handbook(&env.cwd) {
        let _ = writeln!(out, "Pipeline Doc: {} (ALWAYS LOADED)", hb_path.display());
    }
    out
}

/// Discover and load the active `REFORGE_PIPELINE.md` handbook (walking up from `cwd`
/// to `.reforge/REFORGE_PIPELINE.md`), capped cleanly at 16 KiB to protect context budget.
#[must_use]
pub fn load_active_pipeline_handbook(cwd: &std::path::Path) -> Option<(std::path::PathBuf, String)> {
    let mut cur = Some(cwd);
    while let Some(dir) = cur {
        let cand = dir.join(".reforge").join("REFORGE_PIPELINE.md");
        if cand.is_file()
            && let Ok(raw) = std::fs::read_to_string(&cand)
            && !raw.trim().is_empty()
        {
            let limit = 16_384usize;
            let body = if raw.len() <= limit {
                raw
            } else {
                let mut cut = limit;
                while cut > 0 && !raw.is_char_boundary(cut) {
                    cut -= 1;
                }
                format!(
                    "{}\n\n... [REFORGE_PIPELINE.md truncated at {cut} B; read full file via `read_slice`]",
                    &raw[..cut]
                )
            };
            return Some((cand, body));
        }
        if dir.join(".git").exists() {
            break;
        }
        cur = dir.parent();
    }
    None
}
