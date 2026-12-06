//! Streaming agentic orchestrator with:
//! - Two-tier cache-stable system prompts + zero-invalidation `<reforge_env_delta>`
//! - Capability-aware tool filtering & deterministic schema sorting
//! - Cryptographic untrusted-data spotlighting, stealth-Unicode stripping, prompt-injection
//!   detection, secret egress DLP, and taint-aware privilege escalation interlock
//! - Automatic Stage-1 observation masking (micro-compaction) & anti-thrashing loop guard
//! - Interactive tool approvals & mid-session connector hot-swapping

use crate::agent::defense::{
    InjectionRisk, derive_boundary_nonce, sanitize_and_spotlight_tool_output,
};
use crate::agent::hygiene::{
    ContextHealth, HygieneCheck, TurnHygieneTracker, compact_session_structured,
    evaluate_context_budget, prune_stale_tool_outputs,
};
use crate::agent::security::{ActionRisk, PolicyDecision, evaluate_policy_with_taint};
use crate::agent::tools::{
    ToolContext, classify_tool_call, collect_tool_definitions_for_profile, execute_tool,
};
use crate::awareness::{EnvironmentFingerprint, build_prompt_assembly};
use crate::config::{AppConfig, ProviderProtocol};
use crate::connectors::ConnectorRegistry;
use crate::error::{ReforgeError, Result};
use crate::llm::{LlmClient, LlmRequest, StreamEvent};
use crate::re::{EnvironmentProbe, SandboxManager};
use crate::session::{ChatMessage, Session, TokenUsage};
use tokio::sync::{mpsc::UnboundedSender, oneshot};
use tokio_util::sync::CancellationToken;

/// Approval prompt dispatched to the UI (TUI modal or CLI prompt).
#[derive(Debug)]
pub struct ApprovalRequest {
    /// Tool name requesting execution.
    pub tool_name: String,
    /// Pretty-printed tool arguments preview.
    pub arguments_preview: String,
    /// Risk tier.
    pub risk: ActionRisk,
    /// Explanation of why confirmation is required.
    pub reason: String,
    /// Reusable pattern key for "Allow Pattern in Session".
    pub pattern_key: String,
    /// True when confirmation was forced by active prompt-injection taint interlock.
    pub taint_escalated: bool,
    /// One-shot channel to deliver the user's decision.
    pub responder: oneshot::Sender<ApprovalResponse>,
}

/// User decision returned for an `ApprovalRequest`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalResponse {
    /// Execute this single tool call.
    AllowOnce,
    /// Execute and pre-approve matching pattern for the remainder of this session.
    AllowPattern,
    /// Deny this tool call and notify the agent.
    Deny,
}

/// Real-time events emitted by the agentic loop to drive the TUI/CLI cleanly.
#[derive(Debug)]
pub enum AgentEvent {
    /// Incremental reasoning/thinking text.
    ThinkingDelta(String),
    /// Incremental assistant reply text.
    TextDelta(String),
    /// A tool execution started.
    ToolStarted { name: String, args_summary: String },
    /// A tool call requires user confirmation.
    ApprovalNeeded(ApprovalRequest),
    /// A tool execution finished.
    ToolFinished {
        name: String,
        ok: bool,
        preview: String,
    },
    /// Prompt-injection defense alert raised while inspecting untrusted data.
    SecurityAlert {
        source: String,
        risk: InjectionRisk,
        summary: String,
    },
    /// Updated session token usage.
    UsageUpdated(TokenUsage),
    /// Informational banner (e.g. context threshold warning or micro-compaction).
    Notice(String),
    /// Agent finished all steps for the user turn.
    TurnComplete(Box<Session>),
    /// Unrecoverable error or cancellation.
    Error(String),
}

/// Stateful runner coordinating LLM calls, tool execution, prompt-injection defense,
/// context hygiene, security approvals, and live awareness/connector injection.
#[derive(Debug, Clone)]
pub struct AgentEngine {
    llm: LlmClient,
}

impl Default for AgentEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl AgentEngine {
    /// Create a new agent engine.
    #[must_use]
    pub fn new() -> Self {
        Self {
            llm: LlmClient::new(),
        }
    }

    /// Borrow underlying `LlmClient` (for `/models` discovery and connection tests).
    #[must_use]
    pub fn llm(&self) -> &LlmClient {
        &self.llm
    }

    /// Run a complete agentic turn (potentially spanning multiple tool-calling steps)
    /// for the latest user message already pushed into `session`.
    ///
    /// # Errors
    /// Returns an error if the provider is missing or the LLM call fails.
    #[allow(clippy::too_many_arguments)]
    pub async fn run_turn(
        &self,
        mut session: Session,
        cfg: &AppConfig,
        env: &EnvironmentProbe,
        sandbox: &SandboxManager,
        registry: &ConnectorRegistry,
        event_tx: UnboundedSender<AgentEvent>,
        cancel: CancellationToken,
    ) -> Result<Session> {
        let provider = cfg
            .providers
            .get(&session.provider_id)
            .or_else(|| cfg.current_provider())
            .ok_or_else(|| ReforgeError::Config("no LLM provider configured".to_owned()))?
            .clone();

        let is_local_provider = provider.protocol == ProviderProtocol::Ollama
            || provider.base_url.contains("localhost")
            || provider.base_url.contains("127.0.0.1")
            || provider.base_url.contains("[::1]");

        let tool_ctx = ToolContext {
            cwd: env.cwd.clone(),
            env: env.clone(),
            sandbox: sandbox.clone(),
            max_output_bytes: cfg.agent.max_tool_output_bytes,
            max_preview_items: cfg.re.max_preview_items,
            min_string_len: cfg.re.min_string_len,
        };

        let boundary_nonce = derive_boundary_nonce(&session.id);
        let cache_key = format!("reforge:{}", session.id);
        let max_steps = cfg.agent.max_steps_per_turn.max(1);
        let mut hygiene_tracker = TurnHygieneTracker::new();
        let mut last_env_fp: Option<EnvironmentFingerprint> = None;

        for step in 0..max_steps {
            if cancel.is_cancelled() {
                return Err(ReforgeError::Cancelled);
            }

            // 1. Build cache-stable two-tier system prompt & sorted capability-aware tools.
            let assembly = build_prompt_assembly(cfg, env, sandbox, registry, &session);
            let tools = collect_tool_definitions_for_profile(
                registry,
                &session.enabled_connectors,
                session.security_profile,
            )
            .await;
            let tool_schema_bytes: usize = tools
                .iter()
                .map(|t| t.name.len() + t.description.len() + t.parameters.to_string().len())
                .sum();

            // 2. Context Hygiene Guard: automatic Stage-1 observation masking before critical clamp.
            let mut budget =
                evaluate_context_budget(&session, cfg, assembly.total_bytes(), tool_schema_bytes);
            if cfg.agent.auto_prune_tool_outputs
                && budget.health >= ContextHealth::Advisory
                && budget.prunable_tool_outputs > 0
            {
                let prune_rep = prune_stale_tool_outputs(
                    &mut session,
                    sandbox,
                    cfg.agent.keep_recent_tool_results,
                    700,
                );
                if prune_rep.pruned_messages > 0 {
                    let _ = event_tx.send(AgentEvent::Notice(format!(
                        "[Context Hygiene] Auto-pruned {} stale tool output(s) to sandbox pointers (~{} tokens saved, 0 LLM cost).",
                        prune_rep.pruned_messages, prune_rep.estimated_tokens_saved
                    )));
                    budget = evaluate_context_budget(
                        &session,
                        cfg,
                        assembly.total_bytes(),
                        tool_schema_bytes,
                    );
                }
            }

            // 2B. Stage-3 Emergency Overflow Circuit Breaker (>= 90% occupancy or
            // headroom < max_output_tokens): aggressively prune + structured compact
            // so long multi-step RE turns NEVER crash with HTTP 400 context overflow!
            let headroom_exhausted = budget
                .total_estimated_tokens
                .saturating_add(cfg.agent.max_output_tokens as usize)
                >= budget.context_window;
            if budget.occupancy_pct >= 90 || headroom_exhausted {
                let _ = prune_stale_tool_outputs(&mut session, sandbox, 2, 300);
                let after_prune = evaluate_context_budget(
                    &session,
                    cfg,
                    assembly.total_bytes(),
                    tool_schema_bytes,
                );
                if after_prune.occupancy_pct >= 86 && session.messages.len() > 6 {
                    let note = compact_session_structured(&mut session, 4);
                    let _ = event_tx.send(AgentEvent::Notice(format!(
                        "[Context Circuit Breaker] Auto-compacted before overflow: {note}"
                    )));
                    budget = evaluate_context_budget(
                        &session,
                        cfg,
                        assembly.total_bytes(),
                        tool_schema_bytes,
                    );
                }
            }

            if step == 0 && budget.health == ContextHealth::Critical {
                let _ = event_tx.send(AgentEvent::Notice(format!(
                    "[Context Guard] Occupancy ~{}% ({}/{} tokens; effort={} threshold {}%). {}",
                    budget.occupancy_pct,
                    budget.total_estimated_tokens,
                    budget.context_window,
                    cfg.agent.reasoning_effort.label(),
                    budget.effective_threshold_pct,
                    budget.recommendation
                )));
            }

            // 3. Live Environment Delta (zero cache-prefix invalidation!).
            let cur_fp = EnvironmentFingerprint::capture(env, &session);
            let mut wire_messages = session.messages.clone();
            if let Some(delta_note) = cur_fp.diff_note(last_env_fp.as_ref()) {
                wire_messages.push(ChatMessage::system(delta_note));
            }
            last_env_fp = Some(cur_fp);

            let req = LlmRequest {
                model: session.model.clone(),
                system_prompt: assembly.combined(),
                system_static_prefix: Some(assembly.static_prefix),
                system_env_block: Some(assembly.environment_block),
                cache_key: Some(cache_key.clone()),
                messages: wire_messages,
                tools,
                temperature: cfg.agent.temperature,
                max_tokens: cfg.agent.max_output_tokens,
                reasoning_effort: cfg.agent.reasoning_effort,
                enable_prompt_caching: cfg.agent.prompt_caching,
            };

            let (stream_tx, mut stream_rx) = tokio::sync::mpsc::unbounded_channel::<StreamEvent>();
            let fwd_tx = event_tx.clone();
            let forwarder = tokio::spawn(async move {
                while let Some(ev) = stream_rx.recv().await {
                    match ev {
                        StreamEvent::TextDelta(t) => {
                            let _ = fwd_tx.send(AgentEvent::TextDelta(t));
                        }
                        StreamEvent::ThinkingDelta(t) => {
                            let _ = fwd_tx.send(AgentEvent::ThinkingDelta(t));
                        }
                        StreamEvent::Usage(u) => {
                            let _ = fwd_tx.send(AgentEvent::UsageUpdated(u));
                        }
                    }
                }
            });

            let resp = match self
                .llm
                .complete(&provider, &req, Some(stream_tx), cancel.clone())
                .await
            {
                Ok(r) => r,
                Err(err) if is_context_overflow_error(&err) && session.messages.len() > 4 => {
                    // Graceful 1-shot recovery from provider context_length_exceeded HTTP 400.
                    let _ = prune_stale_tool_outputs(&mut session, sandbox, 2, 200);
                    let note = compact_session_structured(&mut session, 4);
                    let _ = event_tx.send(AgentEvent::Notice(format!(
                        "[Context Recovery] Provider reported context overflow; ran emergency compaction ({note}) and retrying turn..."
                    )));
                    let mut retry_req = req;
                    retry_req.messages = session.messages.clone();
                    let (retry_tx, mut retry_rx) =
                        tokio::sync::mpsc::unbounded_channel::<StreamEvent>();
                    let fwd2 = event_tx.clone();
                    let retry_fwd = tokio::spawn(async move {
                        while let Some(ev) = retry_rx.recv().await {
                            match ev {
                                StreamEvent::TextDelta(t) => {
                                    let _ = fwd2.send(AgentEvent::TextDelta(t));
                                }
                                StreamEvent::ThinkingDelta(t) => {
                                    let _ = fwd2.send(AgentEvent::ThinkingDelta(t));
                                }
                                StreamEvent::Usage(u) => {
                                    let _ = fwd2.send(AgentEvent::UsageUpdated(u));
                                }
                            }
                        }
                    });
                    let retry_res = self
                        .llm
                        .complete(&provider, &retry_req, Some(retry_tx), cancel.clone())
                        .await?;
                    let _ = retry_fwd.await;
                    retry_res
                }
                Err(err) => return Err(err),
            };
            let _ = forwarder.await;

            session.usage.add(&resp.usage);
            let _ = event_tx.send(AgentEvent::UsageUpdated(session.usage.clone()));

            let tool_calls = resp.tool_calls.clone();
            session.push_message(
                ChatMessage::assistant(resp.content, resp.thinking, resp.tool_calls)
                    .with_reasoning_blocks(resp.reasoning_blocks),
            );

            if tool_calls.is_empty() {
                break;
            }

            for tc in tool_calls {
                if cancel.is_cancelled() {
                    return Err(ReforgeError::Cancelled);
                }
                let args_preview = tc.arguments.to_string();
                let (risk, pattern_key) =
                    classify_tool_call(&tc.name, &tc.arguments, &tool_ctx, registry);
                let is_readonly = risk == ActionRisk::ReadOnly;

                // 4. Anti-Thrashing Duplicate-Read & Stuck-Loop Guard.
                match hygiene_tracker.check_before_call(
                    &tc.name,
                    &tc.arguments,
                    is_readonly,
                    cfg.agent.duplicate_call_guard,
                ) {
                    HygieneCheck::DuplicateReadNudge(nudge) => {
                        let _ = event_tx.send(AgentEvent::ToolFinished {
                            name: tc.name.clone(),
                            ok: true,
                            preview: "[hygiene cache hit — skipped duplicate read]".to_owned(),
                        });
                        session.push_message(ChatMessage::tool_result(tc.id, tc.name, nudge));
                        continue;
                    }
                    HygieneCheck::StuckLoopBreaker(msg) => {
                        let _ = event_tx.send(AgentEvent::ToolFinished {
                            name: tc.name.clone(),
                            ok: false,
                            preview: "[hygiene loop guard triggered]".to_owned(),
                        });
                        session.push_message(ChatMessage::tool_result(tc.id, tc.name, msg));
                        continue;
                    }
                    HygieneCheck::Proceed => {}
                }

                // 5. Taint-Aware Security Policy Evaluation.
                let decision = evaluate_policy_with_taint(
                    session.security_profile,
                    risk,
                    &tc.name,
                    &pattern_key,
                    &session.approved_patterns,
                    session.taint.tainted,
                );

                let permitted = match decision {
                    PolicyDecision::Allow => Ok(()),
                    PolicyDecision::Deny { reason } => Err(reason),
                    PolicyDecision::AskUser {
                        risk,
                        reason,
                        pattern_key,
                        taint_escalated,
                    } => {
                        let (resp_tx, resp_rx) = oneshot::channel();
                        let _ = event_tx.send(AgentEvent::ApprovalNeeded(ApprovalRequest {
                            tool_name: tc.name.clone(),
                            arguments_preview: args_preview.clone(),
                            risk,
                            reason,
                            pattern_key: pattern_key.clone(),
                            taint_escalated,
                            responder: resp_tx,
                        }));

                        let user_reply = tokio::select! {
                            () = cancel.cancelled() => return Err(ReforgeError::Cancelled),
                            res = resp_rx => res.unwrap_or(ApprovalResponse::Deny),
                        };

                        match user_reply {
                            ApprovalResponse::AllowOnce => Ok(()),
                            ApprovalResponse::AllowPattern => {
                                // Never persist broad pattern auto-approvals while tainted.
                                if !taint_escalated {
                                    session.approved_patterns.insert(pattern_key);
                                }
                                Ok(())
                            }
                            ApprovalResponse::Deny => {
                                Err("User denied tool execution.".to_owned())
                            }
                        }
                    }
                };

                let (ok, raw_output) = match permitted {
                    Err(denied_msg) => (false, format!("[BLOCKED] {denied_msg}")),
                    Ok(()) => {
                        let short_args: String = args_preview.chars().take(120).collect();
                        let _ = event_tx.send(AgentEvent::ToolStarted {
                            name: tc.name.clone(),
                            args_summary: short_args,
                        });
                        match execute_tool(&tc.name, &tc.arguments, &tool_ctx, registry).await {
                            Ok(out) => {
                                if tc.name == "re_sandbox_copy"
                                    && let Some(p) = tc.arguments["path"].as_str()
                                    && !session.staged_targets.iter().any(|t| t == p)
                                {
                                    session.staged_targets.push(p.to_owned());
                                }
                                (true, out)
                            }
                            Err(err) => (false, format!("[ERROR] {err}")),
                        }
                    }
                };

                hygiene_tracker.record_after_call(&tc.name, &tc.arguments, step, is_readonly, ok);

                // 6. Prompt-Injection Defense, DLP Secret Redaction & Cryptographic Spotlighting!
                let sanitized = sanitize_and_spotlight_tool_output(
                    &tc.name,
                    &raw_output,
                    &boundary_nonce,
                    cfg.agent.prompt_injection_defense,
                    cfg.agent.secret_redaction,
                    cfg,
                    is_local_provider,
                );

                if sanitized.redactions > 0 {
                    session.taint.total_redactions = session
                        .taint
                        .total_redactions
                        .saturating_add(sanitized.redactions as u32);
                }
                if sanitized.scan.invisible_chars_stripped > 0 {
                    session.taint.total_invisible_stripped = session
                        .taint
                        .total_invisible_stripped
                        .saturating_add(sanitized.scan.invisible_chars_stripped);
                }
                if sanitized.triggers_taint {
                    session.taint.record_taint(&tc.name, &sanitized.scan);
                    let cats: Vec<&str> = sanitized
                        .scan
                        .findings
                        .iter()
                        .map(|f| f.category.as_str())
                        .collect();
                    let _ = event_tx.send(AgentEvent::SecurityAlert {
                        source: tc.name.clone(),
                        risk: sanitized.scan.risk,
                        summary: format!(
                            "Possible prompt injection ({}) in `{}` output [{}]. Taint interlock ACTIVE: all non-read-only actions now require explicit confirmation.",
                            sanitized.scan.risk.label(),
                            tc.name,
                            cats.join(", ")
                        ),
                    });
                }

                let preview: String = raw_output
                    .lines()
                    .take(4)
                    .collect::<Vec<_>>()
                    .join(" | ")
                    .chars()
                    .take(180)
                    .collect();

                let _ = event_tx.send(AgentEvent::ToolFinished {
                    name: tc.name.clone(),
                    ok,
                    preview,
                });

                session.push_message(ChatMessage::tool_result(
                    tc.id,
                    tc.name,
                    sanitized.content,
                ));
            }

            if step + 1 == max_steps {
                let _ = event_tx.send(AgentEvent::Notice(format!(
                    "Reached max_steps_per_turn ({max_steps}). Increase in Settings (F3) if needed."
                )));
            }
        }

        let _ = event_tx.send(AgentEvent::TurnComplete(Box::new(session.clone())));
        Ok(session)
    }
}

/// Deterministic zero-token-cost conversation compactor that preserves
/// `[SEEN]` evidence lines, negative constraints, staged targets, and clean
/// `tool_call`/`tool_result` boundaries.
pub fn compact_session_deterministic(session: &mut Session, keep_recent: usize) -> String {
    compact_session_structured(session, keep_recent)
}

fn is_context_overflow_error(err: &ReforgeError) -> bool {
    if let ReforgeError::Llm { message, .. } = err {
        let lower = message.to_ascii_lowercase();
        return lower.contains("context_length_exceeded")
            || lower.contains("maximum context length")
            || lower.contains("prompt is too long")
            || lower.contains("too many tokens")
            || lower.contains("exceeds the maximum number of tokens");
    }
    false
}
