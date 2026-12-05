//! Streaming agentic orchestrator with interactive tool approvals,
//! mid-session connector hot-swapping, and evidence-preserving compaction.

use crate::agent::security::{ActionRisk, PolicyDecision, evaluate_policy};
use crate::agent::tools::{ToolContext, classify_tool_call, collect_tool_definitions, execute_tool};
use crate::awareness::build_system_prompt;
use crate::config::AppConfig;
use crate::connectors::ConnectorRegistry;
use crate::error::{ReforgeError, Result};
use crate::llm::{LlmClient, LlmRequest, StreamEvent};
use crate::re::{EnvironmentProbe, SandboxManager};
use crate::session::{ChatMessage, MessageRole, Session, TokenUsage};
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
    /// Updated session token usage.
    UsageUpdated(TokenUsage),
    /// Informational banner (e.g. context threshold warning).
    Notice(String),
    /// Agent finished all steps for the user turn.
    TurnComplete(Session),
    /// Unrecoverable error or cancellation.
    Error(String),
}

/// Stateful runner coordinating LLM calls, tool execution, security approvals,
/// and live awareness/connector injection.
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
    /// Note: Every step re-reads `session.enabled_connectors` and rebuilds the
    /// live system prompt & tool list so toggling Connectors or Security Profiles
    /// takes effect immediately!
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

        let tool_ctx = ToolContext {
            cwd: env.cwd.clone(),
            env: env.clone(),
            sandbox: sandbox.clone(),
            max_output_bytes: cfg.agent.max_tool_output_bytes,
            max_preview_items: cfg.re.max_preview_items,
            min_string_len: cfg.re.min_string_len,
        };

        let max_steps = cfg.agent.max_steps_per_turn.max(1);

        // Emit context threshold warning if session approaches compaction threshold.
        let est_tokens = session.estimated_history_tokens();
        let pct = (est_tokens.saturating_mul(100)) / provider.context_window.max(1);
        if pct >= usize::from(cfg.agent.auto_compact_threshold_pct) {
            let _ = event_tx.send(AgentEvent::Notice(format!(
                "Context occupancy ~{pct}% ({est_tokens}/{} tokens). Tip: run `/compact` to preserve evidence and save tokens.",
                provider.context_window
            )));
        }

        for step in 0..max_steps {
            if cancel.is_cancelled() {
                return Err(ReforgeError::Cancelled);
            }

            let system_prompt = build_system_prompt(cfg, env, sandbox, registry, &session);
            let tools = collect_tool_definitions(registry, &session.enabled_connectors).await;

            let req = LlmRequest {
                model: session.model.clone(),
                system_prompt,
                messages: session.messages.clone(),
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

            let resp = self
                .llm
                .complete(&provider, &req, Some(stream_tx), cancel.clone())
                .await?;
            let _ = forwarder.await;

            session.usage.add(&resp.usage);
            let _ = event_tx.send(AgentEvent::UsageUpdated(session.usage.clone()));

            let tool_calls = resp.tool_calls.clone();
            session.push_message(ChatMessage::assistant(
                resp.content,
                resp.thinking,
                resp.tool_calls,
            ));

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

                let decision = evaluate_policy(
                    session.security_profile,
                    risk,
                    &tc.name,
                    &pattern_key,
                    &session.approved_patterns,
                );

                let permitted = match decision {
                    PolicyDecision::Allow => Ok(()),
                    PolicyDecision::Deny { reason } => Err(reason),
                    PolicyDecision::AskUser {
                        risk,
                        reason,
                        pattern_key,
                    } => {
                        let (resp_tx, resp_rx) = oneshot::channel();
                        let _ = event_tx.send(AgentEvent::ApprovalNeeded(ApprovalRequest {
                            tool_name: tc.name.clone(),
                            arguments_preview: args_preview.clone(),
                            risk,
                            reason,
                            pattern_key: pattern_key.clone(),
                            responder: resp_tx,
                        }));

                        let user_reply = tokio::select! {
                            () = cancel.cancelled() => return Err(ReforgeError::Cancelled),
                            res = resp_rx => res.unwrap_or(ApprovalResponse::Deny),
                        };

                        match user_reply {
                            ApprovalResponse::AllowOnce => Ok(()),
                            ApprovalResponse::AllowPattern => {
                                session.approved_patterns.insert(pattern_key);
                                Ok(())
                            }
                            ApprovalResponse::Deny => {
                                Err("User denied tool execution.".to_owned())
                            }
                        }
                    }
                };

                let (ok, tool_output) = match permitted {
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

                let preview: String = tool_output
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

                session.push_message(ChatMessage::tool_result(tc.id, tc.name, tool_output));
            }

            if step + 1 == max_steps {
                let _ = event_tx.send(AgentEvent::Notice(format!(
                    "Reached max_steps_per_turn ({max_steps}). Increase in Settings (F3) if needed."
                )));
            }
        }

        let _ = event_tx.send(AgentEvent::TurnComplete(session.clone()));
        Ok(session)
    }
}

/// Deterministic zero-token-cost conversation compactor that preserves
/// `[SEEN]` evidence lines, staged targets, recent turns, and key constraints.
pub fn compact_session_deterministic(session: &mut Session, keep_recent: usize) -> String {
    if session.messages.len() <= keep_recent.max(2) {
        return "Conversation is already compact.".to_owned();
    }
    let split_idx = session.messages.len().saturating_sub(keep_recent.max(2));
    let older = &session.messages[..split_idx];

    let mut evidence_lines = Vec::new();
    let mut user_goals = Vec::new();
    for m in older {
        if m.role == MessageRole::User {
            let line = m.content.lines().next().unwrap_or("").trim();
            if !line.is_empty() {
                user_goals.push(line.chars().take(120).collect::<String>());
            }
        }
        for line in m.content.lines() {
            let trimmed = line.trim();
            if trimmed.contains("[SEEN]")
                || trimmed.contains("SHA-256")
                || trimmed.contains("Format [SEEN]")
                || trimmed.contains("work_dir:")
            {
                evidence_lines.push(trimmed.chars().take(180).collect::<String>());
            }
        }
    }

    evidence_lines.truncate(30);
    let summary = format!(
        "### Compacted Session Checkpoint ({} earlier messages condensed)\n\
         - **Earlier User Goals**: {}\n\
         - **Staged Targets**: {}\n\
         - **Preserved [SEEN] Evidence**:\n{}\n",
        older.len(),
        if user_goals.is_empty() {
            "n/a".to_owned()
        } else {
            user_goals.join(" | ")
        },
        if session.staged_targets.is_empty() {
            "none".to_owned()
        } else {
            session.staged_targets.join(", ")
        },
        if evidence_lines.is_empty() {
            "  - (no explicit [SEEN] tags recorded yet)".to_owned()
        } else {
            evidence_lines
                .iter()
                .map(|l| format!("  - {l}"))
                .collect::<Vec<_>>()
                .join("\n")
        }
    );

    let mut kept = vec![ChatMessage::system(summary.clone())];
    kept.extend_from_slice(&session.messages[split_idx..]);
    let saved_msgs = older.len();
    session.messages = kept;

    format!("Compacted {saved_msgs} earlier messages into an evidence-preserving checkpoint.")
}
