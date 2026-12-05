//! Agentic execution layer: prompt-injection defense, context hygiene,
//! security risk classifier, built-in & connector tool execution, and
//! streaming turn orchestrator.

pub mod defense;
pub mod engine;
pub mod hygiene;
pub mod security;
pub mod tools;

pub use defense::{
    InjectionFinding, InjectionRisk, InjectionScanReport, SanitizedToolOutput, TaintEvent,
    TaintLedger, TrustOrigin, derive_boundary_nonce, is_sensitive_host_path, redact_secrets,
    sanitize_and_spotlight_tool_output, scan_prompt_injection, strip_stealth_unicode,
};
pub use engine::{
    AgentEngine, AgentEvent, ApprovalRequest, ApprovalResponse, compact_session_deterministic,
};
pub use hygiene::{
    ContextBudgetReport, ContextHealth, HygieneCheck, PruneReport, TurnHygieneTracker,
    compact_session_structured, compact_session_structured_with_focus, evaluate_context_budget,
    format_hygiene_report, generate_handoff_markdown, prune_stale_tool_outputs,
    resolve_effective_context_window,
};
pub use security::{
    ActionRisk, PolicyDecision, classify_shell_command, evaluate_policy,
    evaluate_policy_with_taint,
};
pub use tools::{
    ToolContext, collect_tool_definitions, collect_tool_definitions_for_profile, execute_tool,
};
