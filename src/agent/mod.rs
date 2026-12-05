//! Agentic execution layer: security risk classifier, built-in & connector
//! tool execution, context compaction, and streaming turn orchestrator.

pub mod engine;
pub mod security;
pub mod tools;

pub use engine::{
    AgentEngine, AgentEvent, ApprovalRequest, ApprovalResponse, compact_session_deterministic,
};
pub use security::{ActionRisk, PolicyDecision, classify_shell_command, evaluate_policy};
pub use tools::{ToolContext, collect_tool_definitions, execute_tool};
