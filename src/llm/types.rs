//! Protocol-agnostic request, response, tool schema, and streaming types.

use crate::config::ReasoningEffort;
use crate::session::{ChatMessage, TokenUsage, ToolCall};
use serde::{Deserialize, Serialize};

/// JSON-Schema tool definition exposed to any LLM provider.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolDefinition {
    /// Tool identifier (alphanumeric + underscore).
    pub name: String,
    /// Concise description of what the tool does and when to use it.
    pub description: String,
    /// JSON Schema (`type: "object"`, `properties`, `required`).
    pub parameters: serde_json::Value,
}

/// Unified LLM turn request.
#[derive(Debug, Clone)]
pub struct LlmRequest {
    /// Target model identifier.
    pub model: String,
    /// Complete dynamic system prompt (combined fallback for single-string protocols).
    pub system_prompt: String,
    /// Optional Tier-1 immutable static system prefix (enables multi-breakpoint caching
    /// on Anthropic so mid-session Connector/Profile toggles keep Tier 1 cached).
    pub system_static_prefix: Option<String>,
    /// Optional Tier-2 semi-stable environment & connectors block paired with `system_static_prefix`.
    pub system_env_block: Option<String>,
    /// Optional stable per-session prompt cache key (sent to OpenAI prompt-cache routing).
    pub cache_key: Option<String>,
    /// Ordered conversation history.
    pub messages: Vec<ChatMessage>,
    /// Available tools for this turn.
    pub tools: Vec<ToolDefinition>,
    /// Sampling temperature.
    pub temperature: f32,
    /// Maximum output tokens.
    pub max_tokens: u32,
    /// Reasoning effort hint.
    pub reasoning_effort: ReasoningEffort,
    /// Whether to attach prompt caching directives where supported.
    pub enable_prompt_caching: bool,
}

/// Incremental streaming events emitted while a response arrives.
#[derive(Debug, Clone)]
pub enum StreamEvent {
    /// Incremental assistant text chunk.
    TextDelta(String),
    /// Incremental reasoning/thinking chunk.
    ThinkingDelta(String),
    /// Updated token usage metrics.
    Usage(TokenUsage),
}

/// Final assembled LLM response for one turn.
#[derive(Debug, Clone, Default)]
pub struct LlmResponse {
    /// Full assistant text.
    pub content: String,
    /// Optional assembled thinking/reasoning trace.
    pub thinking: Option<String>,
    /// Tool calls emitted by the model.
    pub tool_calls: Vec<ToolCall>,
    /// Token usage metrics.
    pub usage: TokenUsage,
    /// Provider stop/finish reason.
    pub finish_reason: Option<String>,
    /// Opaque provider reasoning blocks that must be replayed verbatim on the next
    /// request (see `ChatMessage::reasoning_blocks`).
    pub reasoning_blocks: Vec<serde_json::Value>,
}
