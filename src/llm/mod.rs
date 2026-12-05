//! Universal multi-protocol LLM client layer.
//!
//! Supports OpenAI Chat Completions (and all compatible endpoints), OpenAI
//! Responses API, Anthropic Messages API (with prompt caching & thinking),
//! Google Gemini Native API, and Ollama Native API.

pub mod client;
pub mod types;

pub use client::LlmClient;
pub use types::{LlmRequest, LlmResponse, StreamEvent, ToolDefinition};
