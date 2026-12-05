//! Unified Connector system replacing separate MCP servers, skills, and plugins.
//!
//! Every capability — whether prompt methodology, declarative CLI tools, RE
//! format routing, or an MCP JSON-RPC bridge — is normalized into a single
//! canonical `Connector` primitive toggleable live per conversation.

pub mod builtins;
pub mod converter;
pub mod mcp;
pub mod registry;
pub mod schema;

pub use converter::{ConversionAction, ConversionReport, convert_foreign_path};
pub use registry::ConnectorRegistry;
pub use schema::{
    Connector, ConnectorCliTool, ConnectorOrigin, ConnectorScope, McpBridgeConfig, McpTransport,
    ReRouteRule, normalize_slug,
};
