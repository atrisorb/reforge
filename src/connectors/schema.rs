//! Canonical schema for `reforge` Connectors (`connector.toml`).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fmt::Write as _;

/// Where a connector is stored/owned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ConnectorScope {
    /// Compiled directly into `reforge`.
    Builtin,
    /// Persisted in User Scope (`<config_dir>/reforge/connectors/`).
    #[default]
    User,
    /// Persisted in Project Scope (`.reforge/connectors/`).
    Project,
}

impl ConnectorScope {
    /// Short display label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Builtin => "builtin",
            Self::User => "user",
            Self::Project => "project",
        }
    }
}

/// Provenance of a connector (native or deterministically converted).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum ConnectorOrigin {
    /// Authored directly in `reforge` Connector format.
    #[default]
    Native,
    /// Deterministically converted from a `SKILL.md` / Agent Skill.
    ConvertedFromSkill,
    /// Deterministically converted from an MCP server JSON config.
    ConvertedFromMcp,
    /// Deterministically converted from a multi-component Plugin bundle.
    ConvertedFromPlugin,
    /// Deterministically converted from a plain rules/instructions file.
    ConvertedFromRules,
}

impl ConnectorOrigin {
    /// Short UI badge.
    #[must_use]
    pub const fn badge(self) -> &'static str {
        match self {
            Self::Native => "NATIVE",
            Self::ConvertedFromSkill => "FROM-SKILL",
            Self::ConvertedFromMcp => "FROM-MCP",
            Self::ConvertedFromPlugin => "FROM-PLUGIN",
            Self::ConvertedFromRules => "FROM-RULES",
        }
    }
}

/// Declarative parameterized CLI tool exposed by a connector.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectorCliTool {
    /// Tool function name exposed to the LLM.
    pub name: String,
    /// Short description of what the tool does.
    pub description: String,
    /// Command template with `{{param}}` placeholders.
    pub command_template: String,
    /// Whether this command is purely read-only (safe for `ReadOnly` & `Assisted` auto-run).
    #[serde(default = "default_true")]
    pub read_only: bool,
    /// JSON Schema describing accepted parameters.
    #[serde(default = "default_empty_schema")]
    pub parameters: serde_json::Value,
}

/// Transport mode for an optional MCP bridge inside a connector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum McpTransport {
    /// Subprocess JSON-RPC 2.0 over stdin/stdout.
    #[default]
    Stdio,
    /// HTTP/JSON-RPC endpoint.
    Http,
}

/// Optional MCP bridge configuration unified inside a Connector.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpBridgeConfig {
    /// Transport type (`stdio` or `http`).
    #[serde(default)]
    pub transport: McpTransport,
    /// Command to spawn (for `stdio`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    /// Command arguments (for `stdio`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    /// Environment variables for the subprocess.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    /// Endpoint URL (for `http`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Custom HTTP headers (for `http`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
}

impl McpBridgeConfig {
    /// Deterministic endpoint signature used for duplicate MCP detection.
    #[must_use]
    pub fn endpoint_signature(&self) -> String {
        match self.transport {
            McpTransport::Stdio => format!(
                "stdio:{}:{}",
                self.command.as_deref().unwrap_or(""),
                self.args.join(" ")
            ),
            McpTransport::Http => format!("http:{}", self.url.as_deref().unwrap_or("")),
        }
    }
}

/// Target format routing hint contributed by a connector.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReRouteRule {
    /// Target pattern label (e.g. `Electron ASAR`, `Android APK`).
    pub target: String,
    /// Detection cue (magic bytes, extension, or marker).
    pub detect: String,
    /// Fast-path inspection workflow.
    pub fast_path: String,
}

/// Unified `reforge` Connector specification.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Connector {
    /// Schema version (currently `1`).
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    /// Canonical lowercase kebab-case identifier.
    pub id: String,
    /// Human-readable display name.
    pub name: String,
    /// Semantic version string.
    #[serde(default = "default_version")]
    pub version: String,
    /// Short summary of capabilities.
    pub description: String,
    /// Grouping category (e.g., `Reverse Engineering`, `MCP Bridge`, `Custom`).
    #[serde(default = "default_category")]
    pub category: String,
    /// Searchable tags.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// Storage scope.
    #[serde(default)]
    pub scope: ConnectorScope,
    /// Provenance / conversion origin.
    #[serde(default)]
    pub origin: ConnectorOrigin,
    /// Original imported path (if converted from a foreign skill/plugin/MCP).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_path: Option<String>,
    /// Deterministic SHA-256 hash of normalized capabilities for deduplication.
    #[serde(default)]
    pub content_hash: String,
    /// System prompt instructions injected ONLY when enabled in the conversation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instructions: Option<String>,
    /// Declarative CLI tools exposed when enabled.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cli_tools: Vec<ConnectorCliTool>,
    /// Optional MCP bridge unified under the same toggle switch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_bridge: Option<McpBridgeConfig>,
    /// Reverse engineering format routing entries.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub re_routes: Vec<ReRouteRule>,
}

impl Connector {
    /// Deterministically recompute `content_hash` from normalized capability content
    /// (excluding scope/source_path so identical competencies from different paths dedup cleanly).
    pub fn recompute_hash(&mut self) {
        let mut hasher = Sha256::new();
        if let Some(ref instr) = self.instructions {
            let normalized: String = instr
                .split_whitespace()
                .collect::<Vec<_>>()
                .join(" ");
            hasher.update(b"INSTR:");
            hasher.update(normalized.as_bytes());
        }
        for tool in &self.cli_tools {
            hasher.update(b"TOOL:");
            hasher.update(tool.name.as_bytes());
            hasher.update(b":");
            hasher.update(tool.command_template.as_bytes());
        }
        if let Some(ref mcp) = self.mcp_bridge {
            hasher.update(b"MCP:");
            hasher.update(mcp.endpoint_signature().as_bytes());
        }
        for route in &self.re_routes {
            hasher.update(b"ROUTE:");
            hasher.update(route.target.as_bytes());
            hasher.update(route.fast_path.as_bytes());
        }
        let digest = hasher.finalize();
        let mut hex = String::with_capacity(64);
        for b in digest {
            let _ = write!(hex, "{b:02x}");
        }
        self.content_hash = hex;
    }

    /// Estimate token overhead added to the system prompt when this connector is ON.
    #[must_use]
    pub fn estimated_tokens(&self) -> usize {
        let mut bytes = self.description.len();
        if let Some(ref instr) = self.instructions {
            bytes += instr.len();
        }
        for t in &self.cli_tools {
            bytes += t.name.len() + t.description.len() + t.parameters.to_string().len();
        }
        for r in &self.re_routes {
            bytes += r.target.len() + r.detect.len() + r.fast_path.len();
        }
        (bytes / 4).saturating_add(16)
    }

    /// Return short UI badges describing what primitives this connector provides.
    #[must_use]
    pub fn capability_badges(&self) -> Vec<&'static str> {
        let mut badges = Vec::new();
        if self.instructions.as_deref().is_some_and(|s| !s.trim().is_empty()) {
            badges.push("PROMPT");
        }
        if !self.cli_tools.is_empty() {
            badges.push("TOOLS");
        }
        if self.mcp_bridge.is_some() {
            badges.push("MCP");
        }
        if !self.re_routes.is_empty() {
            badges.push("RE-ROUTE");
        }
        badges
    }
}

/// Deterministically normalize any name into a canonical lowercase kebab-case slug.
#[must_use]
pub fn normalize_slug(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut last_dash = false;
    for ch in raw.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash && !out.is_empty() {
            out.push('-');
            last_dash = true;
        }
    }
    let trimmed = out.trim_end_matches('-').to_owned();
    if trimmed.is_empty() {
        "unnamed-connector".to_owned()
    } else {
        trimmed
    }
}

fn default_schema_version() -> u32 {
    1
}
fn default_version() -> String {
    "1.0.0".to_owned()
}
fn default_category() -> String {
    "General".to_owned()
}
fn default_true() -> bool {
    true
}
fn default_empty_schema() -> serde_json::Value {
    serde_json::json!({
        "type": "object",
        "properties": {},
        "required": []
    })
}
