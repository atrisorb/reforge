//! Universal dual-scope configuration system (User Scope + Project Scope).
//!
//! Precedence order (lowest to highest):
//! `Defaults` -> `User Config` (`<config_dir>/reforge/config.toml`)
//! -> `Project Config` (`.reforge/config.toml`) -> `Environment` -> `CLI flags`.
//!
//! Every setting can be inspected, modified, and saved to either User or
//! Project scope directly from the TUI Settings UI or via `reforge config`.

use crate::error::{ReforgeError, Result};
use crate::theme::AccessibilityMode;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Scope where a configuration change or connector is persisted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConfigScope {
    /// Global user profile (`~/.config/reforge/` or `%APPDATA%\reforge\`).
    User,
    /// Project-local directory (`.reforge/`).
    Project,
}

impl ConfigScope {
    /// Human-readable label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::User => "User",
            Self::Project => "Project",
        }
    }
}

/// Supported LLM wire protocols.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum ProviderProtocol {
    /// OpenAI Chat Completions (`/v1/chat/completions`) and compatible APIs.
    #[default]
    OpenAiChat,
    /// OpenAI Responses API (`/v1/responses`).
    OpenAiResponses,
    /// Anthropic Messages API (`/v1/messages`) and compatible proxies.
    Anthropic,
    /// Google Gemini native REST API (`streamGenerateContent`).
    GoogleGemini,
    /// Ollama native local API (`/api/chat`, `/api/tags`).
    Ollama,
}

impl ProviderProtocol {
    /// All protocol variants for UI selectors.
    pub const ALL: &'static [Self] = &[
        Self::OpenAiChat,
        Self::OpenAiResponses,
        Self::Anthropic,
        Self::GoogleGemini,
        Self::Ollama,
    ];

    /// Short display label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::OpenAiChat => "OpenAI Chat Compatible",
            Self::OpenAiResponses => "OpenAI Responses API",
            Self::Anthropic => "Anthropic Messages Compatible",
            Self::GoogleGemini => "Google Gemini Native",
            Self::Ollama => "Ollama Native",
        }
    }

    /// Cycle to the next protocol.
    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::OpenAiChat => Self::OpenAiResponses,
            Self::OpenAiResponses => Self::Anthropic,
            Self::Anthropic => Self::GoogleGemini,
            Self::GoogleGemini => Self::Ollama,
            Self::Ollama => Self::OpenAiChat,
        }
    }
}

/// Configuration for a single LLM provider endpoint.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderConfig {
    /// Stable slug identifier (e.g. `openai`, `anthropic`, `openrouter`, `ollama`).
    pub id: String,
    /// Friendly display name.
    pub name: String,
    /// Wire protocol to speak.
    pub protocol: ProviderProtocol,
    /// Base URL without trailing slash (e.g. `https://api.openai.com/v1`).
    pub base_url: String,
    /// Environment variable containing the API key (preferred over inline key).
    #[serde(default)]
    pub api_key_env: String,
    /// Optional inline API key stored in local config (masked in all UI/logs).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key: Option<String>,
    /// Default model identifier for this provider.
    pub default_model: String,
    /// Known/favorite models for quick switching.
    #[serde(default)]
    pub models: Vec<String>,
    /// Additional HTTP headers sent on every request.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra_headers: BTreeMap<String, String>,
    /// HTTP request timeout in seconds.
    #[serde(default = "default_timeout_secs")]
    pub timeout_secs: u64,
    /// Maximum automatic retry attempts on transient 429/5xx errors.
    #[serde(default = "default_max_retries")]
    pub max_retries: u32,
    /// Whether this provider supports function/tool calling.
    #[serde(default = "default_true")]
    pub supports_tools: bool,
    /// Whether this provider supports streaming responses.
    #[serde(default = "default_true")]
    pub supports_streaming: bool,
    /// Whether Anthropic/OpenAI prompt caching hints should be sent.
    #[serde(default = "default_true")]
    pub supports_prompt_caching: bool,
    /// Context window token limit for context meter and compaction.
    #[serde(default = "default_context_window")]
    pub context_window: usize,
}

impl ProviderConfig {
    /// Resolve the active API key from inline config or environment variable.
    #[must_use]
    pub fn resolve_api_key(&self) -> Option<String> {
        if let Some(ref key) = self.api_key
            && !key.trim().is_empty()
        {
            return Some(key.trim().to_owned());
        }
        if !self.api_key_env.is_empty()
            && let Ok(val) = std::env::var(&self.api_key_env)
            && !val.trim().is_empty()
        {
            return Some(val.trim().to_owned());
        }
        None
    }

    /// Return a safe redacted summary of authentication status for UI display.
    #[must_use]
    pub fn auth_status_label(&self) -> String {
        if self.protocol == ProviderProtocol::Ollama || self.base_url.contains("localhost") || self.base_url.contains("127.0.0.1") {
            if self.resolve_api_key().is_some() {
                return "Local (key set)".to_owned();
            }
            return "Local (no key required)".to_owned();
        }
        if let Some(key) = self.resolve_api_key() {
            let prefix: String = key.chars().take(4).collect();
            let source = if self.api_key.as_deref().is_some_and(|k| !k.is_empty()) {
                "config"
            } else {
                self.api_key_env.as_str()
            };
            format!("Configured ({prefix}... via {source})")
        } else if !self.api_key_env.is_empty() {
            format!("Missing ({})", self.api_key_env)
        } else {
            "Not configured".to_owned()
        }
    }
}

/// Switchable per-session security profile governing tool & shell execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum SecurityProfile {
    /// Only read-only inspection tools and read-only commands are permitted.
    ReadOnly,
    /// Auto-approves read-only RE tools; prompts user for writes, installs, or network.
    #[default]
    Assisted,
    /// Auto-approves sandboxed RE and workspace actions; still asks on destructive system installs.
    Autonomous,
}

impl SecurityProfile {
    /// Short pill label for status bar.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::ReadOnly => "READ-ONLY",
            Self::Assisted => "ASSISTED",
            Self::Autonomous => "AUTONOMOUS",
        }
    }

    /// Detailed description for system prompt and settings UI.
    #[must_use]
    pub const fn description(self) -> &'static str {
        match self {
            Self::ReadOnly => "Only read-only inspection commands & tools allowed; all mutations blocked.",
            Self::Assisted => "Read-only RE inspection auto-approved; writes, network, and installs require confirmation.",
            Self::Autonomous => "Read-only and isolated sandbox/workspace actions auto-approved; destructive/install actions ask confirmation.",
        }
    }

    /// Cycle through security profiles.
    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::ReadOnly => Self::Assisted,
            Self::Assisted => Self::Autonomous,
            Self::Autonomous => Self::ReadOnly,
        }
    }
}

/// Reasoning effort preference for models that support extended/adaptive thinking.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ReasoningEffort {
    /// Disable deep reasoning for minimum latency / cost.
    None,
    /// Low latency / minimal reasoning tokens.
    Low,
    /// Balanced reasoning depth.
    #[default]
    Medium,
    /// Deep architectural / complex binary reasoning.
    High,
    /// Maximum reasoning depth for frontier reasoning models.
    XHigh,
}

impl ReasoningEffort {
    /// Cycle effort level.
    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::None => Self::Low,
            Self::Low => Self::Medium,
            Self::Medium => Self::High,
            Self::High => Self::XHigh,
            Self::XHigh => Self::None,
        }
    }

    /// Display & API label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::XHigh => "xhigh",
        }
    }
}

/// Preferred assembly syntax for disassembly outputs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum DisasmSyntax {
    /// Intel disassembly syntax (`mov rax, rbx`).
    #[default]
    Intel,
    /// AT&T disassembly syntax (`mov %rbx, %rax`).
    Att,
}

impl DisasmSyntax {
    /// Toggle syntax.
    #[must_use]
    pub const fn toggle(self) -> Self {
        match self {
            Self::Intel => Self::Att,
            Self::Att => Self::Intel,
        }
    }

    /// Display label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Intel => "intel",
            Self::Att => "att",
        }
    }
}

/// Deduplication behavior when importing foreign skills/MCP/plugins.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum DedupStrategy {
    /// Automatically merge or skip duplicates based on deterministic fingerprint.
    #[default]
    MergeOrSkip,
    /// Replace existing connector when ID matches.
    UpdateExisting,
    /// Keep separate with deterministic numeric suffix.
    KeepSeparate,
}

impl DedupStrategy {
    /// Cycle strategy.
    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::MergeOrSkip => Self::UpdateExisting,
            Self::UpdateExisting => Self::KeepSeparate,
            Self::KeepSeparate => Self::MergeOrSkip,
        }
    }

    /// Display label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::MergeOrSkip => "merge-or-skip",
            Self::UpdateExisting => "update-existing",
            Self::KeepSeparate => "keep-separate",
        }
    }
}

/// Visual and accessibility UI preferences.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UiConfig {
    /// Active theme slug (see `theme::ALL_THEMES`).
    #[serde(default = "default_theme")]
    pub theme: String,
    /// Accessibility preset.
    #[serde(default)]
    pub accessibility_mode: AccessibilityMode,
    /// Force pure ASCII glyphs instead of Unicode box/icon chars.
    #[serde(default)]
    pub ascii_only: bool,
    /// Disable animated spinners and transitions.
    #[serde(default)]
    pub reduced_motion: bool,
    /// Compact spacing density.
    #[serde(default)]
    pub compact_density: bool,
    /// Enable mouse click and wheel interaction.
    #[serde(default = "default_true")]
    pub mouse_enabled: bool,
    /// Display live token/context/cost status bar.
    #[serde(default = "default_true")]
    pub show_token_bar: bool,
    /// Display bottom keyboard shortcut bar.
    #[serde(default = "default_true")]
    pub show_keybinds: bool,
    /// Show timestamps on messages.
    #[serde(default = "default_true")]
    pub show_timestamps: bool,
    /// Display reasoning/thinking blocks inline.
    #[serde(default = "default_true")]
    pub show_thinking: bool,
    /// Soft-wrap long lines in chat and output views.
    #[serde(default = "default_true")]
    pub word_wrap: bool,
}

impl Default for UiConfig {
    fn default() -> Self {
        Self {
            theme: default_theme(),
            accessibility_mode: AccessibilityMode::Standard,
            ascii_only: false,
            reduced_motion: false,
            compact_density: false,
            mouse_enabled: true,
            show_token_bar: true,
            show_keybinds: true,
            show_timestamps: true,
            show_thinking: true,
            word_wrap: true,
        }
    }
}

/// Prompt-injection defense level applied to tool outputs and untrusted artifacts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum PromptDefenseMode {
    /// Disable spotlighting & injection scanning (not recommended).
    Off,
    /// Cryptographic spotlighting + stealth-Unicode stripping + taint interlock on high-risk / untrusted-network threats.
    #[default]
    Standard,
    /// Strictest posture: also taints on Suspicious findings from local artifacts/workspace.
    Paranoid,
}

impl PromptDefenseMode {
    /// Cycle defense mode.
    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::Off => Self::Standard,
            Self::Standard => Self::Paranoid,
            Self::Paranoid => Self::Off,
        }
    }

    /// Short display label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Standard => "standard",
            Self::Paranoid => "paranoid",
        }
    }
}

/// Egress secret-redaction policy (DLP) before tool output is sent to an LLM provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case")]
pub enum SecretRedactionMode {
    /// Always redact active host env secrets, configured provider API keys, and PEM private keys (RE-friendly default).
    #[default]
    HostOnly,
    /// Redact host secrets + generic cloud/SaaS API token formats (`sk-`, `ghp_`, `AKIA`, etc.).
    Strict,
    /// Disable redaction ONLY for localhost/Ollama providers; still applies `HostOnly` for cloud providers.
    OffForLocal,
}

impl SecretRedactionMode {
    /// Cycle redaction mode.
    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::HostOnly => Self::Strict,
            Self::Strict => Self::OffForLocal,
            Self::OffForLocal => Self::HostOnly,
        }
    }

    /// Short display label.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::HostOnly => "host-only",
            Self::Strict => "strict",
            Self::OffForLocal => "off-for-local",
        }
    }
}

/// Agent behavior, safety, and token budget settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentConfig {
    /// Default security profile for new conversations.
    #[serde(default)]
    pub security_profile: SecurityProfile,
    /// Maximum tool-call loop iterations per user turn.
    #[serde(default = "default_max_steps")]
    pub max_steps_per_turn: usize,
    /// Maximum bytes returned to LLM per tool output (saves tokens!).
    #[serde(default = "default_max_tool_bytes")]
    pub max_tool_output_bytes: usize,
    /// Context occupancy % that triggers compaction recommendation/auto-compact.
    #[serde(default = "default_compact_pct")]
    pub auto_compact_threshold_pct: u8,
    /// Enforce LeanREA evidence discipline (`[SEEN]` / `[INFERRED]` / `[UNKNOWN]`).
    #[serde(default = "default_true")]
    pub evidence_strict_mode: bool,
    /// Automatically stage target binaries as isolated copies before extraction/inspection.
    #[serde(default = "default_true")]
    pub auto_sandbox_copy: bool,
    /// Sampling temperature (`0.0` to `2.0`).
    #[serde(default = "default_temperature")]
    pub temperature: f32,
    /// Maximum completion tokens requested per LLM call.
    #[serde(default = "default_max_output_tokens")]
    pub max_output_tokens: u32,
    /// Reasoning effort level.
    #[serde(default)]
    pub reasoning_effort: ReasoningEffort,
    /// Enable provider prompt-caching markers when supported.
    #[serde(default = "default_true")]
    pub prompt_caching: bool,
    /// Prompt-injection defense & cryptographic spotlighting mode.
    #[serde(default)]
    pub prompt_injection_defense: PromptDefenseMode,
    /// Egress secret redaction (DLP) policy.
    #[serde(default)]
    pub secret_redaction: SecretRedactionMode,
    /// Automatically prune stale bulky tool outputs into sandbox pointers when context grows.
    #[serde(default = "default_true")]
    pub auto_prune_tool_outputs: bool,
    /// Skip redundant identical read-only tool calls within a turn to save tokens & prevent loops.
    #[serde(default = "default_true")]
    pub duplicate_call_guard: bool,
    /// Number of recent tool results kept verbatim during observation-masking micro-compaction.
    #[serde(default = "default_keep_recent_tools")]
    pub keep_recent_tool_results: usize,
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            security_profile: SecurityProfile::Assisted,
            max_steps_per_turn: default_max_steps(),
            max_tool_output_bytes: default_max_tool_bytes(),
            auto_compact_threshold_pct: default_compact_pct(),
            evidence_strict_mode: true,
            auto_sandbox_copy: true,
            temperature: default_temperature(),
            max_output_tokens: default_max_output_tokens(),
            reasoning_effort: ReasoningEffort::Medium,
            prompt_caching: true,
            prompt_injection_defense: PromptDefenseMode::Standard,
            secret_redaction: SecretRedactionMode::HostOnly,
            auto_prune_tool_outputs: true,
            duplicate_call_guard: true,
            keep_recent_tool_results: default_keep_recent_tools(),
        }
    }
}

/// Reverse-engineering engine and tool setup settings.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReConfig {
    /// Optional custom root directory for isolated target extractions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sandbox_root: Option<PathBuf>,
    /// Preferred disassembly syntax.
    #[serde(default)]
    pub disasm_syntax: DisasmSyntax,
    /// Default minimum length for string extraction.
    #[serde(default = "default_min_string_len")]
    pub min_string_len: usize,
    /// Default cap on strings/symbols returned in triage preview.
    #[serde(default = "default_max_preview_items")]
    pub max_preview_items: usize,
    /// Prefer batched/parallel recon probes.
    #[serde(default = "default_true")]
    pub parallel_recon: bool,
    /// Whether the interactive first-run setup wizard has completed.
    #[serde(default)]
    pub setup_completed: bool,
}

impl Default for ReConfig {
    fn default() -> Self {
        Self {
            sandbox_root: None,
            disasm_syntax: DisasmSyntax::Intel,
            min_string_len: default_min_string_len(),
            max_preview_items: default_max_preview_items(),
            parallel_recon: true,
            setup_completed: false,
        }
    }
}

/// Unified connector configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectorSettings {
    /// Connectors enabled by default when starting a fresh conversation.
    #[serde(default = "default_enabled_connectors")]
    pub default_enabled: BTreeSet<String>,
    /// Automatically scan `connectors/inbox/` and convert foreign skills/MCP/plugins.
    #[serde(default = "default_true")]
    pub auto_import_inbox: bool,
    /// How duplicate competencies are resolved on import.
    #[serde(default)]
    pub dedup_strategy: DedupStrategy,
}

impl Default for ConnectorSettings {
    fn default() -> Self {
        Self {
            default_enabled: default_enabled_connectors(),
            auto_import_inbox: true,
            dedup_strategy: DedupStrategy::MergeOrSkip,
        }
    }
}

/// Complete merged `reforge` configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    /// Active default provider ID.
    #[serde(default = "default_provider_id")]
    pub active_provider: String,
    /// Optional explicit model override (falls back to provider's `default_model`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_model: Option<String>,
    /// Registered LLM providers keyed by ID.
    #[serde(default = "default_providers")]
    pub providers: BTreeMap<String, ProviderConfig>,
    /// Visual and accessibility preferences.
    #[serde(default)]
    pub ui: UiConfig,
    /// Agent execution and safety settings.
    #[serde(default)]
    pub agent: AgentConfig,
    /// Reverse-engineering engine settings.
    #[serde(default)]
    pub re: ReConfig,
    /// Unified connector settings.
    #[serde(default)]
    pub connectors: ConnectorSettings,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            active_provider: default_provider_id(),
            active_model: None,
            providers: default_providers(),
            ui: UiConfig::default(),
            agent: AgentConfig::default(),
            re: ReConfig::default(),
            connectors: ConnectorSettings::default(),
        }
    }
}

impl AppConfig {
    /// Return the currently selected provider configuration, falling back to
    /// the first registered provider if `active_provider` is missing.
    #[must_use]
    pub fn current_provider(&self) -> Option<&ProviderConfig> {
        self.providers
            .get(&self.active_provider)
            .or_else(|| self.providers.values().next())
    }

    /// Return the active model name.
    #[must_use]
    pub fn current_model(&self) -> String {
        if let Some(ref m) = self.active_model
            && !m.trim().is_empty()
        {
            return m.clone();
        }
        self.current_provider()
            .map(|p| p.default_model.clone())
            .unwrap_or_else(|| "gpt-6.2-sol".to_owned())
    }

    /// Apply a dot-path key/value assignment (used by `reforge config set`).
    ///
    /// # Errors
    /// Returns `ReforgeError::Config` if the key is unknown or the value cannot be parsed.
    pub fn set_by_key(&mut self, key: &str, value: &str) -> Result<()> {
        match key {
            "active_provider" => {
                if !self.providers.contains_key(value) {
                    return Err(ReforgeError::Config(format!(
                        "unknown provider '{value}'; available: {}",
                        self.providers.keys().cloned().collect::<Vec<_>>().join(", ")
                    )));
                }
                self.active_provider = value.to_owned();
                self.active_model = None;
            }
            "active_model" => {
                self.active_model = if value.is_empty() {
                    None
                } else {
                    Some(value.to_owned())
                };
            }
            "ui.theme" => self.ui.theme = value.to_owned(),
            "ui.ascii_only" => self.ui.ascii_only = parse_bool(key, value)?,
            "ui.reduced_motion" => self.ui.reduced_motion = parse_bool(key, value)?,
            "ui.compact_density" => self.ui.compact_density = parse_bool(key, value)?,
            "ui.mouse_enabled" => self.ui.mouse_enabled = parse_bool(key, value)?,
            "ui.show_token_bar" => self.ui.show_token_bar = parse_bool(key, value)?,
            "ui.show_keybinds" => self.ui.show_keybinds = parse_bool(key, value)?,
            "ui.show_timestamps" => self.ui.show_timestamps = parse_bool(key, value)?,
            "ui.show_thinking" => self.ui.show_thinking = parse_bool(key, value)?,
            "ui.word_wrap" => self.ui.word_wrap = parse_bool(key, value)?,
            "ui.accessibility_mode" => {
                self.ui.accessibility_mode = match value.to_ascii_lowercase().as_str() {
                    "standard" => AccessibilityMode::Standard,
                    "high-contrast" | "high_contrast" => AccessibilityMode::HighContrast,
                    "screen-reader" | "screen_reader" => AccessibilityMode::ScreenReader,
                    _ => {
                        return Err(ReforgeError::Config(format!(
                            "invalid accessibility_mode '{value}' (expected standard|high-contrast|screen-reader)"
                        )));
                    }
                };
            }
            "agent.security_profile" => {
                self.agent.security_profile = match value.to_ascii_lowercase().as_str() {
                    "read-only" | "readonly" => SecurityProfile::ReadOnly,
                    "assisted" => SecurityProfile::Assisted,
                    "autonomous" | "auto" => SecurityProfile::Autonomous,
                    _ => {
                        return Err(ReforgeError::Config(format!(
                            "invalid security_profile '{value}' (expected read-only|assisted|autonomous)"
                        )));
                    }
                };
            }
            "agent.max_steps_per_turn" => {
                self.agent.max_steps_per_turn = value.parse().map_err(|_| {
                    ReforgeError::Config(format!("invalid usize for {key}: '{value}'"))
                })?;
            }
            "agent.max_tool_output_bytes" => {
                self.agent.max_tool_output_bytes = value.parse().map_err(|_| {
                    ReforgeError::Config(format!("invalid usize for {key}: '{value}'"))
                })?;
            }
            "agent.auto_compact_threshold_pct" => {
                let pct: u8 = value.parse().map_err(|_| {
                    ReforgeError::Config(format!("invalid percentage for {key}: '{value}'"))
                })?;
                self.agent.auto_compact_threshold_pct = pct.clamp(30, 95);
            }
            "agent.evidence_strict_mode" => {
                self.agent.evidence_strict_mode = parse_bool(key, value)?;
            }
            "agent.auto_sandbox_copy" => {
                self.agent.auto_sandbox_copy = parse_bool(key, value)?;
            }
            "agent.temperature" => {
                let temp: f32 = value.parse().map_err(|_| {
                    ReforgeError::Config(format!("invalid float for {key}: '{value}'"))
                })?;
                self.agent.temperature = temp.clamp(0.0, 2.0);
            }
            "agent.max_output_tokens" => {
                self.agent.max_output_tokens = value.parse().map_err(|_| {
                    ReforgeError::Config(format!("invalid u32 for {key}: '{value}'"))
                })?;
            }
            "agent.reasoning_effort" => {
                self.agent.reasoning_effort = match value.to_ascii_lowercase().as_str() {
                    "none" | "off" => ReasoningEffort::None,
                    "low" => ReasoningEffort::Low,
                    "medium" | "med" => ReasoningEffort::Medium,
                    "high" => ReasoningEffort::High,
                    "xhigh" | "extra" | "max" => ReasoningEffort::XHigh,
                    _ => {
                        return Err(ReforgeError::Config(format!(
                            "invalid reasoning_effort '{value}' (expected none|low|medium|high|xhigh)"
                        )));
                    }
                };
            }
            "agent.prompt_caching" => {
                self.agent.prompt_caching = parse_bool(key, value)?;
            }
            "agent.prompt_injection_defense" => {
                self.agent.prompt_injection_defense = match value.to_ascii_lowercase().as_str() {
                    "off" => PromptDefenseMode::Off,
                    "standard" => PromptDefenseMode::Standard,
                    "paranoid" | "strict" => PromptDefenseMode::Paranoid,
                    _ => {
                        return Err(ReforgeError::Config(format!(
                            "invalid prompt_injection_defense '{value}' (expected off|standard|paranoid)"
                        )));
                    }
                };
            }
            "agent.secret_redaction" => {
                self.agent.secret_redaction = match value.to_ascii_lowercase().as_str() {
                    "host-only" | "host_only" | "host" => SecretRedactionMode::HostOnly,
                    "strict" => SecretRedactionMode::Strict,
                    "off-for-local" | "off_for_local" | "local-off" => {
                        SecretRedactionMode::OffForLocal
                    }
                    _ => {
                        return Err(ReforgeError::Config(format!(
                            "invalid secret_redaction '{value}' (expected host-only|strict|off-for-local)"
                        )));
                    }
                };
            }
            "agent.auto_prune_tool_outputs" => {
                self.agent.auto_prune_tool_outputs = parse_bool(key, value)?;
            }
            "agent.duplicate_call_guard" => {
                self.agent.duplicate_call_guard = parse_bool(key, value)?;
            }
            "agent.keep_recent_tool_results" => {
                let n: usize = value.parse().map_err(|_| {
                    ReforgeError::Config(format!("invalid usize for {key}: '{value}'"))
                })?;
                self.agent.keep_recent_tool_results = n.clamp(2, 24);
            }
            "re.min_string_len" => {
                self.re.min_string_len = value.parse().map_err(|_| {
                    ReforgeError::Config(format!("invalid usize for {key}: '{value}'"))
                })?;
            }
            "re.max_preview_items" => {
                self.re.max_preview_items = value.parse().map_err(|_| {
                    ReforgeError::Config(format!("invalid usize for {key}: '{value}'"))
                })?;
            }
            "re.setup_completed" => {
                self.re.setup_completed = parse_bool(key, value)?;
            }
            _ if key.starts_with("providers.") => {
                let parts: Vec<&str> = key.split('.').collect();
                if parts.len() != 3 {
                    return Err(ReforgeError::Config(format!(
                        "provider key must be providers.<id>.<field>, got '{key}'"
                    )));
                }
                let prov = self.providers.get_mut(parts[1]).ok_or_else(|| {
                    ReforgeError::Config(format!("provider '{}' not found", parts[1]))
                })?;
                match parts[2] {
                    "base_url" => prov.base_url = value.trim_end_matches('/').to_owned(),
                    "api_key_env" => prov.api_key_env = value.to_owned(),
                    "api_key" => {
                        prov.api_key = if value.is_empty() {
                            None
                        } else {
                            Some(value.to_owned())
                        };
                    }
                    "default_model" => prov.default_model = value.to_owned(),
                    "timeout_secs" => {
                        prov.timeout_secs = value.parse().map_err(|_| {
                            ReforgeError::Config(format!("invalid u64 for {key}: '{value}'"))
                        })?;
                    }
                    "context_window" => {
                        prov.context_window = value.parse().map_err(|_| {
                            ReforgeError::Config(format!("invalid usize for {key}: '{value}'"))
                        })?;
                    }
                    other => {
                        return Err(ReforgeError::Config(format!(
                            "unsupported provider field '{other}'"
                        )));
                    }
                }
            }
            _ => {
                return Err(ReforgeError::Config(format!("unknown config key '{key}'")));
            }
        }
        Ok(())
    }

    /// Return a redacted copy safe for displaying or logging (hides inline API keys).
    #[must_use]
    pub fn redacted_clone(&self) -> Self {
        let mut copy = self.clone();
        for prov in copy.providers.values_mut() {
            if prov.api_key.as_deref().is_some_and(|k| !k.is_empty()) {
                prov.api_key = Some("***REDACTED***".to_owned());
            }
        }
        copy
    }

    /// Audit the effective configuration for retired/legacy cloud models or stale
    /// preset settings inherited from an older `config.toml` on disk.
    ///
    /// Strictly non-destructive: never mutates the user's configuration and skips
    /// local/self-hosted providers (Ollama, LM Studio, localhost endpoints).
    #[must_use]
    pub fn audit_legacy_config(&self) -> Vec<ConfigMigrationWarning> {
        let defaults = default_providers();
        let mut warnings = Vec::new();

        let is_local_provider = |p: &ProviderConfig| -> bool {
            p.protocol == ProviderProtocol::Ollama
                || p.base_url.contains("127.0.0.1")
                || p.base_url.contains("localhost")
        };

        // 1. Check explicit active_model override when targeting a cloud (or TokenCraft) provider.
        if let Some(ref active_m) = self.active_model {
            let trimmed = active_m.trim();
            let active_is_cloud_routed = self
                .current_provider()
                .is_none_or(|p| p.id == "tokencraft" || !is_local_provider(p));
            if !trimmed.is_empty() && active_is_cloud_routed && is_legacy_or_retired_model(trimmed) {
                warnings.push(ConfigMigrationWarning {
                    target: "active_model".to_owned(),
                    detail: format!(
                        "Active model override `{trimmed}` is a legacy or retired cloud model."
                    ),
                    suggestion: "Run `reforge config set active_model \"\"` to use the provider default, or pick a current model in F3 Settings / `--model`.".to_owned(),
                });
            }
        }

        // 2. Check configured providers for retired defaults or stale built-in protocol/headers.
        for (id, prov) in &self.providers {
            if id != "tokencraft" && is_local_provider(prov) {
                continue;
            }

            if is_legacy_or_retired_model(&prov.default_model) {
                let suggestion = if let Some(preset) = defaults.get(id) {
                    format!(
                        "Run `reforge config set providers.{id}.default_model {}` (or edit in F3 Settings).",
                        preset.default_model
                    )
                } else {
                    format!("Update `providers.{id}.default_model` in F3 Settings.")
                };
                warnings.push(ConfigMigrationWarning {
                    target: format!("providers.{id}.default_model"),
                    detail: format!(
                        "Provider `{id}` default model `{}` is a legacy or retired cloud model.",
                        prov.default_model
                    ),
                    suggestion,
                });
            }

            if id == "openai"
                && prov.base_url == "https://api.openai.com/v1"
                && prov.protocol == ProviderProtocol::OpenAiChat
            {
                warnings.push(ConfigMigrationWarning {
                    target: "providers.openai.protocol".to_owned(),
                    detail: "OpenAI preset still uses legacy Chat Completions protocol instead of OpenAI Responses API.".to_owned(),
                    suggestion: "Switch `openai` protocol to OpenAI Responses API in F3 Settings, or run `reforge config reset --scope user` (keep keys in env vars).".to_owned(),
                });
            }

            if id == "openrouter"
                && prov
                    .extra_headers
                    .get("HTTP-Referer")
                    .map(String::as_str)
                    == Some("https://github.com/reforge-cli/reforge")
            {
                warnings.push(ConfigMigrationWarning {
                    target: "providers.openrouter.extra_headers".to_owned(),
                    detail: "OpenRouter preset retains a legacy `HTTP-Referer` header from an older config.toml.".to_owned(),
                    suggestion: "Update `HTTP-Referer` to `https://github.com/atrisorb/reforge` or reset user defaults.".to_owned(),
                });
            }
        }

        warnings
    }
}

/// Non-destructive advisory for legacy/retired models or stale provider
/// settings inherited from an existing `config.toml` on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigMigrationWarning {
    /// Affected provider ID or `"active_model"`.
    pub target: String,
    /// Concise description of the outdated setting.
    pub detail: String,
    /// Non-destructive actionable command or hint.
    pub suggestion: String,
}

/// Returns `true` if `model` matches a known legacy or retired cloud LLM identifier
/// (handling optional `provider/` prefixes such as `openai/...` or `anthropic/...`).
#[must_use]
pub fn is_legacy_or_retired_model(model: &str) -> bool {
    let norm = model.trim().to_ascii_lowercase();
    if norm.is_empty() {
        return false;
    }
    let base = norm.rsplit('/').next().unwrap_or(norm.as_str());

    // OpenAI retired / legacy
    if base == "gpt-4"
        || base.starts_with("gpt-3.5")
        || base.starts_with("gpt-4-")
        || base.starts_with("gpt-4o")
        || base.starts_with("gpt-4.1")
        || base == "o1"
        || base.starts_with("o1-")
        || base == "o3"
        || base.starts_with("o3-")
        || base.starts_with("o4-mini")
    {
        return true;
    }

    // Anthropic retired / legacy (matches 2/3/3.5/3.7 and 4.x generations, not 5.x)
    if base.starts_with("claude-2")
        || base.starts_with("claude-3")
        || base.starts_with("claude-sonnet-4")
        || base.starts_with("claude-opus-4")
        || base.starts_with("claude-haiku-4")
    {
        return true;
    }

    // Google Gemini retired / legacy
    if base.starts_with("gemini-1.0")
        || base.starts_with("gemini-1.5")
        || base.starts_with("gemini-2.0")
        || base.starts_with("gemini-2.5")
    {
        return true;
    }

    // DeepSeek legacy aliases (do not match deepseek-v4*, deepseek-flash*, deepseek-r1*)
    if base == "deepseek-chat"
        || base == "deepseek-reasoner"
        || base == "deepseek-coder"
        || base.starts_with("deepseek-v2")
        || base.starts_with("deepseek-v3")
    {
        return true;
    }

    // xAI Grok legacy
    if base == "grok-1"
        || base == "grok-2"
        || base == "grok-3"
        || base.starts_with("grok-1-")
        || base.starts_with("grok-2-")
        || base.starts_with("grok-3-")
    {
        return true;
    }

    // Groq retired checkpoints
    matches!(
        base,
        "llama3-70b-8192"
            | "llama3-8b-8192"
            | "mixtral-8x7b-32768"
            | "gemma-7b-it"
            | "gemma2-9b-it"
    )
}

/// Manages User-scope and Project-scope directories and layered TOML loading/saving.
#[derive(Debug, Clone)]
pub struct ConfigManager {
    /// Global user config root (e.g. `~/.config/reforge`).
    pub user_dir: PathBuf,
    /// Project config root (`.reforge` in project root or CWD).
    pub project_dir: PathBuf,
    /// Whether a `.reforge/config.toml` file currently exists.
    pub project_config_exists: bool,
    /// Whether a user `config.toml` currently exists.
    pub user_config_exists: bool,
}

impl ConfigManager {
    /// Discover standard OS User Scope and Project Scope directories for `cwd`.
    #[must_use]
    pub fn discover(cwd: &Path) -> Self {
        let user_dir = std::env::var_os("REFORGE_HOME")
            .map(PathBuf::from)
            .or_else(|| dirs::config_dir().map(|d| d.join("reforge")))
            .unwrap_or_else(|| cwd.join(".reforge-user"));

        let project_root = find_project_root(cwd).unwrap_or_else(|| cwd.to_path_buf());
        let project_dir = project_root.join(".reforge");
        let project_config_exists = project_dir.join("config.toml").is_file();
        let user_config_exists = user_dir.join("config.toml").is_file();

        Self {
            user_dir,
            project_dir,
            project_config_exists,
            user_config_exists,
        }
    }

    /// Path to `config.toml` for the requested scope.
    #[must_use]
    pub fn config_path(&self, scope: ConfigScope) -> PathBuf {
        match scope {
            ConfigScope::User => self.user_dir.join("config.toml"),
            ConfigScope::Project => self.project_dir.join("config.toml"),
        }
    }

    /// Path to connectors directory for the requested scope.
    #[must_use]
    pub fn connectors_dir(&self, scope: ConfigScope) -> PathBuf {
        match scope {
            ConfigScope::User => self.user_dir.join("connectors"),
            ConfigScope::Project => self.project_dir.join("connectors"),
        }
    }

    /// Path to sessions directory (user scope by default, or project if initialized).
    #[must_use]
    pub fn sessions_dir(&self, scope: ConfigScope) -> PathBuf {
        match scope {
            ConfigScope::User => self.user_dir.join("sessions"),
            ConfigScope::Project => self.project_dir.join("sessions"),
        }
    }

    /// Load and merge `Default <- User <- Project <- Env`.
    ///
    /// # Errors
    /// Returns an error if an existing TOML config file is malformed.
    pub fn load(&self) -> Result<AppConfig> {
        let mut merged = toml::Value::try_from(AppConfig::default())?;

        let user_path = self.config_path(ConfigScope::User);
        if user_path.is_file() {
            let raw = std::fs::read_to_string(&user_path)?;
            let user_val: toml::Value = toml::from_str(&raw)?;
            merge_toml(&mut merged, user_val);
        }

        let project_path = self.config_path(ConfigScope::Project);
        if project_path.is_file() {
            let raw = std::fs::read_to_string(&project_path)?;
            let proj_val: toml::Value = toml::from_str(&raw)?;
            merge_toml(&mut merged, proj_val);
        }

        let mut cfg: AppConfig = merged.try_into()?;
        apply_env_overrides(&mut cfg);
        Ok(cfg)
    }

    /// Save configuration to either User Scope or Project Scope.
    ///
    /// # Errors
    /// Returns an error if directories cannot be created or file writing fails.
    pub fn save(&mut self, cfg: &AppConfig, scope: ConfigScope) -> Result<PathBuf> {
        let path = self.config_path(scope);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let serialized = toml::to_string_pretty(cfg)?;
        std::fs::write(&path, serialized)?;
        match scope {
            ConfigScope::User => self.user_config_exists = true,
            ConfigScope::Project => self.project_config_exists = true,
        }
        Ok(path)
    }

    /// Reset a scope's config file to defaults.
    ///
    /// # Errors
    /// Returns an error if writing fails.
    pub fn reset(&mut self, scope: ConfigScope) -> Result<AppConfig> {
        let defaults = AppConfig::default();
        self.save(&defaults, scope)?;
        Ok(defaults)
    }
}

/// Curated universal provider presets ready out of the box.
#[must_use]
pub fn default_providers() -> BTreeMap<String, ProviderConfig> {
    let presets = vec![
        ProviderConfig {
            id: "openai".to_owned(),
            name: "OpenAI (Responses API)".to_owned(),
            protocol: ProviderProtocol::OpenAiResponses,
            base_url: "https://api.openai.com/v1".to_owned(),
            api_key_env: "OPENAI_API_KEY".to_owned(),
            api_key: None,
            default_model: "gpt-6.2-sol".to_owned(),
            models: vec![
                "gpt-6.2-sol".to_owned(),
                "gpt-6.2-astra".to_owned(),
                "gpt-6-luna".to_owned(),
                "gpt-6.1-terra".to_owned(),
                "gpt-5.4".to_owned(),
                "gpt-5.4-mini".to_owned(),
            ],
            extra_headers: BTreeMap::new(),
            timeout_secs: 120,
            max_retries: 3,
            supports_tools: true,
            supports_streaming: true,
            supports_prompt_caching: true,
            context_window: 1_000_000,
        },
        ProviderConfig {
            id: "anthropic".to_owned(),
            name: "Anthropic Claude".to_owned(),
            protocol: ProviderProtocol::Anthropic,
            base_url: "https://api.anthropic.com".to_owned(),
            api_key_env: "ANTHROPIC_API_KEY".to_owned(),
            api_key: None,
            default_model: "claude-sonnet-5-5".to_owned(),
            models: vec![
                "claude-sonnet-5-5".to_owned(),
                "claude-opus-5-5".to_owned(),
                "claude-haiku-5-5".to_owned(),
                "claude-fable-5-2".to_owned(),
            ],
            extra_headers: BTreeMap::new(),
            timeout_secs: 120,
            max_retries: 3,
            supports_tools: true,
            supports_streaming: true,
            supports_prompt_caching: true,
            context_window: 1_000_000,
        },
        ProviderConfig {
            id: "gemini".to_owned(),
            name: "Google Gemini".to_owned(),
            protocol: ProviderProtocol::GoogleGemini,
            base_url: "https://generativelanguage.googleapis.com/v1beta".to_owned(),
            api_key_env: "GEMINI_API_KEY".to_owned(),
            api_key: None,
            default_model: "gemini-4-neon".to_owned(),
            models: vec![
                "gemini-4-neon".to_owned(),
                "gemini-4-carbon".to_owned(),
                "gemini-4-hydrogen".to_owned(),
                "gemini-3.8-flash".to_owned(),
            ],
            extra_headers: BTreeMap::new(),
            timeout_secs: 120,
            max_retries: 3,
            supports_tools: true,
            supports_streaming: true,
            supports_prompt_caching: true,
            context_window: 1_000_000,
        },
        ProviderConfig {
            id: "openrouter".to_owned(),
            name: "OpenRouter (Universal)".to_owned(),
            protocol: ProviderProtocol::OpenAiChat,
            base_url: "https://openrouter.ai/api/v1".to_owned(),
            api_key_env: "OPENROUTER_API_KEY".to_owned(),
            api_key: None,
            default_model: "anthropic/claude-sonnet-5.5".to_owned(),
            models: vec![
                "anthropic/claude-sonnet-5.5".to_owned(),
                "openai/gpt-6.2-sol".to_owned(),
                "google/gemini-4-neon".to_owned(),
                "deepseek/deepseek-v4-pro".to_owned(),
                "x-ai/grok-4.7".to_owned(),
            ],
            extra_headers: BTreeMap::from([
                ("HTTP-Referer".to_owned(), "https://github.com/atrisorb/reforge".to_owned()),
                ("X-Title".to_owned(), "reforge RE CLI".to_owned()),
            ]),
            timeout_secs: 120,
            max_retries: 3,
            supports_tools: true,
            supports_streaming: true,
            supports_prompt_caching: true,
            context_window: 1_000_000,
        },
        ProviderConfig {
            id: "deepseek".to_owned(),
            name: "DeepSeek".to_owned(),
            protocol: ProviderProtocol::OpenAiChat,
            base_url: "https://api.deepseek.com".to_owned(),
            api_key_env: "DEEPSEEK_API_KEY".to_owned(),
            api_key: None,
            default_model: "deepseek-v4-pro".to_owned(),
            models: vec!["deepseek-v4-pro".to_owned(), "deepseek-flash".to_owned()],
            extra_headers: BTreeMap::new(),
            timeout_secs: 120,
            max_retries: 3,
            supports_tools: true,
            supports_streaming: true,
            supports_prompt_caching: true,
            context_window: 1_000_000,
        },
        ProviderConfig {
            id: "xai".to_owned(),
            name: "xAI Grok".to_owned(),
            protocol: ProviderProtocol::OpenAiChat,
            base_url: "https://api.x.ai/v1".to_owned(),
            api_key_env: "XAI_API_KEY".to_owned(),
            api_key: None,
            default_model: "grok-4.7".to_owned(),
            models: vec![
                "grok-4.7".to_owned(),
                "grok-build-0.1".to_owned(),
                "grok-4.3".to_owned(),
            ],
            extra_headers: BTreeMap::new(),
            timeout_secs: 120,
            max_retries: 3,
            supports_tools: true,
            supports_streaming: true,
            supports_prompt_caching: true,
            context_window: 500_000,
        },
        ProviderConfig {
            id: "mistral".to_owned(),
            name: "Mistral AI".to_owned(),
            protocol: ProviderProtocol::OpenAiChat,
            base_url: "https://api.mistral.ai/v1".to_owned(),
            api_key_env: "MISTRAL_API_KEY".to_owned(),
            api_key: None,
            default_model: "mistral-large-latest".to_owned(),
            models: vec![
                "mistral-large-latest".to_owned(),
                "devstral-latest".to_owned(),
                "codestral-latest".to_owned(),
                "mistral-small-latest".to_owned(),
            ],
            extra_headers: BTreeMap::new(),
            timeout_secs: 120,
            max_retries: 3,
            supports_tools: true,
            supports_streaming: true,
            supports_prompt_caching: false,
            context_window: 256_000,
        },
        ProviderConfig {
            id: "groq".to_owned(),
            name: "Groq".to_owned(),
            protocol: ProviderProtocol::OpenAiChat,
            base_url: "https://api.groq.com/openai/v1".to_owned(),
            api_key_env: "GROQ_API_KEY".to_owned(),
            api_key: None,
            default_model: "openai/gpt-oss-120b".to_owned(),
            models: vec![
                "openai/gpt-oss-120b".to_owned(),
                "openai/gpt-oss-20b".to_owned(),
                "llama-3.3-70b-versatile".to_owned(),
                "llama-3.1-8b-instant".to_owned(),
            ],
            extra_headers: BTreeMap::new(),
            timeout_secs: 90,
            max_retries: 3,
            supports_tools: true,
            supports_streaming: true,
            supports_prompt_caching: false,
            context_window: 131_072,
        },
        ProviderConfig {
            id: "ollama".to_owned(),
            name: "Ollama (Local)".to_owned(),
            protocol: ProviderProtocol::Ollama,
            base_url: "http://127.0.0.1:11434".to_owned(),
            api_key_env: String::new(),
            api_key: None,
            default_model: "qwen3-coder:30b".to_owned(),
            models: vec![
                "qwen3-coder:30b".to_owned(),
                "qwen3.5:9b".to_owned(),
                "devstral:24b".to_owned(),
                "deepseek-r1:14b".to_owned(),
            ],
            extra_headers: BTreeMap::new(),
            timeout_secs: 300,
            max_retries: 1,
            supports_tools: true,
            supports_streaming: true,
            supports_prompt_caching: false,
            context_window: 128_000,
        },
        ProviderConfig {
            id: "lmstudio".to_owned(),
            name: "LM Studio / Local OpenAI".to_owned(),
            protocol: ProviderProtocol::OpenAiChat,
            base_url: "http://127.0.0.1:1234/v1".to_owned(),
            api_key_env: String::new(),
            api_key: Some("lm-studio".to_owned()),
            default_model: "local-model".to_owned(),
            models: vec!["local-model".to_owned()],
            extra_headers: BTreeMap::new(),
            timeout_secs: 300,
            max_retries: 1,
            supports_tools: true,
            supports_streaming: true,
            supports_prompt_caching: false,
            context_window: 128_000,
        },
        ProviderConfig {
            id: "tokencraft".to_owned(),
            name: "ArtCraft TokenCraft Gateway".to_owned(),
            protocol: ProviderProtocol::OpenAiChat,
            base_url: "http://127.0.0.1:4000/v1".to_owned(),
            api_key_env: "TOKENCRAFT_API_KEY".to_owned(),
            api_key: None,
            default_model: "anthropic/claude-sonnet-5-5".to_owned(),
            models: vec![
                "anthropic/claude-sonnet-5-5".to_owned(),
                "openai/gpt-6.2-sol".to_owned(),
                "google/gemini-4-neon".to_owned(),
            ],
            extra_headers: BTreeMap::new(),
            timeout_secs: 120,
            max_retries: 3,
            supports_tools: true,
            supports_streaming: true,
            supports_prompt_caching: true,
            context_window: 1_000_000,
        },
        ProviderConfig {
            id: "custom-openai".to_owned(),
            name: "Custom OpenAI Compatible".to_owned(),
            protocol: ProviderProtocol::OpenAiChat,
            base_url: "http://127.0.0.1:8000/v1".to_owned(),
            api_key_env: "CUSTOM_OPENAI_API_KEY".to_owned(),
            api_key: None,
            default_model: "default".to_owned(),
            models: vec!["default".to_owned()],
            extra_headers: BTreeMap::new(),
            timeout_secs: 120,
            max_retries: 2,
            supports_tools: true,
            supports_streaming: true,
            supports_prompt_caching: false,
            context_window: 256_000,
        },
        ProviderConfig {
            id: "custom-anthropic".to_owned(),
            name: "Custom Anthropic Compatible".to_owned(),
            protocol: ProviderProtocol::Anthropic,
            base_url: "http://127.0.0.1:8080".to_owned(),
            api_key_env: "CUSTOM_ANTHROPIC_API_KEY".to_owned(),
            api_key: None,
            default_model: "claude-sonnet-5-5".to_owned(),
            models: vec![
                "claude-sonnet-5-5".to_owned(),
                "claude-opus-5-5".to_owned(),
            ],
            extra_headers: BTreeMap::new(),
            timeout_secs: 120,
            max_retries: 2,
            supports_tools: true,
            supports_streaming: true,
            supports_prompt_caching: true,
            context_window: 1_000_000,
        },
    ];

    presets.into_iter().map(|p| (p.id.clone(), p)).collect()
}

fn find_project_root(start: &Path) -> Option<PathBuf> {
    let mut current = Some(start);
    while let Some(dir) = current {
        if dir.join(".reforge").is_dir() || dir.join(".git").exists() {
            return Some(dir.to_path_buf());
        }
        current = dir.parent();
    }
    None
}

fn merge_toml(base: &mut toml::Value, overlay: toml::Value) {
    match (base, overlay) {
        (toml::Value::Table(base_map), toml::Value::Table(overlay_map)) => {
            for (k, v) in overlay_map {
                match base_map.get_mut(&k) {
                    Some(existing) => merge_toml(existing, v),
                    None => {
                        base_map.insert(k, v);
                    }
                }
            }
        }
        (slot, new_val) => *slot = new_val,
    }
}

fn apply_env_overrides(cfg: &mut AppConfig) {
    if let Ok(prov) = std::env::var("REFORGE_PROVIDER")
        && cfg.providers.contains_key(&prov)
    {
        cfg.active_provider = prov;
    }
    if let Ok(model) = std::env::var("REFORGE_MODEL")
        && !model.trim().is_empty()
    {
        cfg.active_model = Some(model);
    }
    if let Ok(theme) = std::env::var("REFORGE_THEME")
        && !theme.trim().is_empty()
    {
        cfg.ui.theme = theme;
    }
    if std::env::var_os("NO_COLOR").is_some() {
        cfg.ui.theme = "monochrome".to_owned();
    }
}

fn parse_bool(key: &str, value: &str) -> Result<bool> {
    match value.to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Ok(true),
        "false" | "0" | "no" | "off" => Ok(false),
        _ => Err(ReforgeError::Config(format!(
            "invalid boolean for {key}: '{value}'"
        ))),
    }
}

fn default_provider_id() -> String {
    "openai".to_owned()
}
fn default_theme() -> String {
    "obsidian".to_owned()
}
fn default_timeout_secs() -> u64 {
    120
}
fn default_max_retries() -> u32 {
    3
}
fn default_context_window() -> usize {
    256_000
}
fn default_true() -> bool {
    true
}
fn default_max_steps() -> usize {
    16
}
fn default_max_tool_bytes() -> usize {
    16_384
}
fn default_compact_pct() -> u8 {
    75
}
fn default_keep_recent_tools() -> usize {
    6
}
fn default_temperature() -> f32 {
    0.2
}
fn default_max_output_tokens() -> u32 {
    16_384
}
fn default_min_string_len() -> usize {
    6
}
fn default_max_preview_items() -> usize {
    120
}
fn default_enabled_connectors() -> BTreeSet<String> {
    BTreeSet::from([
        "leanrea-core".to_owned(),
        "native-binary-re".to_owned(),
        "context7-docs".to_owned(),
        "driftwatch-re".to_owned(),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn layered_user_and_project_config_merges_cleanly() -> Result<()> {
        let dir = tempdir()?;
        let user_dir = dir.path().join("user");
        let project_dir = dir.path().join("project").join(".reforge");
        let mut mgr = ConfigManager {
            user_dir,
            project_dir,
            project_config_exists: false,
            user_config_exists: false,
        };

        let mut user_cfg = AppConfig::default();
        user_cfg.ui.theme = "nord".to_owned();
        user_cfg.agent.max_steps_per_turn = 24;
        mgr.save(&user_cfg, ConfigScope::User)?;

        // Write a minimal project override TOML touching only one key.
        let proj_path = mgr.config_path(ConfigScope::Project);
        std::fs::create_dir_all(proj_path.parent().expect("parent exists"))?;
        std::fs::write(&proj_path, "[ui]\ntheme = \"high-contrast-dark\"\n")?;

        let merged = mgr.load()?;
        assert_eq!(merged.ui.theme, "high-contrast-dark");
        assert_eq!(merged.agent.max_steps_per_turn, 24);
        Ok(())
    }

    #[test]
    fn set_by_key_updates_fields_and_rejects_invalid() {
        let mut cfg = AppConfig::default();
        assert!(cfg.set_by_key("ui.theme", "catppuccin").is_ok());
        assert_eq!(cfg.ui.theme, "catppuccin");
        assert!(cfg.set_by_key("agent.security_profile", "read-only").is_ok());
        assert_eq!(cfg.agent.security_profile, SecurityProfile::ReadOnly);
        assert!(cfg.set_by_key("nonexistent.key", "1").is_err());
    }

    #[test]
    fn audit_legacy_config_is_clean_for_defaults_and_custom_local_providers() {
        let mut cfg = AppConfig::default();
        assert!(cfg.audit_legacy_config().is_empty());

        // Custom remote vLLM and local Ollama models must not trigger false positives.
        cfg.providers.insert(
            "my-vllm".to_owned(),
            ProviderConfig {
                id: "my-vllm".to_owned(),
                name: "My vLLM".to_owned(),
                protocol: ProviderProtocol::OpenAiChat,
                base_url: "http://10.0.0.5:8000/v1".to_owned(),
                api_key_env: String::new(),
                api_key: None,
                default_model: "custom-model".to_owned(),
                models: vec!["custom-model".to_owned()],
                extra_headers: BTreeMap::new(),
                timeout_secs: 120,
                max_retries: 2,
                supports_tools: true,
                supports_streaming: true,
                supports_prompt_caching: false,
                context_window: 128_000,
            },
        );
        if let Some(ollama) = cfg.providers.get_mut("ollama") {
            ollama.default_model = "qwen2.5-coder:14b".to_owned();
        }
        assert!(cfg.audit_legacy_config().is_empty());
    }

    #[test]
    fn audit_legacy_config_flags_retired_models_and_stale_openai_protocol() {
        let mut cfg = AppConfig {
            active_model: Some("o3".to_owned()),
            ..AppConfig::default()
        };
        if let Some(openai) = cfg.providers.get_mut("openai") {
            openai.protocol = ProviderProtocol::OpenAiChat;
            openai.default_model = "gpt-4.1".to_owned();
        }
        if let Some(anthropic) = cfg.providers.get_mut("anthropic") {
            anthropic.default_model = "claude-sonnet-4-5".to_owned();
        }
        if let Some(gemini) = cfg.providers.get_mut("gemini") {
            gemini.default_model = "gemini-2.5-pro".to_owned();
        }
        if let Some(deepseek) = cfg.providers.get_mut("deepseek") {
            deepseek.default_model = "deepseek-chat".to_owned();
        }
        if let Some(openrouter) = cfg.providers.get_mut("openrouter") {
            openrouter.extra_headers.insert(
                "HTTP-Referer".to_owned(),
                "https://github.com/reforge-cli/reforge".to_owned(),
            );
        }

        let warnings = cfg.audit_legacy_config();
        let targets: Vec<&str> = warnings.iter().map(|w| w.target.as_str()).collect();
        assert!(targets.contains(&"active_model"));
        assert!(targets.contains(&"providers.openai.default_model"));
        assert!(targets.contains(&"providers.openai.protocol"));
        assert!(targets.contains(&"providers.anthropic.default_model"));
        assert!(targets.contains(&"providers.gemini.default_model"));
        assert!(targets.contains(&"providers.deepseek.default_model"));
        assert!(targets.contains(&"providers.openrouter.extra_headers"));
        // Non-destructive guarantee: config remains untouched.
        assert_eq!(cfg.active_model.as_deref(), Some("o3"));
        assert_eq!(cfg.providers["openai"].default_model, "gpt-4.1");
    }
}
