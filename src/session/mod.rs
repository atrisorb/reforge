//! Persistent conversation sessions, per-conversation connector state,
//! token usage ledgers, and Markdown RE report export.

use crate::agent::defense::TaintLedger;
use crate::config::SecurityProfile;
use crate::error::{ReforgeError, Result};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use uuid::Uuid;

/// Role of a message inside a conversation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MessageRole {
    /// System or compacted summary context.
    System,
    /// User prompt.
    User,
    /// Assistant reply (may include tool calls and reasoning).
    Assistant,
    /// Tool execution output tied to a `tool_call_id`.
    Tool,
}

/// Recorded tool invocation inside an assistant turn.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolCall {
    /// Provider-supplied or generated call ID.
    pub id: String,
    /// Tool name invoked.
    pub name: String,
    /// JSON arguments object.
    pub arguments: serde_json::Value,
    /// Optional encrypted reasoning signature required by Gemini native multi-turn tool calling.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thought_signature: Option<String>,
}

/// Single conversation message.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatMessage {
    /// Role.
    pub role: MessageRole,
    /// Main textual content.
    pub content: String,
    /// Optional reasoning/thinking content emitted by reasoning models.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thinking: Option<String>,
    /// Tool calls requested by an assistant message.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tool_calls: Vec<ToolCall>,
    /// Signed provider reasoning blocks (Anthropic `thinking` / `redacted_thinking`)
    /// that the API requires back, unmodified, while a tool-use turn is in progress.
    /// Each entry is `{ "at": <index of the content block it precedes>, "block": {...} }`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reasoning_blocks: Vec<serde_json::Value>,
    /// Tool call ID this `Tool` message responds to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<String>,
    /// Tool name for `Tool` messages (required by Gemini/Ollama).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_name: Option<String>,
    /// Creation timestamp (UTC).
    pub timestamp: Timestamp,
}

impl ChatMessage {
    /// Create a user message.
    #[must_use]
    pub fn user(content: impl Into<String>) -> Self {
        Self {
            role: MessageRole::User,
            content: content.into(),
            thinking: None,
            tool_calls: Vec::new(),
            reasoning_blocks: Vec::new(),
            tool_call_id: None,
            tool_name: None,
            timestamp: Timestamp::now(),
        }
    }

    /// Create an assistant message.
    #[must_use]
    pub fn assistant(
        content: impl Into<String>,
        thinking: Option<String>,
        tool_calls: Vec<ToolCall>,
    ) -> Self {
        Self {
            role: MessageRole::Assistant,
            content: content.into(),
            thinking,
            tool_calls,
            reasoning_blocks: Vec::new(),
            tool_call_id: None,
            tool_name: None,
            timestamp: Timestamp::now(),
        }
    }

    /// Attach the signed reasoning blocks returned alongside this assistant message.
    #[must_use]
    pub fn with_reasoning_blocks(mut self, blocks: Vec<serde_json::Value>) -> Self {
        self.reasoning_blocks = blocks;
        self
    }

    /// Create a tool result message.
    #[must_use]
    pub fn tool_result(
        tool_call_id: impl Into<String>,
        tool_name: impl Into<String>,
        content: impl Into<String>,
    ) -> Self {
        Self {
            role: MessageRole::Tool,
            content: content.into(),
            thinking: None,
            tool_calls: Vec::new(),
            reasoning_blocks: Vec::new(),
            tool_call_id: Some(tool_call_id.into()),
            tool_name: Some(tool_name.into()),
            timestamp: Timestamp::now(),
        }
    }

    /// Create a system/compaction note message.
    #[must_use]
    pub fn system(content: impl Into<String>) -> Self {
        Self {
            role: MessageRole::System,
            content: content.into(),
            thinking: None,
            tool_calls: Vec::new(),
            reasoning_blocks: Vec::new(),
            tool_call_id: None,
            tool_name: None,
            timestamp: Timestamp::now(),
        }
    }
}

/// Cumulative token accounting for a session.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TokenUsage {
    /// Total input tokens, including cache reads and writes.
    pub input_tokens: u64,
    /// Output/completion tokens consumed.
    pub output_tokens: u64,
    /// Tokens served from provider prompt cache.
    pub cache_read_tokens: u64,
    /// Tokens written into provider prompt cache.
    pub cache_write_tokens: u64,
    /// Number of LLM API round-trips.
    pub turns: u32,
}

impl TokenUsage {
    /// Accumulate usage from one LLM turn.
    pub fn add(&mut self, other: &Self) {
        self.input_tokens = self.input_tokens.saturating_add(other.input_tokens);
        self.output_tokens = self.output_tokens.saturating_add(other.output_tokens);
        self.cache_read_tokens = self
            .cache_read_tokens
            .saturating_add(other.cache_read_tokens);
        self.cache_write_tokens = self
            .cache_write_tokens
            .saturating_add(other.cache_write_tokens);
        self.turns = self.turns.saturating_add(other.turns);
    }

    /// Total tokens processed across input and output.
    #[must_use]
    pub const fn total(&self) -> u64 {
        self.input_tokens.saturating_add(self.output_tokens)
    }

    /// Observed prompt-cache hit ratio percentage (`0..=100`), or `None` before turn 1.
    #[must_use]
    pub fn cache_hit_ratio_pct(&self) -> Option<u8> {
        if self.turns == 0 {
            return None;
        }
        let pct = (u128::from(self.cache_read_tokens) * 100)
            .checked_div(u128::from(self.input_tokens))?;
        Some(pct.min(100) as u8)
    }
}

/// Persisted conversation session with independent connector switches and security profile.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Session {
    /// Unique session UUID.
    pub id: String,
    /// Human-readable session title.
    pub title: String,
    /// Creation time.
    pub created_at: Timestamp,
    /// Last modification time.
    pub updated_at: Timestamp,
    /// Provider ID used in this session.
    pub provider_id: String,
    /// Model ID used in this session.
    pub model: String,
    /// Active security profile for this session.
    pub security_profile: SecurityProfile,
    /// Per-conversation enabled connector IDs (toggleable live mid-session!).
    pub enabled_connectors: BTreeSet<String>,
    /// Session-scoped pre-approved shell command prefixes (from user "Allow Pattern").
    #[serde(default)]
    pub approved_patterns: BTreeSet<String>,
    /// Active RE target paths staged in this session.
    #[serde(default)]
    pub staged_targets: Vec<String>,
    /// User-pinned constraints or focus notes preserved verbatim across compactions & handoffs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pinned_constraints: Vec<String>,
    /// Conversation message history.
    pub messages: Vec<ChatMessage>,
    /// Cumulative token usage.
    #[serde(default)]
    pub usage: TokenUsage,
    /// Per-session prompt-injection taint & egress redaction audit ledger.
    #[serde(default)]
    pub taint: TaintLedger,
}

impl Session {
    /// Start a new empty session inheriting defaults from configuration.
    #[must_use]
    pub fn new(
        provider_id: impl Into<String>,
        model: impl Into<String>,
        security_profile: SecurityProfile,
        enabled_connectors: BTreeSet<String>,
    ) -> Self {
        let now = Timestamp::now();
        Self {
            id: Uuid::new_v4().to_string(),
            title: format!("RE Session {}", now.strftime("%Y-%m-%d %H:%M")),
            created_at: now,
            updated_at: now,
            provider_id: provider_id.into(),
            model: model.into(),
            security_profile,
            enabled_connectors,
            approved_patterns: BTreeSet::new(),
            staged_targets: Vec::new(),
            pinned_constraints: Vec::new(),
            messages: Vec::new(),
            usage: TokenUsage::default(),
            taint: TaintLedger::default(),
        }
    }

    /// Append a message and refresh `updated_at` (auto-titling from first user prompt).
    pub fn push_message(&mut self, msg: ChatMessage) {
        if msg.role == MessageRole::User && self.messages.is_empty() {
            let trimmed = msg.content.trim();
            if !trimmed.is_empty() {
                let first_line = trimmed.lines().next().unwrap_or(trimmed);
                let snippet: String = first_line.chars().take(54).collect();
                self.title = if first_line.chars().count() > 54 {
                    format!("{snippet}...")
                } else {
                    snippet
                };
            }
        }
        self.messages.push(msg);
        self.updated_at = Timestamp::now();
    }

    /// Toggle a connector ON or OFF inside this live conversation; returns new state.
    pub fn toggle_connector(&mut self, connector_id: &str) -> bool {
        let now_enabled = if self.enabled_connectors.contains(connector_id) {
            self.enabled_connectors.remove(connector_id);
            false
        } else {
            self.enabled_connectors.insert(connector_id.to_owned());
            true
        };
        self.updated_at = Timestamp::now();
        now_enabled
    }

    /// Estimate approximate token count currently held in the conversation history.
    #[must_use]
    pub fn estimated_history_tokens(&self) -> usize {
        self.messages
            .iter()
            .map(|m| {
                let text_chars = m.content.len()
                    + m.thinking.as_ref().map_or(0, String::len)
                    + m.tool_calls
                        .iter()
                        .map(|tc| tc.name.len() + tc.arguments.to_string().len())
                        .sum::<usize>();
                // ~4 bytes per token + per-message framing overhead.
                (text_chars / 4).saturating_add(12)
            })
            .sum()
    }

    /// Export the conversation as a clean Markdown Reverse Engineering Report.
    #[must_use]
    pub fn to_markdown_report(&self) -> String {
        let mut out = String::with_capacity(4096);
        let _ = writeln!(out, "# Reforge RE Report: {}\n", self.title);
        let _ = writeln!(out, "- **Session ID**: `{}`", self.id);
        let _ = writeln!(out, "- **Created**: {}", self.created_at);
        let _ = writeln!(
            out,
            "- **Provider / Model**: `{}` / `{}`",
            self.provider_id, self.model
        );
        let _ = writeln!(
            out,
            "- **Security Profile / Shield**: `{}` / `{}`",
            self.security_profile.label(),
            self.taint.badge()
        );
        let connectors: Vec<&str> = self.enabled_connectors.iter().map(String::as_str).collect();
        let _ = writeln!(out, "- **Enabled Connectors**: `{}`", connectors.join(", "));
        let _ = writeln!(
            out,
            "- **Token Usage**: in={} out={} cache_read={} cache_hit={} turns={}\n",
            self.usage.input_tokens,
            self.usage.output_tokens,
            self.usage.cache_read_tokens,
            self.usage
                .cache_hit_ratio_pct()
                .map_or_else(|| "n/a".to_owned(), |p| format!("{p}%")),
            self.usage.turns
        );
        out.push_str("---\n\n");

        for msg in &self.messages {
            let role_header = match msg.role {
                MessageRole::System => "System / Context Summary",
                MessageRole::User => "User",
                MessageRole::Assistant => "Reforge Agent",
                MessageRole::Tool => "Tool Result",
            };
            let _ = writeln!(
                out,
                "## {} ({})\n",
                role_header,
                msg.timestamp.strftime("%H:%M:%S UTC")
            );
            if let Some(ref thought) = msg.thinking
                && !thought.trim().is_empty()
            {
                let _ = writeln!(
                    out,
                    "<details><summary>Reasoning</summary>\n\n{thought}\n\n</details>\n"
                );
            }
            if !msg.content.is_empty() {
                if msg.role == MessageRole::Tool {
                    let tname = msg.tool_name.as_deref().unwrap_or("tool");
                    let _ = writeln!(
                        out,
                        "**Tool**: `{tname}`\n\n```text\n{}\n```\n",
                        msg.content
                    );
                } else {
                    let _ = writeln!(out, "{}\n", msg.content);
                }
            }
            for tc in &msg.tool_calls {
                let _ = writeln!(
                    out,
                    "> Tool call `{}` (`{}`): `{}`\n",
                    tc.name, tc.id, tc.arguments
                );
            }
        }
        out
    }
}

/// Lightweight metadata summary for session pickers.
#[derive(Debug, Clone)]
pub struct SessionSummary {
    /// Session UUID.
    pub id: String,
    /// Display title.
    pub title: String,
    /// Last updated timestamp.
    pub updated_at: Timestamp,
    /// Model name.
    pub model: String,
    /// Number of messages.
    pub message_count: usize,
    /// File path on disk.
    pub path: PathBuf,
}

/// Filesystem-backed session repository.
#[derive(Debug, Clone)]
pub struct SessionStore {
    root: PathBuf,
}

impl SessionStore {
    /// Create a session store backed by `root`.
    #[must_use]
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    /// Persist a session as formatted JSON.
    ///
    /// # Errors
    /// Returns an error if directory creation or serialization/write fails.
    pub fn save(&self, session: &Session) -> Result<PathBuf> {
        std::fs::create_dir_all(&self.root)?;
        let path = self.session_path(&session.id)?;
        let data = serde_json::to_vec_pretty(session)?;
        crate::persistence::write_atomic(&path, data)?;
        Ok(path)
    }

    /// Load a session by ID.
    ///
    /// # Errors
    /// Returns an error if the session file does not exist or is invalid JSON.
    pub fn load(&self, id: &str) -> Result<Session> {
        let path = self.session_path(id)?;
        let raw = std::fs::read_to_string(path)?;
        let session: Session = serde_json::from_str(&raw)?;
        if session.id != id {
            return Err(ReforgeError::Session(
                "session ID does not match filename".into(),
            ));
        }
        Ok(session)
    }

    /// Delete a session by ID.
    ///
    /// # Errors
    /// Returns an error if removal fails.
    pub fn delete(&self, id: &str) -> Result<()> {
        let path = self.session_path(id)?;
        if let Err(err) = std::fs::remove_file(path)
            && err.kind() != std::io::ErrorKind::NotFound
        {
            return Err(err.into());
        }
        Ok(())
    }

    /// List all stored sessions sorted newest-first.
    #[must_use]
    pub fn list(&self) -> Vec<SessionSummary> {
        let Ok(entries) = std::fs::read_dir(&self.root) else {
            return Vec::new();
        };
        let mut items = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            if let Some(id) = path.file_stem().and_then(|s| s.to_str())
                && let Ok(sess) = self.load(id)
            {
                items.push(SessionSummary {
                    id: sess.id,
                    title: sess.title,
                    updated_at: sess.updated_at,
                    model: sess.model,
                    message_count: sess.messages.len(),
                    path,
                });
            }
        }
        items.sort_by_key(|a| std::cmp::Reverse(a.updated_at));
        items
    }

    /// Export a session directly to a Markdown file.
    ///
    /// # Errors
    /// Returns an error if writing fails.
    pub fn export_markdown(&self, session: &Session, dest: &Path) -> Result<()> {
        if let Some(parent) = dest.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(dest, session.to_markdown_report())?;
        Ok(())
    }

    fn session_path(&self, id: &str) -> Result<PathBuf> {
        if Uuid::try_parse(id).is_err() {
            return Err(ReforgeError::Session("expected a session UUID".into()));
        }
        Ok(self.root.join(format!("{id}.json")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn cache_ratio_uses_total_input_without_overflow() {
        let mut usage = TokenUsage::default();
        assert_eq!(usage.cache_hit_ratio_pct(), None);
        usage.add(&TokenUsage {
            input_tokens: 100,
            cache_read_tokens: 70,
            cache_write_tokens: 20,
            turns: 1,
            ..Default::default()
        });
        assert_eq!(usage.cache_hit_ratio_pct(), Some(70));
        usage.cache_read_tokens = u64::MAX;
        usage.input_tokens = u64::MAX;
        assert_eq!(usage.cache_hit_ratio_pct(), Some(100));
    }

    #[test]
    fn mismatched_session_is_neither_loaded_nor_listed() -> Result<()> {
        let dir = tempdir()?;
        let store = SessionStore::new(dir.path().into());
        let session = Session::new("local", "demo", SecurityProfile::Assisted, BTreeSet::new());
        let path = store.save(&session)?;
        let other = Uuid::new_v4().to_string();
        std::fs::rename(path, store.session_path(&other)?)?;
        assert!(store.load(&other).is_err());
        assert!(store.list().is_empty());
        assert!(store.delete("").is_err());
        store.delete(&other)?;
        store.delete(&other)?;
        Ok(())
    }

    #[test]
    fn session_roundtrip_and_connector_toggle() -> Result<()> {
        let dir = tempdir()?;
        let store = SessionStore::new(dir.path().to_path_buf());
        let mut sess = Session::new(
            "openai",
            "gpt-6.2-sol",
            SecurityProfile::Assisted,
            BTreeSet::from(["leanrea-core".to_owned()]),
        );
        sess.push_message(ChatMessage::user("Inspect target.exe imports and sections"));
        assert!(sess.toggle_connector("electron-web-re"));
        assert!(!sess.toggle_connector("leanrea-core"));

        store.save(&sess)?;
        let loaded = store.load(&sess.id)?;
        assert_eq!(loaded.messages.len(), 1);
        assert!(loaded.enabled_connectors.contains("electron-web-re"));
        assert!(!loaded.enabled_connectors.contains("leanrea-core"));
        assert!(loaded.to_markdown_report().contains("# Reforge RE Report"));
        Ok(())
    }
}
