//! Native Context7 integration supercharged for Reverse Engineering & Clean-Room Builds.
//!
//! Speaks JSON-RPC 2.0 directly to `https://mcp.context7.com/mcp` (handling both
//! plain JSON and Streamable-HTTP `text/event-stream` responses), caches resolved
//! docs locally in `<sandbox>/context7-cache/` to save latency & tokens, and
//! enforces single-concept RE-scoped queries.

use crate::error::{ReforgeError, Result};
use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderValue};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Default Context7 MCP HTTP endpoint.
pub const DEFAULT_CONTEXT7_URL: &str = "https://mcp.context7.com/mcp";

/// Resolved library candidate returned by Context7 `resolve-library-id`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Context7LibraryMatch {
    /// Canonical Context7 library ID (e.g. `/vercel/next.js`, `/tokio-rs/tokio`).
    pub library_id: String,
    /// Human-readable title.
    pub title: String,
    /// Raw snippet / metadata line.
    pub summary: String,
}

/// Documentation snippet retrieved by Context7 `query-docs`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Context7QueryResult {
    /// Queried Context7 library ID.
    pub library_id: String,
    /// Concept query.
    pub query: String,
    /// Returned markdown documentation text (token-capped).
    pub content: String,
    /// True if served instantaneously from local disk cache.
    pub from_cache: bool,
}

/// Native Context7 client with local deterministic cache.
#[derive(Debug, Clone)]
pub struct Context7Client {
    http: reqwest::Client,
    endpoint: String,
    api_key: Option<String>,
    cache_dir: PathBuf,
}

impl Context7Client {
    /// Build a Context7 client using optional custom endpoint, `CONTEXT7_API_KEY`,
    /// and a local cache directory under the RE sandbox.
    #[must_use]
    pub fn new(endpoint: Option<String>, cache_root: &Path) -> Self {
        let http = reqwest::Client::builder()
            .user_agent(concat!("reforge/", env!("CARGO_PKG_VERSION")))
            .timeout(Duration::from_secs(25))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());

        let api_key = std::env::var("CONTEXT7_API_KEY")
            .ok()
            .filter(|s| !s.trim().is_empty());

        Self {
            http,
            endpoint: endpoint.unwrap_or_else(|| DEFAULT_CONTEXT7_URL.to_owned()),
            api_key,
            cache_dir: cache_root.join("context7-cache"),
        }
    }

    /// Resolve a library/framework/SDK name (e.g. discovered from a binary or bundle)
    /// into Context7 library IDs (`resolve-library-id`).
    ///
    /// # Errors
    /// Returns `ReforgeError::Connector` if the Context7 endpoint fails or returns invalid data.
    pub async fn resolve_library(
        &self,
        library_name: &str,
        query: &str,
    ) -> Result<String> {
        let cache_key = cache_hash("resolve", library_name, query);
        if let Some(cached) = self.read_cache(&cache_key) {
            return Ok(cached);
        }

        let text = self
            .call_mcp_tool(
                "resolve-library-id",
                json!({
                    "libraryName": library_name,
                    "query": query,
                }),
            )
            .await?;

        self.write_cache(&cache_key, &text);
        Ok(text)
    }

    /// Fetch version-accurate documentation for a single concept from Context7 (`query-docs`).
    ///
    /// # Errors
    /// Returns `ReforgeError::Connector` on network or protocol errors.
    pub async fn query_docs(
        &self,
        library_id: &str,
        query: &str,
        max_bytes: usize,
    ) -> Result<Context7QueryResult> {
        let cache_key = cache_hash("docs", library_id, query);
        if let Some(cached) = self.read_cache(&cache_key) {
            return Ok(Context7QueryResult {
                library_id: library_id.to_owned(),
                query: query.to_owned(),
                content: clip_text(&cached, max_bytes),
                from_cache: true,
            });
        }

        let text = self
            .call_mcp_tool(
                "query-docs",
                json!({
                    "libraryId": library_id,
                    "query": query,
                }),
            )
            .await?;

        self.write_cache(&cache_key, &text);
        Ok(Context7QueryResult {
            library_id: library_id.to_owned(),
            query: query.to_owned(),
            content: clip_text(&text, max_bytes),
            from_cache: false,
        })
    }

    /// One-shot RE-specialized helper: resolves `library_name` (optionally version-tagged),
    /// picks the top Context7 ID deterministically, and fetches focused docs for `concept`.
    ///
    /// # Errors
    /// Returns `ReforgeError::Connector` if resolution or doc fetch fails.
    pub async fn resolve_and_query_re(
        &self,
        library_name: &str,
        concept: &str,
        max_bytes: usize,
    ) -> Result<Context7QueryResult> {
        let resolved_raw = self.resolve_library(library_name, concept).await?;
        let library_id = extract_first_library_id(&resolved_raw).ok_or_else(|| {
            ReforgeError::Connector(format!(
                "Context7 could not resolve a library ID for '{library_name}'. Raw response:\n{}",
                clip_text(&resolved_raw, 600)
            ))
        })?;
        self.query_docs(&library_id, concept, max_bytes).await
    }

    async fn call_mcp_tool(&self, tool_name: &str, arguments: Value) -> Result<String> {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        headers.insert(
            ACCEPT,
            HeaderValue::from_static("application/json, text/event-stream"),
        );
        headers.insert(
            "Mcp-Protocol-Version",
            HeaderValue::from_static(crate::connectors::mcp::MCP_PROTOCOL_VERSION),
        );
        headers.insert("Mcp-Method", HeaderValue::from_static("tools/call"));
        if let Ok(name_val) = HeaderValue::from_str(tool_name) {
            headers.insert("Mcp-Name", name_val);
        }
        if let Some(ref key) = self.api_key {
            let bearer = if key.len() >= 7 && key[..7].eq_ignore_ascii_case("bearer ") {
                key.clone()
            } else {
                format!("Bearer {key}")
            };
            if let Ok(val) = HeaderValue::from_str(&bearer) {
                headers.insert(AUTHORIZATION, val);
            }
        }

        let body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": tool_name,
                "arguments": arguments,
            }
        });

        let resp = self
            .http
            .post(&self.endpoint)
            .headers(headers)
            .json(&body)
            .send()
            .await
            .map_err(|e| ReforgeError::Connector(format!("Context7 HTTP error: {e}")))?;

        let status = resp.status();
        let raw_body = resp
            .text()
            .await
            .map_err(|e| ReforgeError::Connector(format!("Context7 body read error: {e}")))?;

        if !status.is_success() {
            return Err(ReforgeError::Connector(format!(
                "Context7 HTTP {status}: {}",
                clip_text(&raw_body, 400)
            )));
        }

        let json_val = parse_json_or_sse(&raw_body).ok_or_else(|| {
            ReforgeError::Connector(format!(
                "Context7 returned unexpected payload: {}",
                clip_text(&raw_body, 300)
            ))
        })?;

        if let Some(err) = json_val.get("error") {
            return Err(ReforgeError::Connector(format!(
                "Context7 RPC error: {err}"
            )));
        }

        if let Some(arr) = json_val["result"]["content"].as_array() {
            let texts: Vec<&str> = arr
                .iter()
                .filter_map(|blk| blk["text"].as_str())
                .collect();
            if !texts.is_empty() {
                return Ok(texts.join("\n\n"));
            }
        }

        Ok(serde_json::to_string_pretty(&json_val["result"]).unwrap_or(raw_body))
    }

    fn read_cache(&self, key: &str) -> Option<String> {
        let path = self.cache_dir.join(format!("{key}.txt"));
        std::fs::read_to_string(path).ok().filter(|s| !s.is_empty())
    }

    fn write_cache(&self, key: &str, content: &str) {
        if std::fs::create_dir_all(&self.cache_dir).is_ok() {
            let _ = std::fs::write(self.cache_dir.join(format!("{key}.txt")), content);
        }
    }
}

/// Extract the first Context7 library ID (`/org/repo` or `/org/repo/version`) from a resolution text.
#[must_use]
pub fn extract_first_library_id(text: &str) -> Option<String> {
    for line in text.lines() {
        let trimmed = line.trim();
        // Matches lines like: "- Context7-compatible library ID: /vercel/next.js"
        if let Some(pos) = trimmed.find('/') {
            let candidate = trimmed[pos..]
                .split(|c: char| c.is_whitespace() || matches!(c, ',' | ')' | '`' | '"' | '\''))
                .next()
                .unwrap_or("");
            let segments: Vec<&str> = candidate.split('/').filter(|s| !s.is_empty()).collect();
            if segments.len() >= 2
                && segments
                    .iter()
                    .all(|s| s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')))
            {
                return Some(candidate.to_owned());
            }
        }
    }
    None
}

fn parse_json_or_sse(raw: &str) -> Option<Value> {
    let trimmed = raw.trim();
    if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
        return Some(v);
    }
    // Streamable HTTP MCP often wraps JSON-RPC in `event: message\ndata: {...}`
    let mut last_json = None;
    for line in trimmed.lines() {
        if let Some(data) = line.trim().strip_prefix("data:") {
            let payload = data.trim();
            if !payload.is_empty()
                && payload != "[DONE]"
                && let Ok(v) = serde_json::from_str::<Value>(payload)
            {
                last_json = Some(v);
            }
        }
    }
    last_json
}

fn cache_hash(kind: &str, a: &str, b: &str) -> String {
    let mut h = Sha256::new();
    h.update(kind.as_bytes());
    h.update(b"|");
    h.update(a.to_ascii_lowercase().as_bytes());
    h.update(b"|");
    h.update(b.to_ascii_lowercase().as_bytes());
    let mut out = String::with_capacity(32);
    for byte in &h.finalize()[..16] {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn clip_text(s: &str, max_bytes: usize) -> String {
    let limit = max_bytes.max(256);
    if s.len() <= limit {
        return s.to_owned();
    }
    let mut cut = limit;
    while cut > 0 && !s.is_char_boundary(cut) {
        cut -= 1;
    }
    format!(
        "{}\n\n... [clipped to {cut} of {} bytes]",
        &s[..cut],
        s.len()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_context7_library_id_from_resolution_output() {
        let sample = "- Title: Tokio\n- Context7-compatible library ID: /tokio-rs/tokio\n- Score: 95";
        assert_eq!(
            extract_first_library_id(sample),
            Some("/tokio-rs/tokio".to_owned())
        );
    }

    #[test]
    fn parses_sse_framed_mcp_response() {
        let sse = "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"ok\"}]}}\n\n";
        let val = parse_json_or_sse(sse).expect("should parse sse");
        assert_eq!(val["result"]["content"][0]["text"], "ok");
    }
}
