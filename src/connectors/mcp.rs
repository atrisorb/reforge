//! Lightweight JSON-RPC 2.0 MCP bridge for Connectors carrying an `mcp_bridge`.
//!
//! Enables live tool discovery (`tools/list`) and tool execution (`tools/call`)
//! over stdio or Streamable HTTP while staying completely controlled by the
//! per-conversation Connector toggle switch.
//!
//! The bridge is a **dual-era** MCP client:
//!
//! - **Modern** servers (revision `2026-07-28` and later) are stateless: every request
//!   carries its protocol version, client identity and capabilities in
//!   `params._meta`, mirrored on HTTP into the `MCP-Protocol-Version`, `Mcp-Method`,
//!   `Mcp-Name` and `Mcp-Param-*` headers. There is no handshake.
//! - **Legacy** servers (`2025-11-25` and earlier) need the `initialize` handshake
//!   (and, on HTTP, an optional `Mcp-Session-Id`).
//!
//! The era is detected as the specification prescribes (a `server/discover` probe on
//! stdio, the body of a `4xx` answer on HTTP) and remembered for the process lifetime.

use crate::connectors::schema::{McpBridgeConfig, McpTransport};
use crate::error::{ReforgeError, Result};
use crate::llm::ToolDefinition;
use reqwest::header::{ACCEPT, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::process::Stdio;
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};

/// Current Model Context Protocol revision (stateless, per-request metadata).
pub const MCP_PROTOCOL_VERSION: &str = "2026-07-28";

/// Newest handshake-based revision, offered to servers that predate `2026-07-28`.
pub const MCP_LEGACY_PROTOCOL_VERSION: &str = "2025-11-25";

/// `HeaderMismatch`: HTTP headers disagree with the request body.
const ERR_HEADER_MISMATCH: i64 = -32020;
/// `MissingRequiredClientCapability`.
const ERR_MISSING_CLIENT_CAPABILITY: i64 = -32021;
/// `UnsupportedProtocolVersion`.
const ERR_UNSUPPORTED_PROTOCOL_VERSION: i64 = -32022;

const HTTP_TIMEOUT: Duration = Duration::from_secs(20);
const STDIO_PROBE_TIMEOUT: Duration = Duration::from_secs(4);
const STDIO_REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
const STDIO_SHUTDOWN_GRACE: Duration = Duration::from_secs(2);
const MAX_LIST_PAGES: usize = 32;

/// Which generation of the protocol a server speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Era {
    Modern,
    Legacy,
}

fn era_cache() -> &'static Mutex<HashMap<String, Era>> {
    static CACHE: OnceLock<Mutex<HashMap<String, Era>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn cached_era(key: &str) -> Option<Era> {
    era_cache()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(key)
        .copied()
}

fn remember_era(key: &str, era: Era) {
    era_cache()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(key.to_owned(), era);
}

/// A tool parameter the server wants mirrored into an `Mcp-Param-{name}` header.
type HeaderParam = (Vec<String>, String);

/// `(endpoint URL, tool name)` -> header-mirrored parameters of that tool.
type HeaderParamCache = Mutex<HashMap<(String, String), Vec<HeaderParam>>>;

fn header_param_cache() -> &'static HeaderParamCache {
    static CACHE: OnceLock<HeaderParamCache> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn conn_err(msg: impl Into<String>) -> ReforgeError {
    ReforgeError::Connector(msg.into())
}

/// Query `tools/list` from an MCP bridge connector (with tight timeout).
///
/// # Errors
/// Returns `ReforgeError::Connector` on spawn, HTTP, or protocol errors.
pub async fn list_mcp_tools(
    connector_id: &str,
    bridge: &McpBridgeConfig,
) -> Result<Vec<ToolDefinition>> {
    let raw = list_raw_tools(bridge).await?;
    Ok(raw
        .iter()
        .filter_map(|item| {
            let name = item["name"].as_str()?;
            Some(ToolDefinition {
                name: format!("conn__{}__{}", connector_id.replace('-', "_"), name),
                description: item["description"]
                    .as_str()
                    .unwrap_or("MCP connector tool")
                    .to_owned(),
                parameters: item
                    .get("inputSchema")
                    .cloned()
                    .unwrap_or_else(|| json!({"type": "object", "properties": {}})),
            })
        })
        .collect())
}

/// Fetch every page of `tools/list`. Over HTTP, tools whose `x-mcp-header` annotations
/// are invalid are dropped (as the specification requires) and the valid annotations
/// are remembered so `tools/call` can mirror them into `Mcp-Param-*` headers.
async fn list_raw_tools(bridge: &McpBridgeConfig) -> Result<Vec<Value>> {
    let is_http = bridge.transport == McpTransport::Http;
    let url = bridge.url.clone().unwrap_or_default();
    let mut tools = Vec::new();
    let mut cursor: Option<String> = None;

    for _ in 0..MAX_LIST_PAGES {
        let params = cursor
            .as_ref()
            .map_or_else(|| json!({}), |c| json!({ "cursor": c }));
        let response = mcp_roundtrip(bridge, "tools/list", params).await?;
        let result = into_result(response)?;
        for item in result["tools"].as_array().into_iter().flatten() {
            let Some(name) = item["name"].as_str() else {
                continue;
            };
            if is_http {
                let schema = item.get("inputSchema").cloned().unwrap_or(Value::Null);
                match collect_header_params(&schema) {
                    Ok(params) => {
                        header_param_cache()
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .insert((url.clone(), name.to_owned()), params);
                    }
                    Err(reason) => {
                        tracing::warn!(
                            tool = name,
                            reason,
                            "rejecting MCP tool with invalid x-mcp-header annotation"
                        );
                        continue;
                    }
                }
            }
            tools.push(item.clone());
        }
        cursor = result["nextCursor"]
            .as_str()
            .filter(|c| !c.is_empty())
            .map(ToOwned::to_owned);
        if cursor.is_none() {
            break;
        }
    }
    Ok(tools)
}

/// Invoke `tools/call` on an MCP bridge connector.
///
/// # Errors
/// Returns `ReforgeError::Connector` if execution fails or times out.
pub async fn call_mcp_tool(
    bridge: &McpBridgeConfig,
    tool_name: &str,
    arguments: Value,
) -> Result<String> {
    let params = json!({
        "name": tool_name,
        "arguments": arguments,
    });
    let mut response = mcp_roundtrip(bridge, "tools/call", params.clone()).await?;

    // A header mismatch usually means the tool's `x-mcp-header` schema changed:
    // refresh the tool list (which refreshes the header cache) and retry once.
    if bridge.transport == McpTransport::Http
        && response["error"]["code"].as_i64() == Some(ERR_HEADER_MISMATCH)
        && list_raw_tools(bridge).await.is_ok()
    {
        response = mcp_roundtrip(bridge, "tools/call", params).await?;
    }

    Ok(tool_result_text(&into_result(response)?))
}

/// Turn a JSON-RPC response into its `result`, rejecting errors and results that
/// need client input this bridge does not provide.
///
/// # Errors
/// Returns `ReforgeError::Connector` for JSON-RPC errors and unsupported result types.
pub fn into_result(mut response: Value) -> Result<Value> {
    if let Some(err) = response.get("error").filter(|e| !e.is_null()) {
        return Err(conn_err(format!("MCP error: {err}")));
    }
    let result = response
        .get_mut("result")
        .map(Value::take)
        .unwrap_or(Value::Null);
    // An absent `resultType` means "complete" (servers older than 2026-07-28).
    match result["resultType"].as_str() {
        None | Some("complete") => Ok(result),
        Some("input_required") => Err(conn_err(
            "MCP server asked for client input (elicitation/sampling), which Reforge does not provide",
        )),
        Some(other) => Err(conn_err(format!(
            "MCP server returned unsupported resultType '{other}'"
        ))),
    }
}

/// Join the text blocks of a `tools/call` result, falling back to the raw JSON.
#[must_use]
pub fn tool_result_text(result: &Value) -> String {
    if let Some(content) = result["content"].as_array() {
        let joined: Vec<&str> = content
            .iter()
            .filter_map(|blk| blk["text"].as_str())
            .collect();
        if !joined.is_empty() {
            return joined.join("\n");
        }
    }
    serde_json::to_string_pretty(result).unwrap_or_default()
}

async fn mcp_roundtrip(bridge: &McpBridgeConfig, method: &str, params: Value) -> Result<Value> {
    match bridge.transport {
        McpTransport::Http => {
            let url = bridge
                .url
                .as_deref()
                .ok_or_else(|| conn_err("HTTP MCP bridge missing `url`"))?;
            let client = reqwest::Client::builder()
                .timeout(HTTP_TIMEOUT)
                .user_agent(concat!("reforge/", env!("CARGO_PKG_VERSION")))
                .build()
                .map_err(|e| conn_err(e.to_string()))?;
            let mut headers = HeaderMap::new();
            for (k, v) in &bridge.headers {
                if let (Ok(name), Ok(value)) = (
                    HeaderName::from_bytes(k.as_bytes()),
                    HeaderValue::from_str(v),
                ) {
                    headers.insert(name, value);
                }
            }
            http_roundtrip(&client, url, &headers, method, params).await
        }
        McpTransport::Stdio => stdio_roundtrip(bridge, method, params).await,
    }
}

// ---------------------------------------------------------------------------
// Request construction
// ---------------------------------------------------------------------------

/// Per-request protocol metadata required by MCP `2026-07-28`.
fn request_meta() -> Value {
    json!({
        "io.modelcontextprotocol/protocolVersion": MCP_PROTOCOL_VERSION,
        "io.modelcontextprotocol/clientInfo": client_info(),
        "io.modelcontextprotocol/clientCapabilities": {},
    })
}

fn client_info() -> Value {
    json!({ "name": "reforge", "version": env!("CARGO_PKG_VERSION") })
}

/// Build a modern request: `params` plus the mandatory `_meta` protocol fields.
fn modern_request(id: Value, method: &str, params: &Value) -> Value {
    let mut params = if params.is_object() {
        params.clone()
    } else {
        json!({})
    };
    let mut meta = request_meta();
    if let (Some(existing), Some(meta_obj)) = (
        params.get("_meta").and_then(Value::as_object),
        meta.as_object_mut(),
    ) {
        for (k, v) in existing {
            meta_obj.entry(k.clone()).or_insert_with(|| v.clone());
        }
    }
    params["_meta"] = meta;
    json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params })
}

fn legacy_request(id: Value, method: &str, params: &Value) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params })
}

fn legacy_initialize(id: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "initialize",
        "params": {
            "protocolVersion": MCP_LEGACY_PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": client_info(),
        }
    })
}

fn legacy_initialized() -> Value {
    json!({ "jsonrpc": "2.0", "method": "notifications/initialized" })
}

/// Error codes only a `2026-07-28`-or-later server emits.
fn modern_error_code(response: &Value) -> Option<i64> {
    response["error"]["code"].as_i64().filter(|c| {
        matches!(
            *c,
            ERR_HEADER_MISMATCH | ERR_MISSING_CLIENT_CAPABILITY | ERR_UNSUPPORTED_PROTOCOL_VERSION
        )
    })
}

/// How to continue after a server listed the protocol versions it supports.
fn era_for_versions(versions: &[&str]) -> Result<Era> {
    if versions.contains(&MCP_PROTOCOL_VERSION) {
        Ok(Era::Modern)
    } else if versions.iter().any(|v| *v < MCP_PROTOCOL_VERSION) {
        Ok(Era::Legacy)
    } else {
        Err(conn_err(format!(
            "MCP server supports only protocol versions [{}]; Reforge speaks {MCP_PROTOCOL_VERSION} and {MCP_LEGACY_PROTOCOL_VERSION}",
            versions.join(", ")
        )))
    }
}

fn string_list(value: &Value) -> Vec<&str> {
    value
        .as_array()
        .map(|arr| arr.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default()
}

// ---------------------------------------------------------------------------
// Streamable HTTP
// ---------------------------------------------------------------------------

enum ModernOutcome {
    /// The server answered as a modern server (result or modern JSON-RPC error).
    Response(Value),
    /// The answer identifies a handshake-based server; carries a diagnostic.
    Legacy(String),
}

/// Send one JSON-RPC request to a Streamable HTTP MCP endpoint and return the
/// JSON-RPC response. `headers` are caller-supplied extras (authorization etc.).
///
/// # Errors
/// Returns `ReforgeError::Connector` on transport or protocol failures.
pub async fn http_roundtrip(
    client: &reqwest::Client,
    url: &str,
    headers: &HeaderMap,
    method: &str,
    params: Value,
) -> Result<Value> {
    let mut modern_detail = String::new();
    if cached_era(url) != Some(Era::Legacy) {
        match http_modern(client, url, headers, method, &params).await? {
            ModernOutcome::Response(resp) => {
                remember_era(url, Era::Modern);
                return Ok(resp);
            }
            ModernOutcome::Legacy(detail) => modern_detail = detail,
        }
    }
    match http_legacy(client, url, headers, method, &params).await {
        Ok(resp) => {
            remember_era(url, Era::Legacy);
            Ok(resp)
        }
        Err(err) if modern_detail.is_empty() => Err(err),
        Err(err) => Err(conn_err(format!(
            "{err} (stateless {MCP_PROTOCOL_VERSION} request was rejected first: {modern_detail})"
        ))),
    }
}

struct HttpReply {
    status: reqwest::StatusCode,
    session_id: Option<String>,
    body: String,
}

async fn http_post(
    client: &reqwest::Client,
    url: &str,
    headers: HeaderMap,
    body: &Value,
) -> Result<HttpReply> {
    let resp = client
        .post(url)
        .headers(headers)
        .header(CONTENT_TYPE, "application/json")
        .header(ACCEPT, "application/json, text/event-stream")
        .json(body)
        .send()
        .await
        .map_err(|e| conn_err(format!("MCP HTTP request failed: {e}")))?;
    let status = resp.status();
    let session_id = resp
        .headers()
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);
    let body = resp
        .text()
        .await
        .map_err(|e| conn_err(format!("MCP body read failed: {e}")))?;
    Ok(HttpReply {
        status,
        session_id,
        body,
    })
}

fn set_header(headers: &mut HeaderMap, name: &str, value: &str) {
    if let (Ok(name), Ok(value)) = (
        HeaderName::from_bytes(name.as_bytes()),
        HeaderValue::from_str(value),
    ) {
        headers.insert(name, value);
    }
}

async fn http_modern(
    client: &reqwest::Client,
    url: &str,
    extra: &HeaderMap,
    method: &str,
    params: &Value,
) -> Result<ModernOutcome> {
    let mut headers = extra.clone();
    set_header(&mut headers, "MCP-Protocol-Version", MCP_PROTOCOL_VERSION);
    set_header(&mut headers, "Mcp-Method", method);
    let name_source = match method {
        "tools/call" | "prompts/get" => params["name"].as_str(),
        "resources/read" => params["uri"].as_str(),
        _ => None,
    };
    if let Some(name) = name_source {
        set_header(&mut headers, "Mcp-Name", &encode_header_value(name));
        if method == "tools/call" {
            let cached = header_param_cache()
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&(url.to_owned(), name.to_owned()))
                .cloned()
                .unwrap_or_default();
            for (path, header) in cached {
                if let Some(value) = header_param_value(&params["arguments"], &path) {
                    set_header(
                        &mut headers,
                        &format!("Mcp-Param-{header}"),
                        &encode_header_value(&value),
                    );
                }
            }
        }
    }

    let body = modern_request(json!(1), method, params);
    let reply = http_post(client, url, headers, &body).await?;
    let parsed = parse_mcp_json_or_sse(&reply.body);

    if reply.status.is_success() {
        return parsed.map(ModernOutcome::Response).ok_or_else(|| {
            conn_err(format!(
                "MCP invalid JSON/SSE response: {}",
                clip(&reply.body)
            ))
        });
    }

    let code = reply.status.as_u16();
    if let Some(resp) = parsed {
        if resp["error"]["code"].as_i64() == Some(ERR_UNSUPPORTED_PROTOCOL_VERSION) {
            let supported = string_list(&resp["error"]["data"]["supported"]);
            return match era_for_versions(&supported)? {
                Era::Modern => Ok(ModernOutcome::Response(resp)),
                Era::Legacy => Ok(ModernOutcome::Legacy(format!(
                    "server supports only [{}]",
                    supported.join(", ")
                ))),
            };
        }
        // Recognized modern errors: keep talking modern and let the caller see them.
        if modern_error_code(&resp).is_some()
            || (code == 404 && resp["error"]["code"].as_i64() == Some(-32601))
        {
            return Ok(ModernOutcome::Response(resp));
        }
    }
    if matches!(code, 400 | 404 | 405) {
        return Ok(ModernOutcome::Legacy(format!(
            "HTTP {}: {}",
            reply.status,
            clip(&reply.body)
        )));
    }
    Err(conn_err(format!(
        "MCP HTTP {}: {}",
        reply.status,
        clip(&reply.body)
    )))
}

/// Handshake-based exchange for servers on `2025-11-25` or earlier.
async fn http_legacy(
    client: &reqwest::Client,
    url: &str,
    extra: &HeaderMap,
    method: &str,
    params: &Value,
) -> Result<Value> {
    let init = http_post(client, url, extra.clone(), &legacy_initialize(json!(1))).await?;
    if !init.status.is_success() {
        return Err(conn_err(format!(
            "MCP initialize failed with HTTP {}: {}",
            init.status,
            clip(&init.body)
        )));
    }
    let init_result = into_result(parse_mcp_json_or_sse(&init.body).ok_or_else(|| {
        conn_err(format!(
            "MCP invalid initialize response: {}",
            clip(&init.body)
        ))
    })?)?;
    let negotiated = init_result["protocolVersion"]
        .as_str()
        .unwrap_or(MCP_LEGACY_PROTOCOL_VERSION);

    let mut headers = extra.clone();
    set_header(&mut headers, "MCP-Protocol-Version", negotiated);
    if let Some(ref session) = init.session_id {
        set_header(&mut headers, "Mcp-Session-Id", session);
    }

    // The notification's outcome carries no information we need.
    let _ = http_post(client, url, headers.clone(), &legacy_initialized()).await;

    let reply = http_post(
        client,
        url,
        headers.clone(),
        &legacy_request(json!(2), method, params),
    )
    .await;

    if init.session_id.is_some() {
        // Best-effort session teardown; servers may answer 405.
        let _ = client.delete(url).headers(headers).send().await;
    }

    let reply = reply?;
    if !reply.status.is_success() {
        return Err(conn_err(format!(
            "MCP HTTP {}: {}",
            reply.status,
            clip(&reply.body)
        )));
    }
    parse_mcp_json_or_sse(&reply.body).ok_or_else(|| {
        conn_err(format!(
            "MCP invalid JSON/SSE response: {}",
            clip(&reply.body)
        ))
    })
}

fn clip(text: &str) -> String {
    const LIMIT: usize = 600;
    if text.len() <= LIMIT {
        return text.to_owned();
    }
    let mut cut = LIMIT;
    while cut > 0 && !text.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}…", &text[..cut])
}

/// Parse either a direct JSON-RPC payload or a Streamable HTTP `text/event-stream`
/// body, returning the JSON-RPC response (not the notifications preceding it).
#[must_use]
pub fn parse_mcp_json_or_sse(raw: &str) -> Option<Value> {
    let trimmed = raw.trim();
    if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
        return Some(v);
    }
    let mut last_json = None;
    let mut last_response = None;
    for line in trimmed.lines() {
        if let Some(payload) = line.trim().strip_prefix("data:") {
            let p = payload.trim();
            if !p.is_empty()
                && p != "[DONE]"
                && let Ok(v) = serde_json::from_str::<Value>(p)
            {
                if v.get("result").is_some() || v.get("error").is_some() {
                    last_response = Some(v.clone());
                }
                last_json = Some(v);
            }
        }
    }
    last_response.or(last_json)
}

// ---------------------------------------------------------------------------
// HTTP header mirroring (`Mcp-Name`, `Mcp-Param-*`)
// ---------------------------------------------------------------------------

fn base64_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = (u32::from(chunk[0]) << 16)
            | (u32::from(chunk.get(1).copied().unwrap_or(0)) << 8)
            | u32::from(chunk.get(2).copied().unwrap_or(0));
        out.push(ALPHABET[(n >> 18) as usize & 63] as char);
        out.push(ALPHABET[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

/// Encode a value for an `Mcp-Name` / `Mcp-Param-*` header: plain when it is safe
/// visible ASCII, otherwise the `=?base64?…?=` sentinel form.
fn encode_header_value(value: &str) -> String {
    let plain_chars = value
        .bytes()
        .all(|b| (0x20..=0x7E).contains(&b) || b == b'\t');
    let padded = value.trim() != value;
    let looks_encoded = value.starts_with("=?base64?") && value.ends_with("?=");
    if plain_chars && !padded && !looks_encoded {
        value.to_owned()
    } else {
        format!("=?base64?{}?=", base64_encode(value.as_bytes()))
    }
}

fn is_http_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// Count `x-mcp-header` keywords anywhere in a schema (property names excluded).
fn count_header_annotations(schema: &Value) -> usize {
    match schema {
        Value::Object(map) => map
            .iter()
            .map(|(key, value)| match (key.as_str(), value) {
                ("x-mcp-header", _) => 1,
                ("properties", Value::Object(props)) => {
                    props.values().map(count_header_annotations).sum()
                }
                (_, other) => count_header_annotations(other),
            })
            .sum(),
        Value::Array(items) => items.iter().map(count_header_annotations).sum(),
        _ => 0,
    }
}

fn walk_header_params(
    schema: &Value,
    path: &mut Vec<String>,
    out: &mut Vec<HeaderParam>,
) -> std::result::Result<(), String> {
    let Some(props) = schema["properties"].as_object() else {
        return Ok(());
    };
    for (prop, sub) in props {
        path.push(prop.clone());
        if let Some(annotation) = sub.get("x-mcp-header") {
            let name = annotation
                .as_str()
                .filter(|n| is_http_token(n))
                .ok_or_else(|| format!("`{prop}`: x-mcp-header is not a valid header token"))?;
            if !matches!(sub["type"].as_str(), Some("string" | "integer" | "boolean")) {
                return Err(format!(
                    "`{prop}`: x-mcp-header requires a string, integer or boolean parameter"
                ));
            }
            if out.iter().any(|(_, n)| n.eq_ignore_ascii_case(name)) {
                return Err(format!("duplicate x-mcp-header `{name}`"));
            }
            out.push((path.clone(), name.to_owned()));
        }
        walk_header_params(sub, path, out)?;
        path.pop();
    }
    Ok(())
}

/// Collect the valid `x-mcp-header` annotations of a tool `inputSchema`, or explain
/// why the tool definition must be rejected.
fn collect_header_params(schema: &Value) -> std::result::Result<Vec<HeaderParam>, String> {
    let mut out = Vec::new();
    walk_header_params(schema, &mut Vec::new(), &mut out)?;
    if count_header_annotations(schema) != out.len() {
        return Err(
            "x-mcp-header used on a property that is not statically reachable via `properties`"
                .to_owned(),
        );
    }
    Ok(out)
}

/// String form of the argument at `path`, or `None` when the header must be omitted.
fn header_param_value(arguments: &Value, path: &[String]) -> Option<String> {
    const MAX_SAFE_INTEGER: i64 = (1 << 53) - 1;
    let value = path.iter().try_fold(arguments, |node, key| node.get(key))?;
    match value {
        Value::String(s) => Some(s.clone()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Number(n) => n
            .as_i64()
            .filter(|i| (-MAX_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(i))
            .map(|i| i.to_string()),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// stdio
// ---------------------------------------------------------------------------

struct StdioServer {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

enum StdioRead {
    Response(Value),
    Timeout,
    Closed,
}

impl StdioServer {
    fn spawn(bridge: &McpBridgeConfig) -> Result<Self> {
        let cmd = bridge
            .command
            .as_deref()
            .ok_or_else(|| conn_err("stdio MCP bridge missing `command`"))?;
        if !std::path::Path::new(cmd).is_file() && which::which(cmd).is_err() {
            return Err(conn_err(format!(
                "stdio MCP binary '{cmd}' is not installed on PATH"
            )));
        }
        let mut child = Command::new(cmd)
            .args(&bridge.args)
            .envs(&bridge.env)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| conn_err(format!("failed to spawn MCP command '{cmd}': {e}")))?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| conn_err("failed to open MCP stdin"))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| conn_err("failed to open MCP stdout"))?;
        Ok(Self {
            child,
            stdin,
            stdout: BufReader::new(stdout),
        })
    }

    /// Write one newline-delimited JSON-RPC message.
    async fn send(&mut self, message: &Value) -> Result<()> {
        self.stdin
            .write_all(format!("{message}\n").as_bytes())
            .await?;
        self.stdin.flush().await?;
        Ok(())
    }

    /// Wait for the response carrying `id`, skipping notifications and other traffic.
    async fn read_response(&mut self, id: &Value, wait: Duration) -> Result<StdioRead> {
        let stdout = &mut self.stdout;
        let read = async {
            let mut line = String::new();
            loop {
                line.clear();
                if stdout.read_line(&mut line).await? == 0 {
                    return Ok::<_, ReforgeError>(StdioRead::Closed);
                }
                if let Ok(val) = serde_json::from_str::<Value>(line.trim())
                    && val.get("id") == Some(id)
                    && val.get("method").is_none()
                {
                    return Ok(StdioRead::Response(val));
                }
            }
        };
        match tokio::time::timeout(wait, read).await {
            Ok(outcome) => outcome,
            Err(_) => Ok(StdioRead::Timeout),
        }
    }

    async fn expect_response(&mut self, id: &Value, what: &str) -> Result<Value> {
        match self.read_response(id, STDIO_REQUEST_TIMEOUT).await? {
            StdioRead::Response(val) => Ok(val),
            StdioRead::Timeout => Err(conn_err(format!("MCP stdio {what} timed out"))),
            StdioRead::Closed => Err(conn_err(format!(
                "MCP process exited before answering {what}"
            ))),
        }
    }

    /// Close stdin (the portable shutdown signal), then force-terminate if needed.
    async fn shutdown(self) {
        let Self {
            mut child, stdin, ..
        } = self;
        drop(stdin);
        if tokio::time::timeout(STDIO_SHUTDOWN_GRACE, child.wait())
            .await
            .is_err()
        {
            let _ = child.kill().await;
        }
    }

    /// Probe with `server/discover` to learn whether the server is modern or legacy.
    /// `None` means the process died on the probe and must be respawned as legacy.
    async fn probe_era(&mut self) -> Result<Option<Era>> {
        let id = json!("reforge-discover");
        self.send(&modern_request(id.clone(), "server/discover", &json!({})))
            .await?;
        match self.read_response(&id, STDIO_PROBE_TIMEOUT).await? {
            StdioRead::Response(resp) => {
                if resp["result"]["supportedVersions"].is_array() {
                    let versions = string_list(&resp["result"]["supportedVersions"]);
                    return era_for_versions(&versions).map(Some);
                }
                if resp["error"]["code"].as_i64() == Some(ERR_UNSUPPORTED_PROTOCOL_VERSION) {
                    let versions = string_list(&resp["error"]["data"]["supported"]);
                    return era_for_versions(&versions).map(Some);
                }
                if modern_error_code(&resp).is_some() {
                    return Ok(Some(Era::Modern));
                }
                // Any other error (commonly -32601 / -32602): a handshake-based server.
                Ok(Some(Era::Legacy))
            }
            StdioRead::Timeout => Ok(Some(Era::Legacy)),
            StdioRead::Closed => Ok(None),
        }
    }
}

async fn stdio_roundtrip(bridge: &McpBridgeConfig, method: &str, params: Value) -> Result<Value> {
    let key = bridge.endpoint_signature();
    let mut server = StdioServer::spawn(bridge)?;

    let era = match cached_era(&key) {
        Some(era) => era,
        None => {
            let era = match server.probe_era().await {
                Ok(Some(era)) => era,
                Ok(None) => {
                    server.shutdown().await;
                    server = StdioServer::spawn(bridge)?;
                    Era::Legacy
                }
                Err(err) => {
                    server.shutdown().await;
                    return Err(err);
                }
            };
            remember_era(&key, era);
            era
        }
    };

    let outcome = async {
        let id = json!(2);
        match era {
            Era::Modern => {
                server
                    .send(&modern_request(id.clone(), method, &params))
                    .await?;
            }
            Era::Legacy => {
                let init_id = json!(1);
                server.send(&legacy_initialize(init_id.clone())).await?;
                let init = server.expect_response(&init_id, "initialize").await?;
                into_result(init)?;
                server.send(&legacy_initialized()).await?;
                server
                    .send(&legacy_request(id.clone(), method, &params))
                    .await?;
            }
        }
        server.expect_response(&id, method).await
    }
    .await;

    server.shutdown().await;
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    #[test]
    fn modern_request_carries_required_meta() {
        let req = modern_request(
            json!(7),
            "tools/call",
            &json!({ "name": "t", "_meta": { "progressToken": "p" } }),
        );
        let meta = &req["params"]["_meta"];
        assert_eq!(
            meta["io.modelcontextprotocol/protocolVersion"],
            MCP_PROTOCOL_VERSION
        );
        assert_eq!(
            meta["io.modelcontextprotocol/clientInfo"]["name"],
            "reforge"
        );
        assert!(meta["io.modelcontextprotocol/clientCapabilities"].is_object());
        assert_eq!(meta["progressToken"], "p");
        assert_eq!(req["params"]["name"], "t");
    }

    #[test]
    fn header_values_follow_spec_encoding_table() {
        assert_eq!(encode_header_value("us-west1"), "us-west1");
        assert_eq!(
            encode_header_value("Hello, 世界"),
            "=?base64?SGVsbG8sIOS4lueVjA==?="
        );
        assert_eq!(encode_header_value(" padded "), "=?base64?IHBhZGRlZCA=?=");
        assert_eq!(
            encode_header_value("line1\nline2"),
            "=?base64?bGluZTEKbGluZTI=?="
        );
        assert_eq!(
            encode_header_value("=?base64?literal?="),
            "=?base64?PT9iYXNlNjQ/bGl0ZXJhbD89?="
        );
    }

    #[test]
    fn collects_and_validates_x_mcp_header_annotations() {
        let schema = json!({
            "type": "object",
            "properties": {
                "region": { "type": "string", "x-mcp-header": "Region" },
                "opts": { "type": "object", "properties": {
                    "limit": { "type": "integer", "x-mcp-header": "Limit" }
                }},
                "query": { "type": "string" }
            }
        });
        let params = collect_header_params(&schema).expect("valid schema");
        assert_eq!(params.len(), 2);
        let args = json!({ "region": "us-west1", "opts": { "limit": 42 }, "query": "q" });
        let values: Vec<_> = params
            .iter()
            .map(|(path, name)| (name.as_str(), header_param_value(&args, path)))
            .collect();
        assert!(values.contains(&("Region", Some("us-west1".to_owned()))));
        assert!(values.contains(&("Limit", Some("42".to_owned()))));
        assert_eq!(header_param_value(&json!({}), &params[0].0), None);

        let in_items = json!({ "properties": { "list": { "type": "array",
            "items": { "type": "string", "x-mcp-header": "Item" } } } });
        assert!(collect_header_params(&in_items).is_err());
        let number = json!({ "properties": { "n": { "type": "number", "x-mcp-header": "N" } } });
        assert!(collect_header_params(&number).is_err());
        let dup = json!({ "properties": {
            "a": { "type": "string", "x-mcp-header": "Same" },
            "b": { "type": "string", "x-mcp-header": "same" } } });
        assert!(collect_header_params(&dup).is_err());
    }

    #[test]
    fn version_lists_select_the_right_era() {
        assert_eq!(
            era_for_versions(&["2026-07-28", "2025-11-25"]).ok(),
            Some(Era::Modern)
        );
        assert_eq!(era_for_versions(&["2025-06-18"]).ok(), Some(Era::Legacy));
        assert!(era_for_versions(&["2027-01-01"]).is_err());
    }

    #[test]
    fn results_requiring_client_input_are_rejected() {
        let ok = json!({ "result": { "resultType": "complete", "tools": [] } });
        assert!(into_result(ok).is_ok());
        let legacy = json!({ "result": { "content": [{ "type": "text", "text": "hi" }] } });
        assert_eq!(tool_result_text(&into_result(legacy).expect("ok")), "hi");
        let mrtr = json!({ "result": { "resultType": "input_required", "inputRequests": {} } });
        assert!(into_result(mrtr).is_err());
        assert!(into_result(json!({ "error": { "code": -32601, "message": "x" } })).is_err());
    }

    #[test]
    fn sse_parsing_prefers_the_final_response_over_notifications() {
        let sse = "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"ok\":true}}\n\n\
                   data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{}}\n\n";
        let val = parse_mcp_json_or_sse(sse).expect("parses");
        assert_eq!(val["result"]["ok"], true);
    }

    /// Minimal one-request-per-connection HTTP server driven by a handler closure
    /// receiving `(lowercased header block, parsed JSON body)`.
    async fn mock_server<F>(handler: F) -> String
    where
        F: Fn(&str, &Value) -> (u16, Vec<(&'static str, String)>, String) + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                let (head, body) = loop {
                    let Ok(n) = sock.read(&mut tmp).await else {
                        break (String::new(), Vec::new());
                    };
                    if n == 0 {
                        break (String::new(), Vec::new());
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&buf[..pos]).to_ascii_lowercase();
                        let len = head
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length:"))
                            .and_then(|v| v.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        if buf.len() >= pos + 4 + len {
                            break (head, buf[pos + 4..pos + 4 + len].to_vec());
                        }
                    }
                };
                let json_body = serde_json::from_slice::<Value>(&body).unwrap_or(Value::Null);
                let (status, extra, payload) = handler(&head, &json_body);
                let mut out = format!(
                    "HTTP/1.1 {status} X\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n",
                    payload.len()
                );
                for (k, v) in extra {
                    out.push_str(&format!("{k}: {v}\r\n"));
                }
                out.push_str("\r\n");
                out.push_str(&payload);
                let _ = sock.write_all(out.as_bytes()).await;
                let _ = sock.shutdown().await;
            }
        });
        format!("http://{addr}/mcp")
    }

    fn http_bridge(url: String) -> McpBridgeConfig {
        McpBridgeConfig {
            transport: McpTransport::Http,
            command: None,
            args: Vec::new(),
            env: Default::default(),
            url: Some(url),
            headers: Default::default(),
        }
    }

    #[tokio::test]
    async fn modern_http_server_gets_stateless_requests_with_mirrored_headers() {
        let url = mock_server(|head, body| {
            let meta = &body["params"]["_meta"];
            let stateless = head.contains("mcp-protocol-version: 2026-07-28")
                && meta["io.modelcontextprotocol/protocolVersion"] == MCP_PROTOCOL_VERSION
                && meta["io.modelcontextprotocol/clientCapabilities"].is_object();
            if !stateless {
                return (400, vec![], json!({"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"bad"}}).to_string());
            }
            let payload = match body["method"].as_str() {
                Some("tools/list") => json!({"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","tools":[
                    {"name":"run_sql","description":"d","inputSchema":{"type":"object","properties":{
                        "region":{"type":"string","x-mcp-header":"Region"}}}},
                    {"name":"broken","inputSchema":{"type":"object","properties":{
                        "n":{"type":"number","x-mcp-header":"N"}}}}
                ]}}),
                Some("tools/call") => {
                    let mirrored = head.contains("mcp-method: tools/call")
                        && head.contains("mcp-name: run_sql")
                        && head.contains("mcp-param-region: eu-south1");
                    json!({"jsonrpc":"2.0","id":1,"result":{"resultType":"complete",
                        "content":[{"type":"text","text": if mirrored { "mirrored" } else { "missing headers" }}]}})
                }
                _ => json!({"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"nope"}}),
            };
            (200, vec![], payload.to_string())
        })
        .await;
        let bridge = http_bridge(url);

        let tools = list_mcp_tools("my-conn", &bridge).await.expect("list");
        assert_eq!(tools.len(), 1, "tool with invalid x-mcp-header is dropped");
        assert_eq!(tools[0].name, "conn__my_conn__run_sql");

        let out = call_mcp_tool(&bridge, "run_sql", json!({ "region": "eu-south1" }))
            .await
            .expect("call");
        assert_eq!(out, "mirrored");
    }

    #[tokio::test]
    async fn legacy_http_server_falls_back_to_initialize_handshake() {
        let url = mock_server(|head, body| {
            let has_session = head.contains("mcp-session-id: sess-1");
            match body["method"].as_str() {
                Some("initialize") => (
                    200,
                    vec![("mcp-session-id", "sess-1".to_owned())],
                    json!({"jsonrpc":"2.0","id":body["id"],"result":{
                        "protocolVersion":"2025-06-18","capabilities":{"tools":{}},
                        "serverInfo":{"name":"old","version":"1"}}})
                    .to_string(),
                ),
                Some("notifications/initialized") => (202, vec![], String::new()),
                Some("tools/call")
                    if has_session && head.contains("mcp-protocol-version: 2025-06-18") =>
                {
                    (
                        200,
                        vec![],
                        json!({"jsonrpc":"2.0","id":body["id"],"result":{
                            "content":[{"type":"text","text":"legacy ok"}]}})
                        .to_string(),
                    )
                }
                Some(_) => (
                    400,
                    vec![],
                    json!({"jsonrpc":"2.0","id":null,"error":{"code":-32000,
                        "message":"Bad Request: No valid session ID provided"}})
                    .to_string(),
                ),
                None => (405, vec![], String::new()),
            }
        })
        .await;
        let bridge = http_bridge(url.clone());

        let out = call_mcp_tool(&bridge, "echo", json!({}))
            .await
            .expect("call");
        assert_eq!(out, "legacy ok");
        assert_eq!(cached_era(&url), Some(Era::Legacy));
    }

    #[tokio::test]
    async fn unsupported_future_only_server_reports_actionable_error() {
        let url = mock_server(|_, _| {
            (
                400,
                vec![],
                json!({"jsonrpc":"2.0","id":1,"error":{"code":-32022,
                    "message":"Unsupported protocol version",
                    "data":{"supported":["2027-03-01"],"requested":"2026-07-28"}}})
                .to_string(),
            )
        })
        .await;
        let err = call_mcp_tool(&http_bridge(url), "x", json!({}))
            .await
            .expect_err("must fail");
        assert!(err.to_string().contains("2027-03-01"));
    }
}
