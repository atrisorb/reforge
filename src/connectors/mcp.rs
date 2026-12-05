//! Lightweight JSON-RPC 2.0 MCP bridge for Connectors carrying an `mcp_bridge`.
//!
//! Enables live tool discovery (`tools/list`) and tool execution (`tools/call`)
//! over stdio or HTTP while staying completely controlled by the per-conversation
//! Connector toggle switch.

use crate::connectors::schema::{McpBridgeConfig, McpTransport};
use crate::error::{ReforgeError, Result};
use crate::llm::ToolDefinition;
use serde_json::{Value, json};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;

/// Query `tools/list` from an MCP bridge connector (with tight timeout).
///
/// # Errors
/// Returns `ReforgeError::Connector` on spawn, HTTP, or protocol errors.
pub async fn list_mcp_tools(
    connector_id: &str,
    bridge: &McpBridgeConfig,
) -> Result<Vec<ToolDefinition>> {
    let response = mcp_roundtrip(bridge, "tools/list", json!({})).await?;
    let mut tools = Vec::new();
    if let Some(arr) = response["result"]["tools"].as_array() {
        for item in arr {
            if let Some(name) = item["name"].as_str() {
                tools.push(ToolDefinition {
                    name: format!("conn__{}__{}", connector_id.replace('-', "_"), name),
                    description: item["description"]
                        .as_str()
                        .unwrap_or("MCP connector tool")
                        .to_owned(),
                    parameters: item
                        .get("inputSchema")
                        .cloned()
                        .unwrap_or_else(|| json!({"type": "object", "properties": {}})),
                });
            }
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
    let response = mcp_roundtrip(
        bridge,
        "tools/call",
        json!({
            "name": tool_name,
            "arguments": arguments,
        }),
    )
    .await?;

    if let Some(err) = response.get("error") {
        return Err(ReforgeError::Connector(format!("MCP error: {err}")));
    }

    if let Some(content) = response["result"]["content"].as_array() {
        let joined: Vec<String> = content
            .iter()
            .filter_map(|blk| blk["text"].as_str().map(ToOwned::to_owned))
            .collect();
        if !joined.is_empty() {
            return Ok(joined.join("\n"));
        }
    }

    Ok(serde_json::to_string_pretty(&response["result"]).unwrap_or_default())
}

async fn mcp_roundtrip(bridge: &McpBridgeConfig, method: &str, params: Value) -> Result<Value> {
    match bridge.transport {
        McpTransport::Http => {
            let url = bridge.url.as_deref().ok_or_else(|| {
                ReforgeError::Connector("HTTP MCP bridge missing `url`".to_owned())
            })?;
            let client = reqwest::Client::builder()
                .timeout(Duration::from_secs(20))
                .build()
                .map_err(|e| ReforgeError::Connector(e.to_string()))?;
            let mut req = client.post(url).json(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": method,
                "params": params,
            }));
            for (k, v) in &bridge.headers {
                req = req.header(k, v);
            }
            let resp = req
                .send()
                .await
                .map_err(|e| ReforgeError::Connector(format!("MCP HTTP request failed: {e}")))?;
            resp.json::<Value>()
                .await
                .map_err(|e| ReforgeError::Connector(format!("MCP invalid JSON response: {e}")))
        }
        McpTransport::Stdio => {
            let cmd = bridge.command.as_deref().ok_or_else(|| {
                ReforgeError::Connector("stdio MCP bridge missing `command`".to_owned())
            })?;
            let mut child = Command::new(cmd)
                .args(&bridge.args)
                .envs(&bridge.env)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .kill_on_drop(true)
                .spawn()
                .map_err(|e| {
                    ReforgeError::Connector(format!("failed to spawn MCP command '{cmd}': {e}"))
                })?;

            let mut stdin = child
                .stdin
                .take()
                .ok_or_else(|| ReforgeError::Connector("failed to open MCP stdin".to_owned()))?;
            let stdout = child
                .stdout
                .take()
                .ok_or_else(|| ReforgeError::Connector("failed to open MCP stdout".to_owned()))?;

            // Send initialize + actual request as newline-delimited JSON-RPC.
            let init_msg = json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": { "name": "reforge", "version": env!("CARGO_PKG_VERSION") }
                }
            });
            let req_msg = json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": method,
                "params": params,
            });
            stdin
                .write_all(format!("{init_msg}\n{req_msg}\n").as_bytes())
                .await?;
            stdin.flush().await?;

            let mut reader = BufReader::new(stdout);
            let mut line = String::new();
            let result = tokio::time::timeout(Duration::from_secs(15), async {
                loop {
                    line.clear();
                    let n = reader.read_line(&mut line).await?;
                    if n == 0 {
                        return Err(ReforgeError::Connector(
                            "MCP process exited before returning response".to_owned(),
                        ));
                    }
                    if let Ok(val) = serde_json::from_str::<Value>(line.trim())
                        && val["id"].as_i64() == Some(2)
                    {
                        return Ok(val);
                    }
                }
            })
            .await
            .map_err(|_| ReforgeError::Connector("MCP stdio request timed out".to_owned()))??;

            let _ = child.kill().await;
            Ok(result)
        }
    }
}
