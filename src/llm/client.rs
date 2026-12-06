//! Streaming multi-protocol HTTP client with retries, cancellation,
//! prompt caching, tool-call normalization, and live model discovery.

use crate::config::{ProviderConfig, ProviderProtocol, ReasoningEffort};
use crate::error::{ReforgeError, Result};
use crate::llm::types::{LlmRequest, LlmResponse, StreamEvent, ToolDefinition};
use crate::session::{ChatMessage, MessageRole, TokenUsage, ToolCall};
use futures::StreamExt;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::time::Duration;
use tokio::sync::mpsc::UnboundedSender;
use tokio_util::sync::CancellationToken;

/// Latest Anthropic Messages API version (October 2026 — Adaptive Thinking & Bearer auth).
pub const ANTHROPIC_API_VERSION: &str = "2026-10-21";

/// Universal async LLM client.
#[derive(Debug, Clone)]
pub struct LlmClient {
    http: reqwest::Client,
}

impl Default for LlmClient {
    fn default() -> Self {
        Self::new()
    }
}

impl LlmClient {
    /// Construct a new pooled HTTP client.
    #[must_use]
    pub fn new() -> Self {
        let http = reqwest::Client::builder()
            .user_agent(concat!("reforge/", env!("CARGO_PKG_VERSION")))
            .pool_idle_timeout(Duration::from_secs(60))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self { http }
    }

    /// Execute a streaming completion turn against `provider`, emitting incremental
    /// chunks to `tx` (if provided) and returning the assembled `LlmResponse`.
    ///
    /// # Errors
    /// Returns `ReforgeError::Llm` on HTTP/auth/parse errors or `ReforgeError::Cancelled`.
    pub async fn complete(
        &self,
        provider: &ProviderConfig,
        req: &LlmRequest,
        tx: Option<UnboundedSender<StreamEvent>>,
        cancel: CancellationToken,
    ) -> Result<LlmResponse> {
        let max_attempts = provider.max_retries.saturating_add(1).max(1);
        let mut last_err: Option<ReforgeError> = None;

        for attempt in 0..max_attempts {
            if cancel.is_cancelled() {
                return Err(ReforgeError::Cancelled);
            }
            let result = match provider.protocol {
                ProviderProtocol::OpenAiChat => {
                    self.call_openai_chat(provider, req, tx.as_ref(), &cancel)
                        .await
                }
                ProviderProtocol::OpenAiResponses => {
                    self.call_openai_responses(provider, req, tx.as_ref(), &cancel)
                        .await
                }
                ProviderProtocol::Anthropic => {
                    self.call_anthropic(provider, req, tx.as_ref(), &cancel)
                        .await
                }
                ProviderProtocol::GoogleGemini => {
                    self.call_gemini(provider, req, tx.as_ref(), &cancel).await
                }
                ProviderProtocol::Ollama => {
                    self.call_ollama(provider, req, tx.as_ref(), &cancel).await
                }
            };

            match result {
                Ok(resp) => return Ok(resp),
                Err(ReforgeError::Cancelled) => return Err(ReforgeError::Cancelled),
                Err(err) => {
                    let retryable = is_retryable_error(&err);
                    last_err = Some(err);
                    if !retryable || attempt + 1 >= max_attempts {
                        break;
                    }
                    let backoff_ms = 500u64.saturating_mul(1u64 << attempt.min(4));
                    tokio::select! {
                        () = cancel.cancelled() => return Err(ReforgeError::Cancelled),
                        () = tokio::time::sleep(Duration::from_millis(backoff_ms)) => {}
                    }
                }
            }
        }

        Err(last_err.unwrap_or_else(|| ReforgeError::Llm {
            provider: provider.id.clone(),
            message: "request failed with unknown error".to_owned(),
        }))
    }

    /// Discover available models from a provider endpoint (best-effort).
    ///
    /// # Errors
    /// Returns `ReforgeError::Llm` if the endpoint is unreachable or returns an error.
    pub async fn list_models(&self, provider: &ProviderConfig) -> Result<Vec<String>> {
        let base = provider.base_url.trim_end_matches('/');
        let timeout = Duration::from_secs(provider.timeout_secs.min(20));

        match provider.protocol {
            ProviderProtocol::OpenAiChat | ProviderProtocol::OpenAiResponses => {
                let mut headers = build_extra_headers(provider)?;
                if let Some(key) = provider.resolve_api_key() {
                    headers.insert(
                        AUTHORIZATION,
                        HeaderValue::from_str(&format!("Bearer {key}")).map_err(|e| {
                            ReforgeError::Llm {
                                provider: provider.id.clone(),
                                message: format!("invalid auth header: {e}"),
                            }
                        })?,
                    );
                }
                let url = format!("{base}/models");
                let resp = self
                    .http
                    .get(&url)
                    .headers(headers.clone())
                    .timeout(timeout)
                    .send()
                    .await
                    .map_err(|e| llm_err(provider, e.to_string()))?;
                let status = resp.status();
                // Standalone TokenCraft gateway exposes models under `/v1/catalog/models`
                if !status.is_success() && provider.id == "tokencraft" {
                    let tc_url = format!("{base}/catalog/models");
                    let tc_resp = self
                        .http
                        .get(&tc_url)
                        .headers(headers)
                        .timeout(timeout)
                        .send()
                        .await
                        .map_err(|e| llm_err(provider, e.to_string()))?;
                    let tc_status = tc_resp.status();
                    let tc_body: Value = tc_resp
                        .json()
                        .await
                        .map_err(|e| llm_err(provider, format!("status {tc_status}: {e}")))?;
                    if !tc_status.is_success() {
                        return Err(llm_err(provider, format!("HTTP {tc_status}: {tc_body}")));
                    }
                    let models = tc_body["models"]
                        .as_array()
                        .or_else(|| tc_body["data"].as_array())
                        .map(|arr| {
                            arr.iter()
                                .filter_map(|m| {
                                    m["id"]
                                        .as_str()
                                        .or_else(|| m["model"].as_str())
                                        .map(ToOwned::to_owned)
                                })
                                .collect()
                        })
                        .unwrap_or_default();
                    return Ok(models);
                }
                let body: Value = resp
                    .json()
                    .await
                    .map_err(|e| llm_err(provider, format!("status {status}: {e}")))?;
                if !status.is_success() {
                    return Err(llm_err(provider, format!("HTTP {status}: {body}")));
                }
                let models = body["data"]
                    .as_array()
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|m| m["id"].as_str().map(ToOwned::to_owned))
                            .collect()
                    })
                    .unwrap_or_default();
                Ok(models)
            }
            ProviderProtocol::Ollama => {
                let url = format!("{base}/api/tags");
                let resp = self
                    .http
                    .get(&url)
                    .timeout(timeout)
                    .send()
                    .await
                    .map_err(|e| llm_err(provider, e.to_string()))?;
                let body: Value = resp
                    .json()
                    .await
                    .map_err(|e| llm_err(provider, e.to_string()))?;
                let models = body["models"]
                    .as_array()
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|m| m["name"].as_str().map(ToOwned::to_owned))
                            .collect()
                    })
                    .unwrap_or_default();
                Ok(models)
            }
            ProviderProtocol::Anthropic => {
                let mut headers = build_extra_headers(provider)?;
                if let Some(key) = provider.resolve_api_key() {
                    if base.contains("api.anthropic.com") {
                        headers.insert(
                            AUTHORIZATION,
                            HeaderValue::from_str(&format!("Bearer {key}"))
                                .map_err(|e| llm_err(provider, e.to_string()))?,
                        );
                    } else {
                        headers.insert(
                            HeaderName::from_static("x-api-key"),
                            HeaderValue::from_str(&key)
                                .map_err(|e| llm_err(provider, e.to_string()))?,
                        );
                        headers.insert(
                            AUTHORIZATION,
                            HeaderValue::from_str(&format!("Bearer {key}"))
                                .map_err(|e| llm_err(provider, e.to_string()))?,
                        );
                    }
                }
                if !headers.contains_key("anthropic-version") {
                    headers.insert(
                        HeaderName::from_static("anthropic-version"),
                        HeaderValue::from_static(ANTHROPIC_API_VERSION),
                    );
                }
                let url = if base.ends_with("/v1") {
                    format!("{base}/models")
                } else {
                    format!("{base}/v1/models")
                };
                let resp = self
                    .http
                    .get(&url)
                    .headers(headers)
                    .timeout(timeout)
                    .send()
                    .await
                    .map_err(|e| llm_err(provider, e.to_string()))?;
                if !resp.status().is_success() {
                    return Ok(provider.models.clone());
                }
                let body: Value = resp
                    .json()
                    .await
                    .map_err(|e| llm_err(provider, e.to_string()))?;
                let models = body["data"]
                    .as_array()
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|m| m["id"].as_str().map(ToOwned::to_owned))
                            .collect()
                    })
                    .unwrap_or_else(|| provider.models.clone());
                Ok(models)
            }
            ProviderProtocol::GoogleGemini => {
                let Some(key) = provider.resolve_api_key() else {
                    return Err(llm_err(
                        provider,
                        format!("missing API key ({})", provider.api_key_env),
                    ));
                };
                let mut headers = build_extra_headers(provider)?;
                headers.insert(
                    HeaderName::from_static("x-goog-api-key"),
                    HeaderValue::from_str(&key).map_err(|e| llm_err(provider, e.to_string()))?,
                );
                let url = format!("{base}/models");
                let resp = self
                    .http
                    .get(&url)
                    .headers(headers)
                    .timeout(timeout)
                    .send()
                    .await
                    .map_err(|e| llm_err(provider, e.to_string()))?;
                let body: Value = resp
                    .json()
                    .await
                    .map_err(|e| llm_err(provider, e.to_string()))?;
                let models = body["models"]
                    .as_array()
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|m| {
                                m["name"]
                                    .as_str()
                                    .map(|s| s.trim_start_matches("models/").to_owned())
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                Ok(models)
            }
        }
    }

    /// Quick connectivity & authentication check against a provider.
    ///
    /// # Errors
    /// Returns `ReforgeError::Llm` if authentication or connection fails.
    pub async fn test_connection(&self, provider: &ProviderConfig) -> Result<String> {
        let models = self.list_models(provider).await?;
        Ok(format!(
            "Connected to {} ({} models discovered)",
            provider.name,
            models.len()
        ))
    }

    // -------------------------------------------------------------------------
    // 1. OpenAI Chat Completions (universal compatible standard)
    // -------------------------------------------------------------------------
    async fn call_openai_chat(
        &self,
        provider: &ProviderConfig,
        req: &LlmRequest,
        tx: Option<&UnboundedSender<StreamEvent>>,
        cancel: &CancellationToken,
    ) -> Result<LlmResponse> {
        let base = provider.base_url.trim_end_matches('/');
        let url = format!("{base}/chat/completions");
        let mut headers = build_extra_headers(provider)?;
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));

        if let Some(key) = provider.resolve_api_key() {
            headers.insert(
                AUTHORIZATION,
                HeaderValue::from_str(&format!("Bearer {key}"))
                    .map_err(|e| llm_err(provider, e.to_string()))?,
            );
        } else if !is_local_url(base) {
            return Err(llm_err(
                provider,
                format!(
                    "missing API key: set environment variable {} or configure key in Settings (F3)",
                    provider.api_key_env
                ),
            ));
        }

        let mut msgs = Vec::with_capacity(req.messages.len() + 1);
        if !req.system_prompt.is_empty() {
            msgs.push(json!({
                "role": "system",
                "content": req.system_prompt,
            }));
        }
        for m in &req.messages {
            msgs.push(openai_chat_message(m));
        }

        let is_oai_reasoning = is_openai_reasoning_model(base, &req.model);
        let mut body = json!({
            "model": req.model,
            "messages": msgs,
            "stream": provider.supports_streaming,
        });

        if is_oai_reasoning {
            body["max_completion_tokens"] = json!(req.max_tokens);
            body["reasoning_effort"] = json!(req.reasoning_effort.label());
            if req.reasoning_effort == ReasoningEffort::None {
                body["temperature"] = json!(req.temperature);
            }
        } else {
            body["max_tokens"] = json!(req.max_tokens);
            body["temperature"] = json!(req.temperature);
        }

        if provider.supports_streaming {
            body["stream_options"] = json!({ "include_usage": true });
        }

        if req.enable_prompt_caching
            && provider.supports_prompt_caching
            && base.contains("api.openai.com")
            && let Some(ref key) = req.cache_key
        {
            body["prompt_cache_key"] = Value::String(key.clone());
        }

        if provider.supports_tools && !req.tools.is_empty() {
            body["tools"] = Value::Array(req.tools.iter().map(openai_tool_schema).collect());
        }

        let resp = self
            .http
            .post(&url)
            .headers(headers)
            .timeout(Duration::from_secs(provider.timeout_secs))
            .json(&body)
            .send()
            .await
            .map_err(|e| llm_err(provider, e.to_string()))?;

        let status = resp.status();
        if !status.is_success() {
            let err_text = resp.text().await.unwrap_or_default();
            return Err(llm_err(provider, format!("HTTP {status}: {err_text}")));
        }

        if !provider.supports_streaming {
            let data: Value = resp
                .json()
                .await
                .map_err(|e| llm_err(provider, e.to_string()))?;
            return parse_openai_non_streaming(&data, tx);
        }

        let mut content = String::new();
        let mut thinking = String::new();
        let mut usage = TokenUsage {
            turns: 1,
            ..TokenUsage::default()
        };
        let mut finish_reason = None;
        let mut pending_calls: BTreeMap<usize, (String, String, String)> = BTreeMap::new();

        let mut stream = resp.bytes_stream();
        let mut line_buf = String::new();

        loop {
            let next_chunk = tokio::select! {
                () = cancel.cancelled() => return Err(ReforgeError::Cancelled),
                chunk = stream.next() => chunk,
            };
            let Some(chunk_res) = next_chunk else {
                break;
            };
            let chunk = chunk_res.map_err(|e| llm_err(provider, e.to_string()))?;
            line_buf.push_str(&String::from_utf8_lossy(&chunk));

            while let Some(pos) = line_buf.find('\n') {
                let line = line_buf[..pos].trim().to_owned();
                line_buf.drain(..=pos);
                let Some(payload) = line.strip_prefix("data:") else {
                    continue;
                };
                let payload = payload.trim();
                if payload.is_empty() || payload == "[DONE]" {
                    continue;
                }
                let Ok(val) = serde_json::from_str::<Value>(payload) else {
                    continue;
                };

                if let Some(u) = val.get("usage").filter(|v| v.is_object()) {
                    usage.input_tokens = u["prompt_tokens"].as_u64().unwrap_or(usage.input_tokens);
                    usage.output_tokens = u["completion_tokens"]
                        .as_u64()
                        .unwrap_or(usage.output_tokens);
                    if let Some(cached) = u["prompt_tokens_details"]["cached_tokens"].as_u64() {
                        usage.cache_read_tokens = cached;
                    }
                    if let Some(sender) = tx {
                        let _ = sender.send(StreamEvent::Usage(usage.clone()));
                    }
                }

                if let Some(choice) = val["choices"].as_array().and_then(|c| c.first()) {
                    if let Some(fr) = choice["finish_reason"].as_str() {
                        finish_reason = Some(fr.to_owned());
                    }
                    let delta = &choice["delta"];
                    if let Some(rc) = delta["reasoning_content"]
                        .as_str()
                        .or_else(|| delta["reasoning"].as_str())
                        && !rc.is_empty()
                    {
                        thinking.push_str(rc);
                        if let Some(sender) = tx {
                            let _ = sender.send(StreamEvent::ThinkingDelta(rc.to_owned()));
                        }
                    }
                    if let Some(txt) = delta["content"].as_str()
                        && !txt.is_empty()
                    {
                        content.push_str(txt);
                        if let Some(sender) = tx {
                            let _ = sender.send(StreamEvent::TextDelta(txt.to_owned()));
                        }
                    }
                    if let Some(tcs) = delta["tool_calls"].as_array() {
                        for tc in tcs {
                            let idx = tc["index"].as_u64().unwrap_or(0) as usize;
                            let entry = pending_calls
                                .entry(idx)
                                .or_insert_with(|| (String::new(), String::new(), String::new()));
                            if let Some(id) = tc["id"].as_str()
                                && !id.is_empty()
                            {
                                entry.0 = id.to_owned();
                            }
                            if let Some(name) = tc["function"]["name"].as_str() {
                                entry.1.push_str(name);
                            }
                            if let Some(args) = tc["function"]["arguments"].as_str() {
                                entry.2.push_str(args);
                            }
                        }
                    }
                }
            }
        }

        let tool_calls = pending_calls
            .into_iter()
            .filter(|(_, (_, name, _))| !name.is_empty())
            .map(|(idx, (id, name, args_str))| {
                let arguments = serde_json::from_str(&args_str).unwrap_or_else(|_| json!({}));
                ToolCall {
                    id: if id.is_empty() {
                        format!("call_{idx}")
                    } else {
                        id
                    },
                    name,
                    arguments,
                    thought_signature: None,
                }
            })
            .collect();

        Ok(LlmResponse {
            content,
            thinking: (!thinking.is_empty()).then_some(thinking),
            tool_calls,
            usage,
            finish_reason,
            ..LlmResponse::default()
        })
    }

    // -------------------------------------------------------------------------
    // 2. OpenAI Responses API (/v1/responses)
    // -------------------------------------------------------------------------
    async fn call_openai_responses(
        &self,
        provider: &ProviderConfig,
        req: &LlmRequest,
        tx: Option<&UnboundedSender<StreamEvent>>,
        cancel: &CancellationToken,
    ) -> Result<LlmResponse> {
        let base = provider.base_url.trim_end_matches('/');
        let url = format!("{base}/responses");
        let mut headers = build_extra_headers(provider)?;
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        if let Some(key) = provider.resolve_api_key() {
            headers.insert(
                AUTHORIZATION,
                HeaderValue::from_str(&format!("Bearer {key}"))
                    .map_err(|e| llm_err(provider, e.to_string()))?,
            );
        } else if !is_local_url(base) {
            return Err(llm_err(
                provider,
                format!("missing API key ({})", provider.api_key_env),
            ));
        }

        let mut input = Vec::with_capacity(req.messages.len());
        for m in &req.messages {
            match m.role {
                MessageRole::User => input.push(json!({ "role": "user", "content": m.content })),
                MessageRole::Assistant => {
                    if !m.content.is_empty() {
                        input.push(json!({ "role": "assistant", "content": m.content }));
                    }
                    for tc in &m.tool_calls {
                        input.push(json!({
                            "type": "function_call",
                            "call_id": tc.id,
                            "name": tc.name,
                            "arguments": tc.arguments.to_string(),
                        }));
                    }
                }
                MessageRole::Tool => {
                    input.push(json!({
                        "type": "function_call_output",
                        "call_id": m.tool_call_id.clone().unwrap_or_default(),
                        "output": m.content,
                    }));
                }
                MessageRole::System => {
                    input.push(json!({ "role": "developer", "content": m.content }));
                }
            }
        }

        let mut body = json!({
            "model": req.model,
            "instructions": req.system_prompt,
            "input": input,
            "max_output_tokens": req.max_tokens,
            "stream": true,
        });

        if req.reasoning_effort == ReasoningEffort::None {
            body["reasoning"] = json!({ "effort": "none" });
            body["temperature"] = json!(req.temperature);
        } else {
            body["reasoning"] = json!({
                "effort": req.reasoning_effort.label(),
                "summary": "auto",
            });
        }

        if provider.supports_tools && !req.tools.is_empty() {
            body["tools"] = Value::Array(
                req.tools
                    .iter()
                    .map(|t| {
                        json!({
                            "type": "function",
                            "name": t.name,
                            "description": t.description,
                            "parameters": t.parameters,
                        })
                    })
                    .collect(),
            );
        }

        if req.enable_prompt_caching
            && provider.supports_prompt_caching
            && base.contains("api.openai.com")
            && let Some(ref key) = req.cache_key
        {
            body["prompt_cache_key"] = Value::String(key.clone());
        }

        let resp = self
            .http
            .post(&url)
            .headers(headers)
            .timeout(Duration::from_secs(provider.timeout_secs))
            .json(&body)
            .send()
            .await
            .map_err(|e| llm_err(provider, e.to_string()))?;

        let status = resp.status();
        if !status.is_success() {
            let err_text = resp.text().await.unwrap_or_default();
            return Err(llm_err(provider, format!("HTTP {status}: {err_text}")));
        }

        let mut content = String::new();
        let mut thinking = String::new();
        let mut tool_calls = Vec::new();
        let mut usage = TokenUsage {
            turns: 1,
            ..TokenUsage::default()
        };
        let mut pending: BTreeMap<String, (String, String, String)> = BTreeMap::new();
        let mut stream = resp.bytes_stream();
        let mut line_buf = String::new();

        loop {
            let next_chunk = tokio::select! {
                () = cancel.cancelled() => return Err(ReforgeError::Cancelled),
                chunk = stream.next() => chunk,
            };
            let Some(chunk_res) = next_chunk else {
                break;
            };
            let chunk = chunk_res.map_err(|e| llm_err(provider, e.to_string()))?;
            line_buf.push_str(&String::from_utf8_lossy(&chunk));

            while let Some(pos) = line_buf.find('\n') {
                let line = line_buf[..pos].trim().to_owned();
                line_buf.drain(..=pos);
                let Some(payload) = line.strip_prefix("data:") else {
                    continue;
                };
                let Ok(val) = serde_json::from_str::<Value>(payload.trim()) else {
                    continue;
                };
                match val["type"].as_str().unwrap_or("") {
                    "response.output_text.delta" => {
                        if let Some(delta) = val["delta"].as_str() {
                            content.push_str(delta);
                            if let Some(sender) = tx {
                                let _ = sender.send(StreamEvent::TextDelta(delta.to_owned()));
                            }
                        }
                    }
                    "response.reasoning_summary_text.delta" | "response.reasoning_text.delta" => {
                        if let Some(delta) = val["delta"].as_str()
                            && !delta.is_empty()
                        {
                            thinking.push_str(delta);
                            if let Some(sender) = tx {
                                let _ = sender.send(StreamEvent::ThinkingDelta(delta.to_owned()));
                            }
                        }
                    }
                    "response.output_item.added" => {
                        if val["item"]["type"].as_str() == Some("function_call") {
                            let item_id = val["item"]["id"].as_str().unwrap_or("").to_owned();
                            let call_id = val["item"]["call_id"]
                                .as_str()
                                .unwrap_or(&item_id)
                                .to_owned();
                            let name = val["item"]["name"].as_str().unwrap_or("").to_owned();
                            pending.insert(item_id, (call_id, name, String::new()));
                        }
                    }
                    "response.function_call_arguments.delta" => {
                        if let Some(item_id) = val["item_id"].as_str()
                            && let Some(delta) = val["delta"].as_str()
                            && let Some(entry) = pending.get_mut(item_id)
                        {
                            entry.2.push_str(delta);
                        }
                    }
                    "response.completed" => {
                        let u = &val["response"]["usage"];
                        usage.input_tokens = u["input_tokens"].as_u64().unwrap_or(0);
                        usage.output_tokens = u["output_tokens"].as_u64().unwrap_or(0);
                        usage.cache_read_tokens = u["input_tokens_details"]["cached_tokens"]
                            .as_u64()
                            .unwrap_or(0);
                        if let Some(sender) = tx {
                            let _ = sender.send(StreamEvent::Usage(usage.clone()));
                        }
                    }
                    _ => {}
                }
            }
        }

        for (_, (call_id, name, args)) in pending {
            if !name.is_empty() {
                tool_calls.push(ToolCall {
                    id: call_id,
                    name,
                    arguments: serde_json::from_str(&args).unwrap_or_else(|_| json!({})),
                    thought_signature: None,
                });
            }
        }

        Ok(LlmResponse {
            content,
            thinking: (!thinking.is_empty()).then_some(thinking),
            tool_calls,
            usage,
            finish_reason: Some("completed".to_owned()),
            ..LlmResponse::default()
        })
    }

    // -------------------------------------------------------------------------
    // 3. Anthropic Messages API (Claude + Anthropic-compatible proxies)
    // -------------------------------------------------------------------------
    async fn call_anthropic(
        &self,
        provider: &ProviderConfig,
        req: &LlmRequest,
        tx: Option<&UnboundedSender<StreamEvent>>,
        cancel: &CancellationToken,
    ) -> Result<LlmResponse> {
        let base = provider.base_url.trim_end_matches('/');
        let url = if base.ends_with("/v1") {
            format!("{base}/messages")
        } else {
            format!("{base}/v1/messages")
        };

        let mut headers = build_extra_headers(provider)?;
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        let api_version = headers
            .get("anthropic-version")
            .and_then(|v| v.to_str().ok())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| {
                headers.insert(
                    HeaderName::from_static("anthropic-version"),
                    HeaderValue::from_static(ANTHROPIC_API_VERSION),
                );
                ANTHROPIC_API_VERSION.to_owned()
            });
        if let Some(key) = provider.resolve_api_key() {
            if base.contains("api.anthropic.com") {
                headers.insert(
                    AUTHORIZATION,
                    HeaderValue::from_str(&format!("Bearer {key}"))
                        .map_err(|e| llm_err(provider, e.to_string()))?,
                );
            } else {
                headers.insert(
                    HeaderName::from_static("x-api-key"),
                    HeaderValue::from_str(&key).map_err(|e| llm_err(provider, e.to_string()))?,
                );
                headers.insert(
                    AUTHORIZATION,
                    HeaderValue::from_str(&format!("Bearer {key}"))
                        .map_err(|e| llm_err(provider, e.to_string()))?,
                );
            }
        } else if !is_local_url(base) {
            return Err(llm_err(
                provider,
                format!("missing API key ({})", provider.api_key_env),
            ));
        }

        let use_cache = req.enable_prompt_caching && provider.supports_prompt_caching;
        let mut system_blocks = Vec::new();
        if let (Some(static_pref), Some(env_blk)) = (&req.system_static_prefix, &req.system_env_block) {
            if !static_pref.is_empty() {
                let mut b1 = json!({ "type": "text", "text": static_pref });
                if use_cache {
                    b1["cache_control"] = json!({ "type": "ephemeral" });
                }
                system_blocks.push(b1);
            }
            if !env_blk.is_empty() {
                let mut b2 = json!({ "type": "text", "text": env_blk });
                if use_cache {
                    b2["cache_control"] = json!({ "type": "ephemeral" });
                }
                system_blocks.push(b2);
            }
        } else if !req.system_prompt.is_empty() {
            let mut blk = json!({
                "type": "text",
                "text": req.system_prompt,
            });
            if use_cache {
                blk["cache_control"] = json!({ "type": "ephemeral" });
            }
            system_blocks.push(blk);
        }

        let messages = build_anthropic_messages(&req.messages, use_cache);
        let mut body = json!({
            "model": req.model,
            "max_tokens": req.max_tokens,
            "system": system_blocks,
            "messages": messages,
            "stream": true,
        });

        // Anthropic API `2026-10-21` removed sampling parameters (`temperature`, `top_p`, `top_k`).
        // Only send `temperature` if user explicitly pinned legacy `2023-06-01` AND reasoning is off.
        if api_version == "2023-06-01" && req.reasoning_effort == ReasoningEffort::None {
            body["temperature"] = json!(req.temperature);
        }

        // Wire Adaptive Thinking + Effort Controls (Anthropic Messages API 2026-10-21).
        // Claude 5 models default `display` to "omitted" (empty thinking text), so ask for
        // the summarized form explicitly to keep the live reasoning pane populated.
        if req.reasoning_effort != ReasoningEffort::None {
            body["thinking"] = json!({ "type": "adaptive", "display": "summarized" });
            body["output_config"] = json!({ "effort": req.reasoning_effort.label() });
        }

        if provider.supports_tools && !req.tools.is_empty() {
            let mut tools_json: Vec<Value> = req
                .tools
                .iter()
                .map(|t| {
                    json!({
                        "name": t.name,
                        "description": t.description,
                        "input_schema": t.parameters,
                    })
                })
                .collect();
            if req.enable_prompt_caching
                && provider.supports_prompt_caching
                && let Some(last) = tools_json.last_mut()
            {
                last["cache_control"] = json!({ "type": "ephemeral" });
            }
            body["tools"] = Value::Array(tools_json);
        }

        let resp = self
            .http
            .post(&url)
            .headers(headers)
            .timeout(Duration::from_secs(provider.timeout_secs))
            .json(&body)
            .send()
            .await
            .map_err(|e| llm_err(provider, e.to_string()))?;

        let status = resp.status();
        if !status.is_success() {
            let err_text = resp.text().await.unwrap_or_default();
            return Err(llm_err(provider, format!("HTTP {status}: {err_text}")));
        }

        let mut content = String::new();
        let mut thinking = String::new();
        let mut usage = TokenUsage {
            turns: 1,
            ..TokenUsage::default()
        };
        let mut finish_reason = None;
        let mut blocks: BTreeMap<usize, (String, String, String)> = BTreeMap::new();
        // Signed thinking blocks keyed by stream index: (position among replayed blocks, block).
        let mut reasoning: BTreeMap<usize, (usize, Value)> = BTreeMap::new();
        let mut seen_text = false;

        let mut stream = resp.bytes_stream();
        let mut line_buf = String::new();

        loop {
            let next_chunk = tokio::select! {
                () = cancel.cancelled() => return Err(ReforgeError::Cancelled),
                chunk = stream.next() => chunk,
            };
            let Some(chunk_res) = next_chunk else {
                break;
            };
            let chunk = chunk_res.map_err(|e| llm_err(provider, e.to_string()))?;
            line_buf.push_str(&String::from_utf8_lossy(&chunk));

            while let Some(pos) = line_buf.find('\n') {
                let line = line_buf[..pos].trim().to_owned();
                line_buf.drain(..=pos);
                let Some(payload) = line.strip_prefix("data:") else {
                    continue;
                };
                let Ok(val) = serde_json::from_str::<Value>(payload.trim()) else {
                    continue;
                };
                match val["type"].as_str().unwrap_or("") {
                    "message_start" => {
                        let u = &val["message"]["usage"];
                        usage.input_tokens = u["input_tokens"].as_u64().unwrap_or(0);
                        usage.cache_read_tokens = u["cache_read_input_tokens"].as_u64().unwrap_or(0);
                        usage.cache_write_tokens =
                            u["cache_creation_input_tokens"].as_u64().unwrap_or(0);
                    }
                    "content_block_start" => {
                        let idx = val["index"].as_u64().unwrap_or(0) as usize;
                        match val["content_block"]["type"].as_str() {
                            Some("tool_use") => {
                                let id =
                                    val["content_block"]["id"].as_str().unwrap_or("").to_owned();
                                let name = val["content_block"]["name"]
                                    .as_str()
                                    .unwrap_or("")
                                    .to_owned();
                                blocks.insert(idx, (id, name, String::new()));
                            }
                            Some("text") => seen_text = true,
                            Some("thinking" | "redacted_thinking") => {
                                // Replayed assistant content is `[text?, tool_use...]`.
                                let at = usize::from(seen_text) + blocks.len();
                                reasoning.insert(idx, (at, val["content_block"].clone()));
                            }
                            _ => {}
                        }
                    }
                    "content_block_delta" => {
                        let idx = val["index"].as_u64().unwrap_or(0) as usize;
                        let delta = &val["delta"];
                        match delta["type"].as_str().unwrap_or("") {
                            "text_delta" => {
                                if let Some(txt) = delta["text"].as_str() {
                                    content.push_str(txt);
                                    if let Some(sender) = tx {
                                        let _ = sender.send(StreamEvent::TextDelta(txt.to_owned()));
                                    }
                                }
                            }
                            "signature_delta" => {
                                if let Some(sig) = delta["signature"].as_str()
                                    && let Some((_, block)) = reasoning.get_mut(&idx)
                                {
                                    block["signature"] = Value::String(sig.to_owned());
                                }
                            }
                            "thinking_delta" => {
                                if let Some(th) = delta["thinking"].as_str() {
                                    if let Some((_, block)) = reasoning.get_mut(&idx) {
                                        let mut full =
                                            block["thinking"].as_str().unwrap_or("").to_owned();
                                        full.push_str(th);
                                        block["thinking"] = Value::String(full);
                                    }
                                    thinking.push_str(th);
                                    if let Some(sender) = tx {
                                        let _ =
                                            sender.send(StreamEvent::ThinkingDelta(th.to_owned()));
                                    }
                                }
                            }
                            "input_json_delta" => {
                                if let Some(partial) = delta["partial_json"].as_str()
                                    && let Some(entry) = blocks.get_mut(&idx)
                                {
                                    entry.2.push_str(partial);
                                }
                            }
                            _ => {}
                        }
                    }
                    "message_delta" => {
                        if let Some(reason) = val["delta"]["stop_reason"].as_str() {
                            finish_reason = Some(reason.to_owned());
                        }
                        if let Some(out) = val["usage"]["output_tokens"].as_u64() {
                            usage.output_tokens = out;
                        }
                        if let Some(sender) = tx {
                            let _ = sender.send(StreamEvent::Usage(usage.clone()));
                        }
                    }
                    "error" => {
                        let kind = val["error"]["type"].as_str().unwrap_or("error");
                        let msg = val["error"]["message"].as_str().unwrap_or("stream error");
                        return Err(llm_err(provider, format!("{kind}: {msg}")));
                    }
                    _ => {}
                }
            }
        }

        let reasoning_blocks = reasoning
            .into_values()
            .filter(|(_, block)| {
                block["type"].as_str() == Some("redacted_thinking")
                    || block["signature"].as_str().is_some_and(|s| !s.is_empty())
            })
            .map(|(at, block)| json!({ "at": at, "block": block }))
            .collect();

        let tool_calls = blocks
            .into_values()
            .filter(|(_, name, _)| !name.is_empty())
            .map(|(id, name, args)| ToolCall {
                id,
                name,
                arguments: serde_json::from_str(&args).unwrap_or_else(|_| json!({})),
                thought_signature: None,
            })
            .collect();

        Ok(LlmResponse {
            content,
            thinking: (!thinking.is_empty()).then_some(thinking),
            tool_calls,
            usage,
            finish_reason,
            reasoning_blocks,
        })
    }

    // -------------------------------------------------------------------------
    // 4. Google Gemini Native API
    // -------------------------------------------------------------------------
    async fn call_gemini(
        &self,
        provider: &ProviderConfig,
        req: &LlmRequest,
        tx: Option<&UnboundedSender<StreamEvent>>,
        cancel: &CancellationToken,
    ) -> Result<LlmResponse> {
        let Some(key) = provider.resolve_api_key() else {
            return Err(llm_err(
                provider,
                format!("missing API key ({})", provider.api_key_env),
            ));
        };
        let base = provider.base_url.trim_end_matches('/');
        let url = format!("{base}/models/{}:streamGenerateContent?alt=sse", req.model);
        let mut headers = build_extra_headers(provider)?;
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        headers.insert(
            HeaderName::from_static("x-goog-api-key"),
            HeaderValue::from_str(&key).map_err(|e| llm_err(provider, e.to_string()))?,
        );

        let mut gen_cfg = json!({
            "temperature": req.temperature,
            "maxOutputTokens": req.max_tokens,
        });
        if req.reasoning_effort != ReasoningEffort::None {
            let level = match req.reasoning_effort {
                ReasoningEffort::Low => "low",
                ReasoningEffort::Medium => "medium",
                ReasoningEffort::High | ReasoningEffort::XHigh => "high",
                ReasoningEffort::None => unreachable!(),
            };
            gen_cfg["thinkingConfig"] = json!({
                "thinkingLevel": level,
                "includeThoughts": true,
            });
        }

        let mut body = json!({
            "contents": build_gemini_contents(&req.messages),
            "generationConfig": gen_cfg,
        });
        if !req.system_prompt.is_empty() {
            body["systemInstruction"] = json!({
                "parts": [{ "text": req.system_prompt }]
            });
        }
        if provider.supports_tools && !req.tools.is_empty() {
            body["tools"] = json!([{
                "functionDeclarations": req.tools.iter().map(|t| json!({
                    "name": t.name,
                    "description": t.description,
                    "parameters": t.parameters,
                })).collect::<Vec<_>>()
            }]);
        }

        let resp = self
            .http
            .post(&url)
            .headers(headers)
            .timeout(Duration::from_secs(provider.timeout_secs))
            .json(&body)
            .send()
            .await
            .map_err(|e| llm_err(provider, e.to_string()))?;

        let status = resp.status();
        if !status.is_success() {
            let err_text = resp.text().await.unwrap_or_default();
            return Err(llm_err(provider, format!("HTTP {status}: {err_text}")));
        }

        let mut content = String::new();
        let mut thinking = String::new();
        let mut tool_calls = Vec::new();
        let mut usage = TokenUsage {
            turns: 1,
            ..TokenUsage::default()
        };
        let mut finish_reason = None;
        let mut call_counter = 0usize;

        let mut stream = resp.bytes_stream();
        let mut line_buf = String::new();

        loop {
            let next_chunk = tokio::select! {
                () = cancel.cancelled() => return Err(ReforgeError::Cancelled),
                chunk = stream.next() => chunk,
            };
            let Some(chunk_res) = next_chunk else {
                break;
            };
            let chunk = chunk_res.map_err(|e| llm_err(provider, e.to_string()))?;
            line_buf.push_str(&String::from_utf8_lossy(&chunk));

            while let Some(pos) = line_buf.find('\n') {
                let line = line_buf[..pos].trim().to_owned();
                line_buf.drain(..=pos);
                let Some(payload) = line.strip_prefix("data:") else {
                    continue;
                };
                let Ok(val) = serde_json::from_str::<Value>(payload.trim()) else {
                    continue;
                };
                if let Some(u) = val.get("usageMetadata") {
                    usage.input_tokens = u["promptTokenCount"].as_u64().unwrap_or(usage.input_tokens);
                    let cand_toks = u["candidatesTokenCount"].as_u64().unwrap_or(0);
                    let thought_toks = u["thoughtsTokenCount"].as_u64().unwrap_or(0);
                    if cand_toks > 0 || thought_toks > 0 {
                        usage.output_tokens = cand_toks.saturating_add(thought_toks);
                    }
                    usage.cache_read_tokens = u["cachedContentTokenCount"]
                        .as_u64()
                        .unwrap_or(usage.cache_read_tokens);
                    if let Some(sender) = tx {
                        let _ = sender.send(StreamEvent::Usage(usage.clone()));
                    }
                }
                if let Some(cand) = val["candidates"].as_array().and_then(|c| c.first()) {
                    if let Some(fr) = cand["finishReason"].as_str() {
                        finish_reason = Some(fr.to_owned());
                    }
                    if let Some(parts) = cand["content"]["parts"].as_array() {
                        for part in parts {
                            let is_thought = part["thought"].as_bool() == Some(true);
                            if let Some(txt) = part["text"].as_str()
                                && !txt.is_empty()
                            {
                                if is_thought {
                                    thinking.push_str(txt);
                                    if let Some(sender) = tx {
                                        let _ = sender
                                            .send(StreamEvent::ThinkingDelta(txt.to_owned()));
                                    }
                                } else {
                                    content.push_str(txt);
                                    if let Some(sender) = tx {
                                        let _ = sender.send(StreamEvent::TextDelta(txt.to_owned()));
                                    }
                                }
                            }
                            if let Some(fc) = part.get("functionCall")
                                && let Some(name) = fc["name"].as_str()
                            {
                                call_counter += 1;
                                let thought_sig = part["thoughtSignature"]
                                    .as_str()
                                    .or_else(|| part["thought_signature"].as_str())
                                    .map(ToOwned::to_owned);
                                tool_calls.push(ToolCall {
                                    id: format!("gemini_call_{call_counter}"),
                                    name: name.to_owned(),
                                    arguments: fc
                                        .get("args")
                                        .cloned()
                                        .unwrap_or_else(|| json!({})),
                                    thought_signature: thought_sig,
                                });
                            }
                        }
                    }
                }
            }
        }

        Ok(LlmResponse {
            content,
            thinking: (!thinking.is_empty()).then_some(thinking),
            tool_calls,
            usage,
            finish_reason,
            ..LlmResponse::default()
        })
    }

    // -------------------------------------------------------------------------
    // 5. Ollama Native API (/api/chat NDJSON)
    // -------------------------------------------------------------------------
    async fn call_ollama(
        &self,
        provider: &ProviderConfig,
        req: &LlmRequest,
        tx: Option<&UnboundedSender<StreamEvent>>,
        cancel: &CancellationToken,
    ) -> Result<LlmResponse> {
        let base = provider.base_url.trim_end_matches('/');
        let url = format!("{base}/api/chat");
        let mut headers = build_extra_headers(provider)?;
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));

        let mut msgs = Vec::with_capacity(req.messages.len() + 1);
        if !req.system_prompt.is_empty() {
            msgs.push(json!({ "role": "system", "content": req.system_prompt }));
        }
        for m in &req.messages {
            msgs.push(openai_chat_message(m));
        }

        let mut body = json!({
            "model": req.model,
            "messages": msgs,
            "stream": true,
            "options": {
                "temperature": req.temperature,
                "num_predict": req.max_tokens,
            }
        });
        let model_lower = req.model.to_ascii_lowercase();
        if model_lower.contains("qwen3")
            || model_lower.contains("deepseek-r1")
            || model_lower.contains("gpt-oss")
            || model_lower.contains("qwq")
        {
            body["think"] = json!(req.reasoning_effort != ReasoningEffort::None);
        }
        if provider.supports_tools && !req.tools.is_empty() {
            body["tools"] = Value::Array(req.tools.iter().map(openai_tool_schema).collect());
        }

        let resp = self
            .http
            .post(&url)
            .headers(headers)
            .timeout(Duration::from_secs(provider.timeout_secs))
            .json(&body)
            .send()
            .await
            .map_err(|e| llm_err(provider, e.to_string()))?;

        let status = resp.status();
        if !status.is_success() {
            let err_text = resp.text().await.unwrap_or_default();
            return Err(llm_err(provider, format!("HTTP {status}: {err_text}")));
        }

        let mut content = String::new();
        let mut thinking = String::new();
        let mut tool_calls = Vec::new();
        let mut usage = TokenUsage {
            turns: 1,
            ..TokenUsage::default()
        };
        let mut call_counter = 0usize;
        let mut stream = resp.bytes_stream();
        let mut line_buf = String::new();

        loop {
            let next_chunk = tokio::select! {
                () = cancel.cancelled() => return Err(ReforgeError::Cancelled),
                chunk = stream.next() => chunk,
            };
            let Some(chunk_res) = next_chunk else {
                break;
            };
            let chunk = chunk_res.map_err(|e| llm_err(provider, e.to_string()))?;
            line_buf.push_str(&String::from_utf8_lossy(&chunk));

            while let Some(pos) = line_buf.find('\n') {
                let line = line_buf[..pos].trim().to_owned();
                line_buf.drain(..=pos);
                if line.is_empty() {
                    continue;
                }
                let Ok(val) = serde_json::from_str::<Value>(&line) else {
                    continue;
                };
                if let Some(th) = val["message"]["thinking"].as_str()
                    && !th.is_empty()
                {
                    thinking.push_str(th);
                    if let Some(sender) = tx {
                        let _ = sender.send(StreamEvent::ThinkingDelta(th.to_owned()));
                    }
                }
                if let Some(txt) = val["message"]["content"].as_str()
                    && !txt.is_empty()
                {
                    content.push_str(txt);
                    if let Some(sender) = tx {
                        let _ = sender.send(StreamEvent::TextDelta(txt.to_owned()));
                    }
                }
                if let Some(tcs) = val["message"]["tool_calls"].as_array() {
                    for tc in tcs {
                        if let Some(name) = tc["function"]["name"].as_str() {
                            call_counter += 1;
                            tool_calls.push(ToolCall {
                                id: format!("ollama_call_{call_counter}"),
                                name: name.to_owned(),
                                arguments: tc["function"]
                                    .get("arguments")
                                    .cloned()
                                    .unwrap_or_else(|| json!({})),
                                thought_signature: None,
                            });
                        }
                    }
                }
                if val["done"].as_bool() == Some(true) {
                    usage.input_tokens = val["prompt_eval_count"].as_u64().unwrap_or(0);
                    usage.output_tokens = val["eval_count"].as_u64().unwrap_or(0);
                    if let Some(sender) = tx {
                        let _ = sender.send(StreamEvent::Usage(usage.clone()));
                    }
                }
            }
        }

        Ok(LlmResponse {
            content,
            thinking: (!thinking.is_empty()).then_some(thinking),
            tool_calls,
            usage,
            finish_reason: Some("stop".to_owned()),
            ..LlmResponse::default()
        })
    }
}

fn openai_tool_schema(t: &ToolDefinition) -> Value {
    json!({
        "type": "function",
        "function": {
            "name": t.name,
            "description": t.description,
            "parameters": t.parameters,
        }
    })
}

fn openai_chat_message(m: &ChatMessage) -> Value {
    match m.role {
        MessageRole::System => json!({ "role": "system", "content": m.content }),
        MessageRole::User => json!({ "role": "user", "content": m.content }),
        MessageRole::Assistant => {
            let mut obj = json!({
                "role": "assistant",
                "content": if m.content.is_empty() && !m.tool_calls.is_empty() {
                    Value::Null
                } else {
                    Value::String(m.content.clone())
                },
            });
            if !m.tool_calls.is_empty() {
                obj["tool_calls"] = Value::Array(
                    m.tool_calls
                        .iter()
                        .map(|tc| {
                            json!({
                                "id": tc.id,
                                "type": "function",
                                "function": {
                                    "name": tc.name,
                                    "arguments": tc.arguments.to_string(),
                                }
                            })
                        })
                        .collect(),
                );
            }
            obj
        }
        MessageRole::Tool => json!({
            "role": "tool",
            "tool_call_id": m.tool_call_id.clone().unwrap_or_else(|| "call_0".to_owned()),
            "content": m.content,
        }),
    }
}

fn parse_openai_non_streaming(
    data: &Value,
    tx: Option<&UnboundedSender<StreamEvent>>,
) -> Result<LlmResponse> {
    let choice = &data["choices"][0];
    let msg = &choice["message"];
    let content = msg["content"].as_str().unwrap_or("").to_owned();
    let thinking = msg["reasoning_content"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    if let Some(sender) = tx
        && !content.is_empty()
    {
        let _ = sender.send(StreamEvent::TextDelta(content.clone()));
    }
    let mut tool_calls = Vec::new();
    if let Some(tcs) = msg["tool_calls"].as_array() {
        for (idx, tc) in tcs.iter().enumerate() {
            let id = tc["id"]
                .as_str()
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| format!("call_{idx}"));
            let name = tc["function"]["name"].as_str().unwrap_or("").to_owned();
            let args_raw = tc["function"]["arguments"].as_str().unwrap_or("{}");
            let arguments = serde_json::from_str(args_raw).unwrap_or_else(|_| json!({}));
            if !name.is_empty() {
                tool_calls.push(ToolCall {
                    id,
                    name,
                    arguments,
                    thought_signature: None,
                });
            }
        }
    }
    let usage = TokenUsage {
        input_tokens: data["usage"]["prompt_tokens"].as_u64().unwrap_or(0),
        output_tokens: data["usage"]["completion_tokens"].as_u64().unwrap_or(0),
        cache_read_tokens: data["usage"]["prompt_tokens_details"]["cached_tokens"]
            .as_u64()
            .unwrap_or(0),
        cache_write_tokens: 0,
        turns: 1,
    };
    Ok(LlmResponse {
        content,
        thinking,
        tool_calls,
        usage,
        finish_reason: choice["finish_reason"].as_str().map(ToOwned::to_owned),
        ..LlmResponse::default()
    })
}

fn build_anthropic_messages(messages: &[ChatMessage], enable_rolling_cache: bool) -> Vec<Value> {
    let mut out = Vec::with_capacity(messages.len());
    for m in messages {
        match m.role {
            MessageRole::System => {
                out.push(json!({
                    "role": "user",
                    "content": [{ "type": "text", "text": format!("[Context Summary]\n{}", m.content) }]
                }));
            }
            MessageRole::User => {
                out.push(json!({
                    "role": "user",
                    "content": [{ "type": "text", "text": m.content }]
                }));
            }
            MessageRole::Assistant => {
                let mut blocks = Vec::new();
                if !m.content.is_empty() {
                    blocks.push(json!({ "type": "text", "text": m.content }));
                }
                for tc in &m.tool_calls {
                    blocks.push(json!({
                        "type": "tool_use",
                        "id": tc.id,
                        "name": tc.name,
                        "input": tc.arguments,
                    }));
                }
                if blocks.is_empty() {
                    blocks.push(json!({ "type": "text", "text": "" }));
                } else {
                    blocks = interleave_reasoning_blocks(blocks, &m.reasoning_blocks);
                }
                out.push(json!({ "role": "assistant", "content": blocks }));
            }
            MessageRole::Tool => {
                out.push(json!({
                    "role": "user",
                    "content": [{
                        "type": "tool_result",
                        "tool_use_id": m.tool_call_id.clone().unwrap_or_else(|| "call_0".to_owned()),
                        "content": m.content,
                    }]
                }));
            }
        }
    }

    // Place a rolling ephemeral cache breakpoint on the penultimate user/tool turn
    // so multi-step RE loops reuse the cached KV prefix of all prior tool outputs!
    if enable_rolling_cache && out.len() >= 4 {
        let len = out.len();
        if let Some(target) = out[..len - 1]
            .iter_mut()
            .rev()
            .find(|m| m["role"].as_str() == Some("user"))
            && let Some(blocks) = target["content"].as_array_mut()
            && let Some(last_block) = blocks.last_mut()
        {
            last_block["cache_control"] = json!({ "type": "ephemeral" });
        }
    }

    out
}

/// Re-insert signed `thinking` / `redacted_thinking` blocks, unmodified and in their
/// original order, ahead of the content block each one preceded. The Messages API
/// requires them back while a tool-use turn is in progress.
fn interleave_reasoning_blocks(content: Vec<Value>, reasoning: &[Value]) -> Vec<Value> {
    if reasoning.is_empty() {
        return content;
    }
    let last = content.len().saturating_sub(1);
    let mut out = Vec::with_capacity(content.len() + reasoning.len());
    for (i, block) in content.into_iter().enumerate() {
        for entry in reasoning {
            let at = entry["at"].as_u64().map_or(0, |a| a as usize).min(last);
            if at == i && entry["block"].is_object() {
                out.push(entry["block"].clone());
            }
        }
        out.push(block);
    }
    out
}

fn build_gemini_contents(messages: &[ChatMessage]) -> Vec<Value> {
    let mut out = Vec::with_capacity(messages.len());
    for m in messages {
        match m.role {
            MessageRole::System | MessageRole::User => {
                out.push(json!({
                    "role": "user",
                    "parts": [{ "text": m.content }]
                }));
            }
            MessageRole::Assistant => {
                let mut parts = Vec::new();
                if !m.content.is_empty() {
                    parts.push(json!({ "text": m.content }));
                }
                for tc in &m.tool_calls {
                    let mut part = json!({
                        "functionCall": {
                            "name": tc.name,
                            "args": tc.arguments,
                        }
                    });
                    if let Some(ref sig) = tc.thought_signature {
                        part["thoughtSignature"] = Value::String(sig.clone());
                    }
                    parts.push(part);
                }
                out.push(json!({ "role": "model", "parts": parts }));
            }
            MessageRole::Tool => {
                out.push(json!({
                    "role": "user",
                    "parts": [{
                        "functionResponse": {
                            "name": m.tool_name.clone().unwrap_or_else(|| "tool".to_owned()),
                            "response": { "output": m.content }
                        }
                    }]
                }));
            }
        }
    }
    out
}

fn build_extra_headers(provider: &ProviderConfig) -> Result<HeaderMap> {
    let mut headers = HeaderMap::new();
    for (k, v) in &provider.extra_headers {
        let name = HeaderName::from_bytes(k.as_bytes())
            .map_err(|e| llm_err(provider, format!("invalid header name '{k}': {e}")))?;
        let val = HeaderValue::from_str(v)
            .map_err(|e| llm_err(provider, format!("invalid header value for '{k}': {e}")))?;
        headers.insert(name, val);
    }
    Ok(headers)
}

fn is_openai_reasoning_model(base_url: &str, model: &str) -> bool {
    let m = model.to_ascii_lowercase();
    base_url.contains("api.openai.com")
        || m.starts_with("gpt-6")
        || m.starts_with("gpt-5")
        || m.starts_with("o3")
        || m.starts_with("o4")
        || m.starts_with("o1")
        || m.contains("/gpt-6")
        || m.contains("/gpt-5")
}

fn is_local_url(url: &str) -> bool {
    url.contains("localhost") || url.contains("127.0.0.1") || url.contains("[::1]")
}

fn is_retryable_error(err: &ReforgeError) -> bool {
    if let ReforgeError::Llm { message, .. } = err {
        return message.contains("HTTP 429")
            || message.contains("HTTP 500")
            || message.contains("HTTP 502")
            || message.contains("HTTP 503")
            || message.contains("HTTP 504")
            || message.contains("HTTP 529")
            || message.contains("overloaded_error")
            || message.contains("timed out")
            || message.contains("connection reset");
    }
    false
}

fn llm_err(provider: &ProviderConfig, message: String) -> ReforgeError {
    ReforgeError::Llm {
        provider: provider.id.clone(),
        message,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::ToolCall;

    #[test]
    fn anthropic_replays_signed_thinking_blocks_before_their_tool_use() {
        let thinking = json!({ "type": "thinking", "thinking": "plan", "signature": "sig-1" });
        let between = json!({ "type": "redacted_thinking", "data": "opaque" });
        let call = |id: &str| ToolCall {
            id: id.to_owned(),
            name: "strings".to_owned(),
            arguments: json!({}),
            thought_signature: None,
        };
        let assistant = ChatMessage::assistant("Looking.", None, vec![call("t1"), call("t2")])
            .with_reasoning_blocks(vec![
                json!({ "at": 0, "block": thinking }),
                json!({ "at": 2, "block": between }),
            ]);
        let msgs = vec![
            ChatMessage::user("triage app.bin"),
            assistant,
            ChatMessage::tool_result("t1", "strings", "out"),
        ];

        let built = build_anthropic_messages(&msgs, false);
        let types: Vec<&str> = built[1]["content"]
            .as_array()
            .expect("assistant content")
            .iter()
            .filter_map(|b| b["type"].as_str())
            .collect();
        assert_eq!(
            types,
            ["thinking", "text", "tool_use", "redacted_thinking", "tool_use"]
        );
        assert_eq!(built[1]["content"][0]["signature"], "sig-1");
        assert_eq!(built[1]["content"][0]["thinking"], "plan");
    }

    #[test]
    fn assistant_messages_without_reasoning_are_unchanged() {
        let built = build_anthropic_messages(&[ChatMessage::assistant("hi", None, vec![])], false);
        assert_eq!(built[0]["content"], json!([{ "type": "text", "text": "hi" }]));
    }
}
