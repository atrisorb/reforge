//! Exercise each HTTP parser against an isolated loopback endpoint.
use reforge::{
    config::{ProviderProtocol, ReasoningEffort, default_providers},
    llm::{LlmClient, LlmRequest, LlmResponse},
    session::ChatMessage,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use tokio_util::sync::CancellationToken;

async fn replay(
    protocol: ProviderProtocol,
    body: &'static str,
) -> reforge::error::Result<LlmResponse> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let mut provider = default_providers()["openai"].clone();
    provider.protocol = protocol;
    provider.base_url = format!("http://{}", listener.local_addr()?);
    provider.api_key = Some("fixture".into());
    provider.timeout_secs = 5;
    provider.max_retries = 0;
    let request = LlmRequest {
        model: "fixture".into(),
        system_prompt: String::new(),
        system_static_prefix: None,
        system_env_block: None,
        cache_key: None,
        messages: vec![ChatMessage::user("hi")],
        tools: vec![],
        temperature: 0.0,
        max_tokens: 32,
        reasoning_effort: ReasoningEffort::None,
        enable_prompt_caching: false,
    };
    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = [0; 8192];
        socket.read_exact(&mut buf[..1]).await.unwrap();
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        socket.write_all(response.as_bytes()).await.unwrap();
        socket.shutdown().await.unwrap();
        while socket.read(&mut buf).await.is_ok_and(|n| n > 0) {}
    });
    let result = LlmClient::new()
        .complete(&provider, &request, None, CancellationToken::new())
        .await;
    server.abort();
    result
}

#[tokio::test]
async fn all_protocols_preserve_unicode_and_last_event_at_eof() {
    use ProviderProtocol::*;
    for (protocol, body) in [
        (
            OpenAiChat,
            r#"data: {"choices":[{"delta":{"content":"città"},"finish_reason":"stop"}]}"#,
        ),
        (
            OpenAiResponses,
            r#"data: {"type":"response.output_text.delta","delta":"città"}
data: {"type":"response.completed","response":{"usage":{"input_tokens":42}}}"#,
        ),
        (
            Anthropic,
            r#"data: {"type":"message_start","message":{"usage":{"input_tokens":5,"cache_read_input_tokens":70,"cache_creation_input_tokens":25}}}
data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"città"}}
data: {"type":"message_delta","delta":{"stop_reason":"end_turn"}}"#,
        ),
        (
            GoogleGemini,
            r#"data: {"candidates":[{"content":{"parts":[{"text":"città"}]},"finishReason":"STOP"}]}"#,
        ),
        (
            Ollama,
            r#"{"message":{"content":"città"},"done":true,"done_reason":"length"}"#,
        ),
    ] {
        let result = replay(protocol, body).await.unwrap();
        assert_eq!(result.content, "città", "{protocol:?}");
        assert!(result.finish_reason.is_some());
        match protocol {
            Anthropic => {
                assert_eq!(result.usage.total(), 100);
                assert_eq!(result.usage.cache_hit_ratio_pct(), Some(70));
            }
            OpenAiResponses => assert_eq!(result.usage.input_tokens, 42),
            Ollama => assert_eq!(result.finish_reason.as_deref(), Some("length")),
            _ => {}
        }
    }
}

#[tokio::test]
async fn partial_responses_cannot_claim_success() {
    for (protocol, body, marker) in [
        (
            ProviderProtocol::OpenAiChat,
            r#"data: {"choices":[{"delta":{"content":"partial"}}]}"#,
            "finish_reason",
        ),
        (
            ProviderProtocol::GoogleGemini,
            r#"data: {"candidates":[{"content":{"parts":[{"text":"partial"}]}}]}"#,
            "finishReason",
        ),
        (
            ProviderProtocol::Anthropic,
            r#"data: {"type":"content_block_delta","delta":{"type":"text_delta","text":"partial"}}"#,
            "stop_reason",
        ),
        (
            ProviderProtocol::OpenAiResponses,
            r#"data: {"type":"response.output_text.delta","delta":"partial"}"#,
            "response.completed",
        ),
        (
            ProviderProtocol::Ollama,
            r#"{"message":{"content":"partial"},"done":false}"#,
            "before done",
        ),
    ] {
        let error = replay(protocol, body).await.unwrap_err();
        assert!(error.to_string().contains(marker), "{error}");
    }
}
