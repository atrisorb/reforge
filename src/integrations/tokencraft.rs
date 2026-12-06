//! Standalone integration for **`storytold/tokencraft`** (`tokencraft` AI Gateway).
//!
//! TokenCraft is an independent pure-Rust multi-provider, multi-modal AI gateway
//! (language, image, video, audio, 3D) listening by default on `http://127.0.0.1:4000`.
//! It is NOT a creative app inside the Craft App Suite — it is standalone AI routing
//! infrastructure usable with or without ArtCraft.
//!
//! Supported gateway surfaces:
//! - `GET /ready` — health & readiness probe
//! - `GET /v1/catalog/models` — operator-reviewed model & modality catalog
//! - `POST /v1/quotes` — pre-flight cost & budget quotes
//! - `GET /v1/requests/{id}` — async request & artifact tracking

use crate::config::AppConfig;
use crate::error::{ReforgeError, Result};
use reqwest::header::{AUTHORIZATION, HeaderMap, HeaderValue};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::PathBuf;
use std::time::{Duration, Instant};

/// Readiness health report from TokenCraft `GET /ready`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenCraftHealth {
    pub root_url: String,
    pub ready: bool,
    pub http_status: Option<u16>,
    pub latency_ms: u128,
    pub detail: String,
    pub binary_path: Option<PathBuf>,
}

/// Normalized entry from TokenCraft `GET /v1/catalog/models`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TokenCraftCatalogEntry {
    pub id: String,
    pub provider: Option<String>,
    pub modality: Option<String>,
    pub pricing_summary: Option<String>,
}

/// Native client for the standalone `storytold/tokencraft` gateway.
#[derive(Debug, Clone)]
pub struct TokenCraftClient {
    pub root_url: String,
    pub api_key: Option<String>,
    pub binary_path: Option<PathBuf>,
    http: reqwest::Client,
}

impl TokenCraftClient {
    /// Construct from Reforge's `tokencraft` provider configuration (default `http://127.0.0.1:4000`).
    #[must_use]
    pub fn from_config(cfg: &AppConfig) -> Self {
        let (base_url, api_key) = cfg
            .providers
            .get("tokencraft")
            .map(|p| (p.base_url.clone(), p.resolve_api_key()))
            .unwrap_or_else(|| {
                (
                    "http://127.0.0.1:4000/v1".to_owned(),
                    std::env::var("TOKENCRAFT_API_KEY").ok(),
                )
            });

        let root_url = base_url
            .trim_end_matches('/')
            .trim_end_matches("/v1")
            .to_owned();

        let binary_path = discover_tokencraft_binary();
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .build()
            .unwrap_or_default();

        Self {
            root_url,
            api_key,
            binary_path,
            http,
        }
    }

    /// Probe `GET {root}/ready`. Never fails on connection refused; returns `ready: false` cleanly.
    pub async fn check_ready(&self) -> TokenCraftHealth {
        let url = format!("{}/ready", self.root_url);
        let started = Instant::now();
        let resp = self
            .http
            .get(&url)
            .headers(self.auth_headers())
            .timeout(Duration::from_secs(5))
            .send()
            .await;
        let latency_ms = started.elapsed().as_millis();

        match resp {
            Ok(r) => {
                let code = r.status().as_u16();
                let ok = r.status().is_success();
                let body = r.text().await.unwrap_or_default();
                TokenCraftHealth {
                    root_url: self.root_url.clone(),
                    ready: ok,
                    http_status: Some(code),
                    latency_ms,
                    detail: if body.trim().is_empty() {
                        format!("HTTP {code}")
                    } else {
                        body.trim().chars().take(200).collect()
                    },
                    binary_path: self.binary_path.clone(),
                }
            }
            Err(e) => TokenCraftHealth {
                root_url: self.root_url.clone(),
                ready: false,
                http_status: None,
                latency_ms,
                detail: format!("unreachable ({e})"),
                binary_path: self.binary_path.clone(),
            },
        }
    }

    /// Fetch available models & modalities from `GET {root}/v1/catalog/models`.
    ///
    /// # Errors
    /// Returns `ReforgeError::Llm` if the gateway is unreachable or returns a non-2xx status.
    pub async fn fetch_catalog(&self) -> Result<Vec<TokenCraftCatalogEntry>> {
        let url = format!("{}/v1/catalog/models", self.root_url);
        let resp = self
            .http
            .get(&url)
            .headers(self.auth_headers())
            .send()
            .await
            .map_err(|e| ReforgeError::Llm {
                provider: "tokencraft".to_owned(),
                message: format!("catalog request failed ({url}): {e}"),
            })?;
        let status = resp.status();
        let body: Value = resp.json().await.map_err(|e| ReforgeError::Llm {
            provider: "tokencraft".to_owned(),
            message: format!("HTTP {status} invalid JSON: {e}"),
        })?;
        if !status.is_success() {
            return Err(ReforgeError::Llm {
                provider: "tokencraft".to_owned(),
                message: format!("HTTP {status}: {body}"),
            });
        }

        let arr = body["models"]
            .as_array()
            .or_else(|| body["data"].as_array())
            .or_else(|| body.as_array())
            .cloned()
            .unwrap_or_default();

        let entries = arr
            .iter()
            .filter_map(|item| {
                let id = item["id"]
                    .as_str()
                    .or_else(|| item["model"].as_str())
                    .or_else(|| item["slug"].as_str())?
                    .to_owned();
                let provider = item["provider"]
                    .as_str()
                    .or_else(|| item["supplier"].as_str())
                    .map(ToOwned::to_owned);
                let modality = item["modality"]
                    .as_str()
                    .or_else(|| item["kind"].as_str())
                    .or_else(|| item["type"].as_str())
                    .map(ToOwned::to_owned);
                let pricing_summary = item.get("pricing").map(|p| {
                    let s = p.to_string();
                    s.chars().take(120).collect()
                });
                Some(TokenCraftCatalogEntry {
                    id,
                    provider,
                    modality,
                    pricing_summary,
                })
            })
            .collect();

        Ok(entries)
    }

    /// Request a pre-flight cost/budget quote via `POST {root}/v1/quotes`.
    ///
    /// # Errors
    /// Returns `ReforgeError::Llm` if the request fails or returns non-2xx.
    pub async fn request_quote(
        &self,
        model: &str,
        modality: &str,
        input_units: u64,
    ) -> Result<Value> {
        let url = format!("{}/v1/quotes", self.root_url);
        let payload = json!({
            "model": model,
            "modality": modality,
            "input_units": input_units,
        });
        let resp = self
            .http
            .post(&url)
            .headers(self.auth_headers())
            .json(&payload)
            .send()
            .await
            .map_err(|e| ReforgeError::Llm {
                provider: "tokencraft".to_owned(),
                message: format!("quote request failed ({url}): {e}"),
            })?;
        let status = resp.status();
        let body: Value = resp.json().await.map_err(|e| ReforgeError::Llm {
            provider: "tokencraft".to_owned(),
            message: format!("HTTP {status} invalid JSON: {e}"),
        })?;
        if !status.is_success() {
            return Err(ReforgeError::Llm {
                provider: "tokencraft".to_owned(),
                message: format!("HTTP {status}: {body}"),
            });
        }
        Ok(body)
    }

    /// Inspect an asynchronous multimodal/LLM request via `GET {root}/v1/requests/{request_id}`.
    ///
    /// # Errors
    /// Returns `ReforgeError::Llm` if the request fails or returns non-2xx.
    pub async fn inspect_request(&self, request_id: &str) -> Result<Value> {
        let clean_id = request_id.trim();
        if clean_id.is_empty() || clean_id.contains('/') || clean_id.contains("..") {
            return Err(ReforgeError::Llm {
                provider: "tokencraft".to_owned(),
                message: "invalid request_id".to_owned(),
            });
        }
        let url = format!("{}/v1/requests/{clean_id}", self.root_url);
        let resp = self
            .http
            .get(&url)
            .headers(self.auth_headers())
            .send()
            .await
            .map_err(|e| ReforgeError::Llm {
                provider: "tokencraft".to_owned(),
                message: format!("request status failed ({url}): {e}"),
            })?;
        let status = resp.status();
        let body: Value = resp.json().await.map_err(|e| ReforgeError::Llm {
            provider: "tokencraft".to_owned(),
            message: format!("HTTP {status} invalid JSON: {e}"),
        })?;
        if !status.is_success() {
            return Err(ReforgeError::Llm {
                provider: "tokencraft".to_owned(),
                message: format!("HTTP {status}: {body}"),
            });
        }
        Ok(body)
    }

    fn auth_headers(&self) -> HeaderMap {
        let mut headers = HeaderMap::new();
        if let Some(ref key) = self.api_key
            && let Ok(hv) = HeaderValue::from_str(&format!("Bearer {key}"))
        {
            headers.insert(AUTHORIZATION, hv);
        }
        headers
    }
}

fn discover_tokencraft_binary() -> Option<PathBuf> {
    if let Some(p) = crate::re::tools::find_on_path("tokencraft") {
        return Some(p);
    }
    let home = dirs::home_dir()?;
    let candidate = home.join(".cargo").join("bin").join(if cfg!(windows) {
        "tokencraft.exe"
    } else {
        "tokencraft"
    });
    candidate.is_file().then_some(candidate)
}
