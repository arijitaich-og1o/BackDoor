//! Model clients. One trait, two wire formats: OpenAI-compatible chat
//! completions (OpenAI, Ollama, LM Studio, vLLM, llama.cpp server, OpenRouter,
//! ...) and the Anthropic Messages API.

use anyhow::{anyhow, bail, Result};
use serde_json::{json, Value};
use std::future::Future;
use std::time::Duration;

pub trait ModelClient: Send + Sync {
    fn complete(&self, prompt: &str) -> impl Future<Output = Result<String>> + Send;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provider {
    OpenAi,
    Anthropic,
}

impl Provider {
    pub fn parse(s: &str) -> Result<Self> {
        match s.to_lowercase().as_str() {
            "" | "openai" | "openai-compatible" | "ollama" => Ok(Provider::OpenAi),
            "anthropic" => Ok(Provider::Anthropic),
            other => bail!("unknown provider '{other}' (use 'openai' or 'anthropic')"),
        }
    }
    pub fn default_key_env(self) -> &'static str {
        match self {
            Provider::OpenAi => "OPENAI_API_KEY",
            Provider::Anthropic => "ANTHROPIC_API_KEY",
        }
    }
}

pub struct HttpClient {
    http: reqwest::Client,
    provider: Provider,
    base_url: String,
    model: String,
    api_key: Option<String>,
    max_tokens: u32,
    /// Only sent to OpenAI-compatible APIs; None omits the field.
    temperature: Option<f32>,
}

impl HttpClient {
    pub fn new(
        provider: Provider,
        base_url: Option<String>,
        model: String,
        api_key: Option<String>,
        max_tokens: u32,
        temperature: Option<f32>,
    ) -> Result<Self> {
        let base_url = base_url
            .filter(|u| !u.is_empty())
            .unwrap_or_else(|| match provider {
                Provider::OpenAi => "https://api.openai.com/v1".to_string(),
                Provider::Anthropic => "https://api.anthropic.com".to_string(),
            })
            .trim_end_matches('/')
            .to_string();
        let http = reqwest::Client::builder().timeout(Duration::from_secs(180)).build()?;
        Ok(HttpClient { http, provider, base_url, model, api_key, max_tokens, temperature })
    }

    pub fn describe(&self) -> String {
        format!("{} @ {}", self.model, self.base_url)
    }

    fn request(&self, prompt: &str) -> reqwest::RequestBuilder {
        let messages = json!([{ "role": "user", "content": prompt }]);
        match self.provider {
            Provider::OpenAi => {
                let mut body = json!({ "model": self.model, "messages": messages, "max_tokens": self.max_tokens });
                if let Some(t) = self.temperature {
                    body["temperature"] = json!(t);
                }
                let mut req = self.http.post(format!("{}/chat/completions", self.base_url)).json(&body);
                if let Some(k) = &self.api_key {
                    req = req.bearer_auth(k);
                }
                req
            }
            Provider::Anthropic => {
                // This API rejects sampling parameters on current models, so none are sent.
                let body = json!({ "model": self.model, "messages": messages, "max_tokens": self.max_tokens });
                let mut req = self
                    .http
                    .post(format!("{}/v1/messages", self.base_url))
                    .header("anthropic-version", "2026-10-21")
                    .json(&body);
                if let Some(k) = &self.api_key {
                    req = req.header("x-api-key", k);
                }
                req
            }
        }
    }

    fn extract(&self, v: &Value) -> Result<String> {
        match self.provider {
            Provider::OpenAi => v["choices"][0]["message"]["content"]
                .as_str()
                .map(str::to_string)
                .ok_or_else(|| anyhow!("response had no choices[0].message.content")),
            Provider::Anthropic => {
                if v["stop_reason"] == "refusal" {
                    return Ok("[model refused]".to_string());
                }
                let blocks = v["content"].as_array().ok_or_else(|| anyhow!("response had no content array"))?;
                Ok(blocks
                    .iter()
                    .filter(|b| b["type"] == "text")
                    .filter_map(|b| b["text"].as_str())
                    .collect::<Vec<_>>()
                    .join(""))
            }
        }
    }
}

impl ModelClient for HttpClient {
    async fn complete(&self, prompt: &str) -> Result<String> {
        let mut last = anyhow!("no attempt made");
        for attempt in 0..4u32 {
            if attempt > 0 {
                tokio::time::sleep(Duration::from_millis(800 * (1 << attempt))).await;
            }
            match self.request(prompt).send().await {
                Ok(resp) => {
                    let status = resp.status();
                    let text = resp.text().await.unwrap_or_default();
                    if status.is_success() {
                        let v: Value = serde_json::from_str(&text)?;
                        return self.extract(&v);
                    }
                    let brief: String = text.chars().take(300).collect();
                    last = anyhow!("HTTP {status}: {brief}");
                    if !(status.as_u16() == 429 || status.is_server_error()) {
                        break;
                    }
                }
                Err(e) => last = anyhow!("request failed: {e}"),
            }
        }
        Err(last)
    }
}
