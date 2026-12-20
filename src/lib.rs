//! Client for the alert webhook (`POST /alert`) of [SISA](https://sisa.jp),
//! an incident-response service for work sites. Use it to send alerts from
//! sensors, IoT gateways and monitoring systems to a SISA Situation Unit.
//!
//! ```no_run
//! use sisa_alert_sdk::{AlertLevel, AlertStatus, SendAlertInput, SisaAlertClient};
//!
//! # async fn run() -> Result<(), sisa_alert_sdk::SisaAlertError> {
//! // The Situation Unit's Webhook API Key (not an organization API key).
//! let client = SisaAlertClient::new(std::env::var("SISA_WEBHOOK_KEY").unwrap_or_default())?;
//!
//! let result = client
//!     .send_alert(SendAlertInput {
//!         situation_unit_id: "su_...".into(),
//!         level: AlertLevel::High,
//!         title: "Water level above the warning line (2.31 m)".into(),
//!         description: "Warning line: 2.00 m. Gauge #3.".into(),
//!     })
//!     .await?;
//!
//! if result.status == AlertStatus::SkippedCooldown {
//!     // Not an error, but the alert was NOT recorded and nobody was notified.
//!     // If the condition still holds after `retry_after_seconds`, send the current state again.
//! }
//! # Ok(())
//! # }
//! ```
//!
//! [`SisaAlertClient::send_alert`] is `async` and needs a Tokio runtime
//! (it is built on `reqwest`). The client never retries by itself: see
//! [`SisaAlertError::is_retryable`] and [`SendAlertResult::retry_after_seconds`].
//!
//! API reference: <https://docs.sisa.jp/api/alert>

use std::fmt;
use std::time::Duration;

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

/// The version of this SDK.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

const DEFAULT_BASE_URL: &str = "https://api.sisa.jp";
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);
const ALERT_PATH: &str = "/alert";
const TITLE_MAX: usize = 255;
const DESCRIPTION_MAX: usize = 1000;

type HmacSha256 = Hmac<Sha256>;

/// Severity of an alert.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum AlertLevel {
    Low,
    Medium,
    High,
    Critical,
}

/// Input to [`SisaAlertClient::send_alert`].
#[derive(Debug, Clone)]
pub struct SendAlertInput {
    /// `su_…`
    pub situation_unit_id: String,
    pub level: AlertLevel,
    /// 1–255 characters. Shown in the push notification.
    pub title: String,
    /// 1–1000 characters.
    pub description: String,
}

#[derive(Debug, Serialize)]
struct AlertRequestBody<'a> {
    situation_unit_id: &'a str,
    level: AlertLevel,
    title: &'a str,
    description: &'a str,
}

/// What the server did with the alert.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum AlertStatus {
    /// The alert was recorded and the members were notified.
    Created,
    /// The Situation Unit's cooldown suppressed the alert: it was NOT
    /// recorded and nobody was notified.
    SkippedCooldown,
}

/// How the request was authenticated, as reported by the server.
#[derive(Debug, Clone, Deserialize)]
pub struct AuthStatus {
    pub api_key: String,
    pub hmac_signature: String,
}

/// A non-fatal warning returned alongside a successful response.
#[derive(Debug, Clone, Deserialize)]
pub struct AlertWarning {
    pub code: String,
    pub message: String,
}

/// Parsed response from `POST /alert`.
#[derive(Debug, Clone, Deserialize)]
#[non_exhaustive]
pub struct SendAlertResult {
    /// `ae_…`, or `None` when the alert was skipped.
    pub alert_event_id: Option<String>,
    pub status: AlertStatus,
    pub auth_status: AuthStatus,
    #[serde(default)]
    pub warnings: Vec<AlertWarning>,
    /// The Situation Unit's cooldown in seconds (`0` = none). `None` if the
    /// server did not say.
    #[serde(default)]
    pub cooldown_seconds: Option<u32>,
    /// Only for [`AlertStatus::SkippedCooldown`]: seconds until the next
    /// alert is accepted.
    #[serde(default)]
    pub retry_after_seconds: Option<u32>,
}

/// Errors returned by this crate.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SisaAlertError {
    /// The input was rejected before any network call. Nothing was sent.
    #[error("invalid input: {0}")]
    InvalidInput(String),
    /// No response arrived: network failure or timeout.
    #[error("{}", if *.timed_out { "request timed out".to_string() } else { format!("request failed (network error): {}", root_cause(.source)) })]
    Transport {
        timed_out: bool,
        #[source]
        source: reqwest::Error,
    },
    /// The server answered with a non-2xx status.
    #[error("server returned status {status}{}", .code.as_deref().map(|c| format!(" ({c})")).unwrap_or_default())]
    Server {
        status: u16,
        /// SISA's `error.code` (`UNAUTHORIZED`, `WEBHOOK_SIGNATURE_MISSING`,
        /// `ORGANIZATION_CANCELED`, `VALIDATION_ERROR`, …) when the body carried one.
        code: Option<String>,
        /// SISA's `request_id`, for support.
        request_id: Option<String>,
        /// The raw response body.
        body: String,
    },
    /// A 2xx response that is not an alert response (e.g. a captive portal).
    #[error("response was not understood (status {status})")]
    UnexpectedResponse { status: u16, body: String },
}

/// reqwest only says "error sending request"; the reason (DNS, refused,
/// certificate, ...) is at the end of the source chain.
fn root_cause(error: &reqwest::Error) -> String {
    let mut current: &dyn std::error::Error = error;
    while let Some(next) = current.source() {
        current = next;
    }
    current.to_string()
}

impl SisaAlertError {
    /// `true` for network failures, timeouts, 429 and 5xx. `false`
    /// otherwise: resending the same request cannot succeed (401/422) or
    /// must stop for good (410: the organization was canceled).
    pub fn is_retryable(&self) -> bool {
        match self {
            Self::Transport { .. } => true,
            Self::Server { status, .. } => *status == 429 || *status >= 500,
            _ => false,
        }
    }

    /// The HTTP status, when a response arrived.
    pub fn status(&self) -> Option<u16> {
        match self {
            Self::Server { status, .. } | Self::UnexpectedResponse { status, .. } => Some(*status),
            _ => None,
        }
    }

    /// SISA's `error.code`, when the response carried one.
    pub fn code(&self) -> Option<&str> {
        match self {
            Self::Server { code, .. } => code.as_deref(),
            _ => None,
        }
    }
}

#[derive(Deserialize)]
struct ErrorEnvelope {
    #[serde(default)]
    error: Option<ErrorBody>,
    #[serde(default)]
    request_id: Option<String>,
}

#[derive(Deserialize)]
struct ErrorBody {
    #[serde(default)]
    code: Option<String>,
}

/// Builder for [`SisaAlertClient`]. Create it with [`SisaAlertClient::builder`].
#[derive(Clone)]
pub struct SisaAlertClientBuilder {
    api_key: String,
    base_url: String,
    sign: bool,
    timeout: Duration,
}

impl SisaAlertClientBuilder {
    /// Defaults to `https://api.sisa.jp`. Must be `https` (plain `http` is
    /// accepted for loopback only).
    pub fn base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = base_url.into();
        self
    }

    /// Send `X-Sisa-Signature-256` (default `true`). Situation Units verify
    /// it by default; turn it off only for a unit with signature
    /// verification disabled.
    pub fn sign(mut self, sign: bool) -> Self {
        self.sign = sign;
        self
    }

    /// Per-request timeout (default 10 s).
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    pub fn build(self) -> Result<SisaAlertClient, SisaAlertError> {
        if self.api_key.is_empty() {
            return Err(SisaAlertError::InvalidInput("api_key is required".into()));
        }
        if self.timeout.is_zero() {
            return Err(SisaAlertError::InvalidInput(
                "timeout must be positive".into(),
            ));
        }
        let url = reqwest::Url::parse(&self.base_url)
            .map_err(|_| SisaAlertError::InvalidInput("base_url must be an absolute URL".into()))?;
        // The key travels in the Authorization header: never send it over
        // plain HTTP (loopback is allowed for local test servers).
        let loopback = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
        if !(url.scheme() == "https" || (url.scheme() == "http" && loopback)) {
            return Err(SisaAlertError::InvalidInput(
                "base_url must use https".into(),
            ));
        }
        let http = reqwest::Client::builder()
            .timeout(self.timeout)
            // Never follow a redirect with the key and a signed body.
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(format!("sisa-alert-sdk-rust/{VERSION}"))
            .build()
            .map_err(|e| SisaAlertError::InvalidInput(format!("building the HTTP client: {e}")))?;
        Ok(SisaAlertClient {
            api_key: self.api_key,
            endpoint: format!("{}{}", self.base_url.trim_end_matches('/'), ALERT_PATH),
            sign: self.sign,
            http,
        })
    }
}

// The key must not show up in logs.
impl fmt::Debug for SisaAlertClientBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SisaAlertClientBuilder")
            .field("base_url", &self.base_url)
            .field("sign", &self.sign)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

/// Client for SISA's alert webhook. Cheap to clone; safe to share.
#[derive(Clone)]
pub struct SisaAlertClient {
    api_key: String,
    endpoint: String,
    sign: bool,
    http: reqwest::Client,
}

impl fmt::Debug for SisaAlertClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SisaAlertClient")
            .field("endpoint", &self.endpoint)
            .field("sign", &self.sign)
            .finish_non_exhaustive()
    }
}

fn check_text(name: &str, value: &str, max: usize) -> Result<(), SisaAlertError> {
    if value.is_empty() {
        return Err(SisaAlertError::InvalidInput(format!("{name} is required")));
    }
    // The server counts characters (code points), not bytes.
    let length = value.chars().count();
    if length > max {
        return Err(SisaAlertError::InvalidInput(format!(
            "{name} must be at most {max} characters (got {length})"
        )));
    }
    Ok(())
}

impl SisaAlertClient {
    /// A client with the defaults (`https://api.sisa.jp`, signing on,
    /// 10 s timeout). `api_key` is the Situation Unit's Webhook API Key.
    pub fn new(api_key: impl Into<String>) -> Result<Self, SisaAlertError> {
        Self::builder(api_key).build()
    }

    pub fn builder(api_key: impl Into<String>) -> SisaAlertClientBuilder {
        SisaAlertClientBuilder {
            api_key: api_key.into(),
            base_url: DEFAULT_BASE_URL.to_string(),
            sign: true,
            timeout: DEFAULT_TIMEOUT,
        }
    }

    /// Sends one alert.
    ///
    /// Returns `Ok` for every 2xx response, including
    /// [`AlertStatus::SkippedCooldown`].
    pub async fn send_alert(
        &self,
        input: SendAlertInput,
    ) -> Result<SendAlertResult, SisaAlertError> {
        if input.situation_unit_id.is_empty() {
            return Err(SisaAlertError::InvalidInput(
                "situation_unit_id is required".into(),
            ));
        }
        check_text("title", &input.title, TITLE_MAX)?;
        check_text("description", &input.description, DESCRIPTION_MAX)?;

        // Build the JSON body exactly once -- the same bytes are both signed
        // and sent, so nothing can re-serialize the payload between signing
        // and transmission.
        let raw_body = serde_json::to_vec(&AlertRequestBody {
            situation_unit_id: &input.situation_unit_id,
            level: input.level,
            title: &input.title,
            description: &input.description,
        })
        .map_err(|e| SisaAlertError::InvalidInput(e.to_string()))?;

        let mut request = self
            .http
            .post(&self.endpoint)
            .header("Content-Type", "application/json")
            .header("Authorization", format!("Bearer {}", self.api_key));

        if self.sign {
            let mut mac = HmacSha256::new_from_slice(self.api_key.as_bytes())
                .expect("HMAC can take a key of any length");
            mac.update(&raw_body);
            let signature = hex::encode(mac.finalize().into_bytes());
            request = request.header("X-Sisa-Signature-256", format!("sha256={signature}"));
        }

        let transport = |e: reqwest::Error| SisaAlertError::Transport {
            timed_out: e.is_timeout(),
            source: e.without_url(),
        };
        let response = request.body(raw_body).send().await.map_err(transport)?;
        let status = response.status();
        let body = response.text().await.map_err(transport)?;

        if !status.is_success() {
            // A 429 or 502 from the front proxy is not JSON: that is fine.
            let envelope = serde_json::from_str::<ErrorEnvelope>(&body).ok();
            let (code, request_id) = match envelope {
                Some(e) => (e.error.and_then(|b| b.code), e.request_id),
                None => (None, None),
            };
            return Err(SisaAlertError::Server {
                status: status.as_u16(),
                code,
                request_id,
                body,
            });
        }

        serde_json::from_str(&body).map_err(|_| SisaAlertError::UnexpectedResponse {
            status: status.as_u16(),
            body,
        })
    }
}
