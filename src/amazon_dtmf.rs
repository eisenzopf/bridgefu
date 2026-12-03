//! Connect WebRTC keypad input uses the participant API, independently of audio.
use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use rvoip_amazon_connect::{
    ChimeWebRtcMediaConnector, ConnectError, ConnectMediaCloseOutcome, ConnectMediaConnectOptions,
    ConnectMediaConnector, ConnectMediaDtmfEvent, ConnectMediaHealth, ConnectMediaSession,
    ConnectMediaTerminalCause, ConnectionData, Result,
};
use rvoip_core::{capability::NegotiatedCodecs, stream::MediaStream};
use serde::Deserialize;
use tokio::sync::{mpsc, watch, Mutex};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DtmfTransport {
    #[default]
    Participant,
    Rfc4733,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ConnectDtmfConfig {
    pub transport: DtmfTransport,
    /// Optional HTTPS participant-service origin (for example, a VPC endpoint).
    pub participant_endpoint: Option<String>,
    pub request_timeout_secs: u64,
    /// Includes waiting for earlier digits on this contact.
    pub send_timeout_secs: u64,
    /// Minimum quiet time between participant API sends on one contact.
    pub inter_digit_ms: u64,
}

impl Default for ConnectDtmfConfig {
    fn default() -> Self {
        Self {
            transport: DtmfTransport::Participant,
            participant_endpoint: None,
            request_timeout_secs: 5,
            send_timeout_secs: 30,
            inter_digit_ms: 250,
        }
    }
}

impl ConnectDtmfConfig {
    pub fn validate(&self) -> std::result::Result<(), &'static str> {
        if !(1..=60).contains(&self.request_timeout_secs)
            || !(1..=120).contains(&self.send_timeout_secs)
            || self.send_timeout_secs < self.request_timeout_secs
            || self.inter_digit_ms > 2_000
        {
            return Err("invalid aws.dtmf timing bounds");
        }
        if let Some(endpoint) = &self.participant_endpoint {
            let url = url::Url::parse(endpoint).map_err(|_| "invalid participant endpoint")?;
            if url.scheme() != "https"
                || url.host_str().is_none()
                || !url.username().is_empty()
                || url.password().is_some()
                || url.query().is_some()
                || url.fragment().is_some()
                || url.path() != "/"
            {
                return Err("participant endpoint must be an HTTPS origin without credentials");
            }
        }
        Ok(())
    }

    fn endpoint(&self, region: &str) -> Result<url::Url> {
        if let Some(endpoint) = &self.participant_endpoint {
            return url::Url::parse(endpoint).map_err(|_| failure());
        }
        if region.is_empty()
            || region.len() > 64
            || !region
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(failure());
        }
        let suffix = if region.starts_with("cn-") {
            "amazonaws.com.cn"
        } else {
            "amazonaws.com"
        };
        url::Url::parse(&format!("https://participant.connect.{region}.{suffix}/"))
            .map_err(|_| failure())
    }
}

fn failure() -> ConnectError {
    // Never retain response bodies, URLs, bearer tokens, or keypad content in errors.
    ConnectError::Control("participant DTMF request failed".into())
}

pub struct ParticipantMediaConnector {
    config: ConnectDtmfConfig,
    region: String,
    client: reqwest::Client,
    inner: Arc<dyn ConnectMediaConnector>,
}

impl ParticipantMediaConnector {
    pub fn new(config: ConnectDtmfConfig, region: String) -> anyhow::Result<Self> {
        config.validate().map_err(anyhow::Error::msg)?;
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(config.request_timeout_secs))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Self {
            config,
            region,
            client,
            inner: Arc::new(ChimeWebRtcMediaConnector),
        })
    }
}

#[async_trait]
impl ConnectMediaConnector for ParticipantMediaConnector {
    async fn connect(
        &self,
        connection: &ConnectionData,
        options: ConnectMediaConnectOptions,
    ) -> Result<Arc<dyn ConnectMediaSession>> {
        if self.config.transport == DtmfTransport::Rfc4733 {
            return self.inner.connect(connection, options).await;
        }
        let endpoint = self.config.endpoint(&self.region)?;
        if connection.participant_token.is_empty() {
            return Err(failure());
        }
        let dtmf = ParticipantDtmf {
            config: self.config.clone(),
            endpoint,
            client: self.client.clone(),
            participant_token: Zeroizing::new(connection.participant_token.clone()),
            state: Mutex::new(SendState::default()),
            cancelled: CancellationToken::new(),
        };
        let inner = self.inner.connect(connection, options).await?;
        Ok(Arc::new(ParticipantSession { inner, dtmf }))
    }
}

struct Credentials {
    token: Zeroizing<String>,
    expires: DateTime<Utc>,
}
#[derive(Default)]
struct SendState {
    credentials: Option<Credentials>,
    next_send: Option<tokio::time::Instant>,
}
struct ParticipantDtmf {
    config: ConnectDtmfConfig,
    endpoint: url::Url,
    client: reqwest::Client,
    participant_token: Zeroizing<String>,
    state: Mutex<SendState>,
    cancelled: CancellationToken,
}

impl ParticipantDtmf {
    async fn post(
        &self,
        path: &str,
        token: &str,
        body: serde_json::Value,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let mut bearer = reqwest::header::HeaderValue::from_str(token).map_err(|_| failure())?;
        bearer.set_sensitive(true);
        let mut response = self
            .client
            .post(self.endpoint.join(path).map_err(|_| failure())?)
            .header("X-Amz-Bearer", bearer)
            .json(&body)
            .send()
            .await
            .map_err(|_| failure())?;
        if !response.status().is_success() {
            return Err(failure());
        }
        let mut bytes = Zeroizing::new(Vec::new());
        while let Some(chunk) = response.chunk().await.map_err(|_| failure())? {
            if bytes.len() + chunk.len() > 65_536 {
                return Err(failure());
            }
            bytes.extend_from_slice(&chunk);
        }
        Ok(bytes)
    }

    async fn send(&self, digits: &str) -> Result<()> {
        if digits.is_empty()
            || digits.len() > 128
            || !digits
                .bytes()
                .all(|b| b.is_ascii_digit() || b"*#ABCD".contains(&b))
        {
            return Err(failure());
        }
        let operation = async {
            // A fair mutex serializes sends and preserves repeated keys. The
            // entire wait is bounded and is cancelled when media closes.
            let mut state = self.state.lock().await;
            if state
                .credentials
                .as_ref()
                .is_none_or(|c| c.expires <= Utc::now() + chrono::Duration::seconds(30))
            {
                let bytes = self
                    .post(
                        "participant/connection",
                        &self.participant_token,
                        serde_json::json!({"Type":["CONNECTION_CREDENTIALS"]}),
                    )
                    .await?;
                let mut value: serde_json::Value =
                    serde_json::from_slice(&bytes).map_err(|_| failure())?;
                let token = match value["ConnectionCredentials"]["ConnectionToken"].take() {
                    serde_json::Value::String(token) if !token.is_empty() => Zeroizing::new(token),
                    _ => return Err(failure()),
                };
                let expires = value["ConnectionCredentials"]["Expiry"]
                    .as_str()
                    .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
                    .map(|d| d.with_timezone(&Utc))
                    .filter(|d| *d > Utc::now() + chrono::Duration::seconds(30))
                    .ok_or_else(failure)?;
                state.credentials = Some(Credentials { token, expires });
            }
            for digit in digits.chars() {
                if let Some(next_send) = state.next_send {
                    tokio::time::sleep_until(next_send).await;
                }
                let token = &state.credentials.as_ref().ok_or_else(failure)?.token;
                // No automatic replay after ambiguous failures. One idempotency
                // token identifies this logical key, including repeated keys.
                let body = serde_json::json!({"ContentType":"audio/dtmf", "Content":digit.to_string(), "ClientToken":uuid::Uuid::new_v4().to_string()});
                self.post("participant/message", token, body).await?;
                state.next_send = Some(
                    tokio::time::Instant::now() + Duration::from_millis(self.config.inter_digit_ms),
                );
            }
            Ok(())
        };
        tokio::select! {
            biased;
            _ = self.cancelled.cancelled() => Err(ConnectError::Cancelled),
            result = tokio::time::timeout(Duration::from_secs(self.config.send_timeout_secs), operation) =>
                result.map_err(|_| ConnectError::Timeout("participant DTMF"))?,
        }
    }
}

struct ParticipantSession {
    inner: Arc<dyn ConnectMediaSession>,
    dtmf: ParticipantDtmf,
}

#[async_trait]
impl ConnectMediaSession for ParticipantSession {
    fn negotiated_codecs(&self) -> NegotiatedCodecs {
        self.inner.negotiated_codecs()
    }
    fn streams(&self) -> Vec<Arc<dyn MediaStream>> {
        self.inner.streams()
    }
    fn take_dtmf_events(&self) -> Option<mpsc::Receiver<ConnectMediaDtmfEvent>> {
        self.inner.take_dtmf_events()
    }
    fn subscribe_terminal(&self) -> watch::Receiver<Option<ConnectMediaTerminalCause>> {
        self.inner.subscribe_terminal()
    }
    fn health(&self) -> ConnectMediaHealth {
        self.inner.health()
    }
    async fn hold(&self) -> Result<()> {
        self.inner.hold().await
    }
    async fn resume(&self) -> Result<()> {
        self.inner.resume().await
    }
    async fn send_dtmf(&self, digits: &str, _duration_ms: u32) -> Result<()> {
        self.dtmf.send(digits).await
    }
    async fn close_until(&self, deadline: Instant) -> Result<ConnectMediaCloseOutcome> {
        self.dtmf.cancelled.cancel();
        self.inner.close_until(deadline).await
    }
    fn abort(&self) {
        self.dtmf.cancelled.cancel();
        self.inner.abort();
    }
}

impl Drop for ParticipantSession {
    fn drop(&mut self) {
        self.dtmf.cancelled.cancel();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        extract::State,
        http::{HeaderMap, StatusCode},
        response::{IntoResponse, Response},
        routing::post,
        Json, Router,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Default)]
    struct Api {
        connections: AtomicUsize,
        messages: Mutex<Vec<serde_json::Value>>,
        reject: bool,
        redirect: bool,
        stall: bool,
        leaked: AtomicUsize,
    }

    async fn connection(
        State(api): State<Arc<Api>>,
        headers: HeaderMap,
        Json(body): Json<serde_json::Value>,
    ) -> Json<serde_json::Value> {
        assert_eq!(headers["X-Amz-Bearer"], "private-participant-token");
        assert_eq!(body, serde_json::json!({"Type":["CONNECTION_CREDENTIALS"]}));
        api.connections.fetch_add(1, Ordering::SeqCst);
        Json(
            serde_json::json!({"ConnectionCredentials":{"ConnectionToken":"private-connection-token", "Expiry":(Utc::now()+chrono::Duration::hours(1)).to_rfc3339()}}),
        )
    }
    async fn message(
        State(api): State<Arc<Api>>,
        headers: HeaderMap,
        Json(body): Json<serde_json::Value>,
    ) -> Response {
        assert_eq!(headers["X-Amz-Bearer"], "private-connection-token");
        api.messages.lock().await.push(body);
        if api.stall {
            std::future::pending::<()>().await;
        }
        if api.redirect {
            return (StatusCode::TEMPORARY_REDIRECT, [("location", "/capture")]).into_response();
        }
        if api.reject {
            return (StatusCode::FORBIDDEN, "private-error-body").into_response();
        }
        Json(serde_json::json!({"Id":"test-message"})).into_response()
    }
    async fn capture(State(api): State<Arc<Api>>) -> StatusCode {
        api.leaked.fetch_add(1, Ordering::SeqCst);
        StatusCode::OK
    }
    async fn fixture(api: Arc<Api>) -> (Arc<ParticipantDtmf>, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint =
            url::Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
        let router = Router::new()
            .route("/participant/connection", post(connection))
            .route("/participant/message", post(message))
            .route("/capture", post(capture))
            .with_state(api);
        let task = tokio::spawn(async move {
            axum::serve(listener, router).await.unwrap();
        });
        let config = ConnectDtmfConfig {
            inter_digit_ms: 0,
            request_timeout_secs: 1,
            send_timeout_secs: 1,
            ..Default::default()
        };
        let client = ParticipantMediaConnector::new(config.clone(), "us-west-2".into())
            .unwrap()
            .client;
        // Plain HTTP is a private loopback test seam; public configuration rejects it.
        (
            Arc::new(ParticipantDtmf {
                config,
                endpoint,
                client,
                participant_token: Zeroizing::new("private-participant-token".into()),
                state: Mutex::new(SendState::default()),
                cancelled: CancellationToken::new(),
            }),
            task,
        )
    }

    #[tokio::test]
    async fn full_sequence_preserves_zeroes_repeats_and_distinct_idempotency_tokens() {
        let api = Arc::new(Api::default());
        let (dtmf, server) = fixture(api.clone()).await;
        let digits = "0012345678909988#";
        dtmf.send(digits).await.unwrap();
        let messages = api.messages.lock().await;
        assert_eq!(
            messages
                .iter()
                .map(|m| m["Content"].as_str().unwrap())
                .collect::<String>(),
            digits
        );
        assert!(messages.iter().all(|m| m["ContentType"] == "audio/dtmf"));
        let tokens: std::collections::HashSet<_> = messages
            .iter()
            .map(|m| m["ClientToken"].as_str().unwrap())
            .collect();
        assert_eq!(tokens.len(), digits.len());
        drop(messages);
        dtmf.send("0").await.unwrap();
        assert_eq!(api.connections.load(Ordering::SeqCst), 1);
        dtmf.state
            .lock()
            .await
            .credentials
            .as_mut()
            .unwrap()
            .expires = Utc::now();
        dtmf.send("1").await.unwrap();
        assert_eq!(api.connections.load(Ordering::SeqCst), 2);
        server.abort();
    }

    #[tokio::test]
    async fn failures_are_redacted_not_replayed_and_redirects_cannot_forward_tokens() {
        for redirect in [false, true] {
            let api = Arc::new(Api {
                reject: !redirect,
                redirect,
                ..Default::default()
            });
            let (dtmf, server) = fixture(api.clone()).await;
            let error = dtmf.send("5").await.unwrap_err();
            let text = format!("{error} {error:?}");
            assert!(!text.contains("private-"));
            assert_eq!(api.messages.lock().await.len(), 1);
            assert_eq!(api.leaked.load(Ordering::SeqCst), 0);
            server.abort();
        }
    }

    #[tokio::test]
    async fn close_cancels_an_inflight_send_and_rejects_later_digits() {
        let api = Arc::new(Api {
            stall: true,
            ..Default::default()
        });
        let (dtmf, server) = fixture(api.clone()).await;
        let sending = {
            let dtmf = dtmf.clone();
            tokio::spawn(async move { dtmf.send("55").await })
        };
        tokio::time::timeout(Duration::from_secs(1), async {
            while api.messages.lock().await.is_empty() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        dtmf.cancelled.cancel();
        assert!(matches!(
            sending.await.unwrap(),
            Err(ConnectError::Cancelled)
        ));
        assert!(matches!(dtmf.send("6").await, Err(ConnectError::Cancelled)));
        assert_eq!(api.messages.lock().await.len(), 1);
        server.abort();
    }

    #[tokio::test]
    async fn queue_wait_is_bounded_and_invalid_sequences_never_start_requests() {
        let api = Arc::new(Api::default());
        let (dtmf, server) = fixture(api.clone()).await;
        for digits in ["", "12w3", "1 2", "private-sequence"] {
            assert!(dtmf.send(digits).await.is_err());
        }
        assert_eq!(api.connections.load(Ordering::SeqCst), 0);
        let _held = dtmf.state.lock().await;
        assert!(matches!(
            dtmf.send("1").await,
            Err(ConnectError::Timeout(_))
        ));
        assert_eq!(api.connections.load(Ordering::SeqCst), 0);
        server.abort();
    }

    #[test]
    fn operator_configuration_supports_legacy_transport_and_secure_endpoint_overrides() {
        let legacy: ConnectDtmfConfig =
            serde_json::from_value(serde_json::json!({"transport":"rfc4733"})).unwrap();
        assert_eq!(legacy.transport, DtmfTransport::Rfc4733);
        assert!(legacy.validate().is_ok());
        for endpoint in [
            "http://example.com",
            "https://user:secret@example.com",
            "https://example.com/?token=secret",
            "https://example.com/path",
            "https://example.com/#secret",
        ] {
            assert!(ConnectDtmfConfig {
                participant_endpoint: Some(endpoint.into()),
                ..Default::default()
            }
            .validate()
            .is_err());
        }
        let custom = ConnectDtmfConfig {
            participant_endpoint: Some("https://participant.example.com:8443".into()),
            inter_digit_ms: 500,
            ..Default::default()
        };
        custom.validate().unwrap();
        assert_eq!(
            custom.endpoint("ignored").unwrap().host_str(),
            Some("participant.example.com")
        );
        assert_eq!(
            ConnectDtmfConfig::default()
                .endpoint("cn-north-1")
                .unwrap()
                .host_str(),
            Some("participant.connect.cn-north-1.amazonaws.com.cn")
        );
        assert!(ConnectDtmfConfig::default().endpoint("bad/region").is_err());
    }
}
