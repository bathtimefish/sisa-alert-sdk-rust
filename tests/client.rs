//! Tests against a real HTTP server on loopback (no external network).

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use sisa_alert_sdk::{
    AlertLevel, AlertStatus, SendAlertInput, SisaAlertClient, SisaAlertError, VERSION,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

// Shared test vector for every SISA alert SDK (computed with OpenSSL, not with this code):
//   printf '%s' "$BODY" | openssl dgst -sha256 -hmac "$KEY"
const KEY: &str = "whk_test_0123456789abcdef";
const VECTOR_BODY: &str = r#"{"situation_unit_id":"su_0196f3a1c2d37e5f8a9b0c1d2e3f4a5b","level":"high","title":"水位が警戒値を超えました","description":"2.31 m（警戒値 2.00 m）"}"#;
const VECTOR_SIGNATURE: &str = "b912f64d4538f46572f74962abace5415b3ad21017794a12410a4fdc7b578225";
const CREATED: &str = r#"{"alert_event_id":"ae_01a0933c8f1e7d2b9c4a5e6f7a8b9c0d","status":"created","auth_status":{"api_key":"verified","hmac_signature":"verified"},"warnings":[],"cooldown_seconds":60,"retry_after_seconds":null}"#;

fn alert() -> SendAlertInput {
    SendAlertInput {
        situation_unit_id: "su_0196f3a1c2d37e5f8a9b0c1d2e3f4a5b".into(),
        level: AlertLevel::High,
        title: "水位が警戒値を超えました".into(),
        description: "2.31 m（警戒値 2.00 m）".into(),
    }
}

/// (request head, lower-cased; body)
type Seen = Arc<Mutex<Vec<(String, String)>>>;

/// A minimal HTTP/1.1 server: answers every request with `response` after `delay`.
async fn serve(
    status_line: &'static str,
    extra_headers: String,
    body: &'static str,
    delay: Duration,
) -> (String, Seen) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let seen: Seen = Arc::default();
    let log = seen.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let log = log.clone();
            let extra_headers = extra_headers.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                let (head, body_start) = loop {
                    let n = socket.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break (String::from_utf8_lossy(&buf[..pos]).to_string(), pos + 4);
                    }
                };
                let length: usize = head
                    .lines()
                    .find_map(|l| {
                        l.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .map(|v| v.trim().parse().unwrap())
                    })
                    .unwrap_or(0);
                while buf.len() < body_start + length {
                    let n = socket.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                let request_body =
                    String::from_utf8_lossy(&buf[body_start..body_start + length]).to_string();
                log.lock().unwrap().push((head, request_body));
                tokio::time::sleep(delay).await;
                let response = format!(
                    "HTTP/1.1 {status_line}\r\n{extra_headers}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
            });
        }
    });
    (url, seen)
}

async fn json(status_line: &'static str, body: &'static str) -> (SisaAlertClient, Seen) {
    let (url, seen) = serve(
        status_line,
        "Content-Type: application/json\r\n".into(),
        body,
        Duration::ZERO,
    )
    .await;
    (
        SisaAlertClient::builder(KEY).base_url(url).build().unwrap(),
        seen,
    )
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.eq_ignore_ascii_case(name).then(|| v.trim())
    })
}

#[tokio::test]
async fn signs_the_exact_bytes_on_the_wire() {
    let (client, seen) = json("200 OK", CREATED).await;
    let result = client.send_alert(alert()).await.unwrap();
    assert_eq!(result.status, AlertStatus::Created);
    assert_eq!(
        result.alert_event_id.as_deref(),
        Some("ae_01a0933c8f1e7d2b9c4a5e6f7a8b9c0d")
    );
    assert_eq!(result.auth_status.hmac_signature, "verified");
    assert_eq!(result.cooldown_seconds, Some(60));
    assert_eq!(result.retry_after_seconds, None);

    let seen = seen.lock().unwrap();
    let (head, body) = &seen[0];
    assert!(head.starts_with("POST /alert HTTP/1.1"), "{head}");
    assert_eq!(body, VECTOR_BODY);
    assert_eq!(
        header(head, "x-sisa-signature-256"),
        Some(format!("sha256={VECTOR_SIGNATURE}").as_str())
    );
    assert_eq!(
        header(head, "authorization"),
        Some(format!("Bearer {KEY}").as_str())
    );
    assert_eq!(header(head, "content-type"), Some("application/json"));
    assert_eq!(
        header(head, "user-agent"),
        Some(format!("sisa-alert-sdk-rust/{VERSION}").as_str())
    );
}

#[tokio::test]
async fn skipped_cooldown_is_not_an_error() {
    let (client, _) = json(
        "200 OK",
        r#"{"alert_event_id":null,"status":"skipped_cooldown","auth_status":{"api_key":"verified","hmac_signature":"verified"},"warnings":[],"cooldown_seconds":60,"retry_after_seconds":23}"#,
    )
    .await;
    let result = client.send_alert(alert()).await.unwrap();
    assert_eq!(result.status, AlertStatus::SkippedCooldown);
    assert_eq!(result.alert_event_id, None);
    assert_eq!(result.retry_after_seconds, Some(23));
}

#[tokio::test]
async fn sign_false_omits_the_header() {
    let (url, seen) = serve("200 OK", String::new(), CREATED, Duration::ZERO).await;
    let client = SisaAlertClient::builder(KEY)
        .base_url(url)
        .sign(false)
        .build()
        .unwrap();
    client.send_alert(alert()).await.unwrap();
    assert_eq!(
        header(&seen.lock().unwrap()[0].0, "x-sisa-signature-256"),
        None
    );
}

#[tokio::test]
async fn errors_carry_code_request_id_and_retryable() {
    let cases: [(&'static str, u16, &'static str, &'static str, bool); 5] = [
        (
            "401 Unauthorized",
            401,
            "UNAUTHORIZED",
            r#"{"error":{"code":"UNAUTHORIZED","message":"x"},"request_id":"req_1"}"#,
            false,
        ),
        (
            "401 Unauthorized",
            401,
            "WEBHOOK_SIGNATURE_MISSING",
            r#"{"error":{"code":"WEBHOOK_SIGNATURE_MISSING","message":"x"},"request_id":"req_1"}"#,
            false,
        ),
        (
            "410 Gone",
            410,
            "ORGANIZATION_CANCELED",
            r#"{"error":{"code":"ORGANIZATION_CANCELED","message":"x"},"request_id":"req_1"}"#,
            false,
        ),
        (
            "422 Unprocessable Entity",
            422,
            "VALIDATION_ERROR",
            r#"{"error":{"code":"VALIDATION_ERROR","message":"x"},"request_id":"req_1"}"#,
            false,
        ),
        (
            "500 Internal Server Error",
            500,
            "INTERNAL_ERROR",
            r#"{"error":{"code":"INTERNAL_ERROR","message":"x"},"request_id":"req_1"}"#,
            true,
        ),
    ];
    for (line, status, code, body, retryable) in cases {
        let (client, _) = json(line, body).await;
        let error = client.send_alert(alert()).await.unwrap_err();
        assert_eq!(error.status(), Some(status));
        assert_eq!(error.code(), Some(code));
        assert_eq!(error.is_retryable(), retryable, "{status}");
        match &error {
            SisaAlertError::Server { request_id, .. } => {
                assert_eq!(request_id.as_deref(), Some("req_1"))
            }
            other => panic!("{other:?}"),
        }
        assert!(error.to_string().contains(code));
    }
}

#[tokio::test]
async fn non_json_429_and_502_are_retryable() {
    for (line, status) in [("429 Too Many Requests", 429), ("502 Bad Gateway", 502)] {
        let (url, _) = serve(
            line,
            "Content-Type: text/html\r\n".into(),
            "<html>nope</html>",
            Duration::ZERO,
        )
        .await;
        let client = SisaAlertClient::builder(KEY).base_url(url).build().unwrap();
        let error = client.send_alert(alert()).await.unwrap_err();
        assert_eq!(error.status(), Some(status));
        assert_eq!(error.code(), None);
        assert!(error.is_retryable());
    }
}

#[tokio::test]
async fn a_2xx_that_is_not_an_alert_response_is_an_error() {
    for body in [
        "<html>captive portal</html>",
        "[]",
        r#"{"status":"weird"}"#,
        "",
    ] {
        let (client, _) = json("200 OK", body).await;
        let error = client.send_alert(alert()).await.unwrap_err();
        assert!(
            matches!(
                error,
                SisaAlertError::UnexpectedResponse { status: 200, .. }
            ),
            "{body}: {error:?}"
        );
        assert!(!error.is_retryable());
    }
}

#[tokio::test]
async fn network_failure_and_timeout_are_retryable() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    drop(listener); // nothing listens here now
    let client = SisaAlertClient::builder(KEY).base_url(url).build().unwrap();
    let error = client.send_alert(alert()).await.unwrap_err();
    assert!(
        matches!(
            error,
            SisaAlertError::Transport {
                timed_out: false,
                ..
            }
        ),
        "{error:?}"
    );
    assert!(error.is_retryable());
    assert_eq!(error.status(), None);
    assert!(error.to_string().contains("refused"), "{error}");

    let (url, _) = serve("200 OK", String::new(), CREATED, Duration::from_secs(5)).await;
    let client = SisaAlertClient::builder(KEY)
        .base_url(url)
        .timeout(Duration::from_millis(200))
        .build()
        .unwrap();
    let started = Instant::now();
    let error = client.send_alert(alert()).await.unwrap_err();
    assert!(
        matches!(
            error,
            SisaAlertError::Transport {
                timed_out: true,
                ..
            }
        ),
        "{error:?}"
    );
    assert!(error.is_retryable());
    assert!(started.elapsed() < Duration::from_secs(3));
}

#[tokio::test]
async fn does_not_follow_redirects() {
    let (target_url, target_seen) = serve("200 OK", String::new(), CREATED, Duration::ZERO).await;
    let (url, seen) = serve(
        "307 Temporary Redirect",
        format!("Location: {target_url}/alert\r\n"),
        "",
        Duration::ZERO,
    )
    .await;
    let client = SisaAlertClient::builder(KEY).base_url(url).build().unwrap();
    let error = client.send_alert(alert()).await.unwrap_err();
    assert_eq!(error.status(), Some(307));
    assert_eq!(seen.lock().unwrap().len(), 1);
    assert_eq!(target_seen.lock().unwrap().len(), 0);
}

#[tokio::test]
async fn invalid_input_is_rejected_before_any_network_call() {
    let (client, seen) = json("200 OK", CREATED).await;
    let bad = [
        SendAlertInput {
            situation_unit_id: String::new(),
            ..alert()
        },
        SendAlertInput {
            title: String::new(),
            ..alert()
        },
        SendAlertInput {
            title: "あ".repeat(256),
            ..alert()
        },
        SendAlertInput {
            description: String::new(),
            ..alert()
        },
        SendAlertInput {
            description: "あ".repeat(1001),
            ..alert()
        },
    ];
    for input in bad {
        let error = client.send_alert(input).await.unwrap_err();
        assert!(
            matches!(error, SisaAlertError::InvalidInput(_)),
            "{error:?}"
        );
        assert!(!error.is_retryable());
    }
    assert_eq!(seen.lock().unwrap().len(), 0);
    // the limits count characters like the server (emoji = 1)
    client
        .send_alert(SendAlertInput {
            title: "🚨".repeat(255),
            description: "🚨".repeat(1000),
            ..alert()
        })
        .await
        .unwrap();
    assert_eq!(seen.lock().unwrap().len(), 1);
}

#[test]
fn builder_rejects_bad_settings() {
    for result in [
        SisaAlertClient::new(""),
        SisaAlertClient::builder(KEY)
            .base_url("http://example.com")
            .build(),
        SisaAlertClient::builder(KEY)
            .base_url("ftp://example.com")
            .build(),
        SisaAlertClient::builder(KEY).base_url("not a url").build(),
        SisaAlertClient::builder(KEY)
            .timeout(Duration::ZERO)
            .build(),
    ] {
        assert!(matches!(result, Err(SisaAlertError::InvalidInput(_))));
    }
    SisaAlertClient::new(KEY).unwrap();
    SisaAlertClient::builder(KEY)
        .base_url("http://localhost:8000/")
        .build()
        .unwrap();
}

#[tokio::test]
async fn the_key_does_not_leak() {
    let (client, _) = json(
        "401 Unauthorized",
        r#"{"error":{"code":"UNAUTHORIZED","message":"x"}}"#,
    )
    .await;
    let error = client.send_alert(alert()).await.unwrap_err();
    let down = SisaAlertClient::builder(KEY)
        .base_url("http://127.0.0.1:1")
        .build()
        .unwrap();
    let down_error = down.send_alert(alert()).await.unwrap_err();
    let dump = format!(
        "{client:?} {:?} {error:?} {error} {down_error:?} {down_error}",
        SisaAlertClient::builder(KEY)
    );
    assert!(!dump.contains(KEY), "{dump}");
}

#[test]
fn levels_serialize_lowercase() {
    for (level, text) in [
        (AlertLevel::Low, "low"),
        (AlertLevel::Medium, "medium"),
        (AlertLevel::High, "high"),
        (AlertLevel::Critical, "critical"),
    ] {
        assert_eq!(
            serde_json::to_string(&level).unwrap(),
            format!("\"{text}\"")
        );
    }
}
