# sisa-alert-sdk (Rust)

Async Rust client for the alert webhook (`POST /alert`) of [SISA](https://sisa.jp),
an incident-response service for work sites. Use it to send alerts from sensors,
IoT gateways and monitoring systems to a SISA Situation Unit.

- Built on `reqwest` (rustls); needs a Tokio runtime.
- Signs every request (HMAC-SHA256) over the exact bytes it sends.
- API reference: <https://docs.sisa.jp/api/alert> · Design guide: <https://docs.sisa.jp/api/alert-design>

日本語: [README-ja.md](README-ja.md)

## Install

Not on crates.io yet; install from GitHub:

```sh
cargo add --git https://github.com/bathtimefish/sisa-alert-sdk-rust --tag v0.1.0 sisa-alert-sdk
cargo add tokio --features macros,rt-multi-thread
```

## Usage

```rust
use sisa_alert_sdk::{AlertLevel, AlertStatus, SendAlertInput, SisaAlertClient};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // The Situation Unit's Webhook API Key
    let client = SisaAlertClient::new(std::env::var("SISA_WEBHOOK_KEY")?)?;

    let sent = client
        .send_alert(SendAlertInput {
            situation_unit_id: "su_...".into(),
            level: AlertLevel::High, // Low | Medium | High | Critical
            title: "Water level above the warning line (2.31 m)".into(),
            description: "Warning line: 2.00 m. Gauge #3. Please check the pump on site.".into(),
        })
        .await;

    match sent {
        Ok(result) if result.status == AlertStatus::SkippedCooldown => {
            // Not an error, but the alert was NOT recorded and nobody was notified.
            // If the condition still holds after result.retry_after_seconds, send the current state again.
        }
        Ok(_) => {}
        Err(error) if error.is_retryable() => {
            // network failure, timeout, 429 or 5xx: retry later with backoff
        }
        // 401 / 422: fix the key, the signature or the input. 410: stop sending for good.
        Err(error) => return Err(error.into()),
    }
    Ok(())
}
```

Keep the Webhook API Key out of your source code (read it from an environment variable
or a secret store) and out of your logs. `{:?}` on the client does not show the key.

## API

### `SisaAlertClient::new(api_key)` / `SisaAlertClient::builder(api_key)…build()`

Both return `Result<SisaAlertClient, SisaAlertError>`. Builder methods:

| Method | Default | |
|---|---|---|
| `base_url(..)` | `https://api.sisa.jp` | Must be `https` (plain `http` is accepted for loopback only). |
| `sign(bool)` | `true` | Send `X-Sisa-Signature-256`. Situation Units verify it by default; turn it off only for a unit with signature verification disabled. |
| `timeout(Duration)` | 10 s | Per-request timeout. |

`api_key` is the target Situation Unit's Webhook API Key (not an organization API key).
The client is cheap to clone and safe to share between tasks.

### `client.send_alert(SendAlertInput).await`

`title` is 1–255 characters, `description` 1–1000. `Ok(SendAlertResult)`:

| Field | |
|---|---|
| `status` | `AlertStatus::Created`, or `AlertStatus::SkippedCooldown` (suppressed by the unit's cooldown; not recorded). |
| `alert_event_id` | `Option<String>`: `ae_…`, or `None` when skipped. |
| `cooldown_seconds` | `Option<u32>`: the unit's cooldown (`0` = none). |
| `retry_after_seconds` | `Option<u32>`: only when skipped, seconds until the next alert is accepted. |
| `auth_status` | `api_key`, `hmac_signature` as reported by the server. |
| `warnings` | Usually empty. |

`Err(SisaAlertError)`:

| Variant | |
|---|---|
| `InvalidInput(String)` | Rejected before any network call; nothing was sent. |
| `Transport { timed_out, source }` | No response arrived (network failure or timeout). |
| `Server { status, code, request_id, body }` | Non-2xx. `code` is SISA's `error.code`: `UNAUTHORIZED`, `WEBHOOK_SIGNATURE_MISSING`, `ORGANIZATION_CANCELED`, `VALIDATION_ERROR`, … Quote `request_id` when contacting support. |
| `UnexpectedResponse { status, body }` | A 2xx that is not an alert response (e.g. a captive portal). |

Helpers: `is_retryable()` (`true` for `Transport`, `429` and `5xx`), `status()`, `code()`.

The client never retries by itself; retry policy (backoff, how long to keep an alert)
belongs to your device or system.

## Notes

- The cooldown applies per Situation Unit and ignores `level`: an escalation sent inside
  the window is skipped like any other alert. Resend the current state after `retry_after_seconds`.
- `/alert` has no monthly quota, but a burst from one source can get `429`.
- The request body is JSON-serialized exactly once; those same bytes are signed and sent.
- Redirects are not followed.

## Testing

```sh
cargo test   # against a local HTTP server (no external network)
```

## License

[MIT](LICENSE)
