//! The example from the README. Run: SISA_WEBHOOK_KEY=... cargo run --example send_alert
//! (edit the Situation Unit ID first; this sends a real alert)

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
