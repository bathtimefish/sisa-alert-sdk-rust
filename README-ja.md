# sisa-alert-sdk（Rust）

現場のインシデント対応サービス [SISA](https://sisa.jp) のアラート Webhook（`POST /alert`）を呼ぶ、
非同期の Rust クライアントです。センサー・IoT ゲートウェイ・監視システムから、
SISA の監視ユニットへアラートを送るのに使います。

- `reqwest`（rustls）の上に作っています。Tokio のランタイムが必要です。
- 送るバイト列そのものに、毎回 HMAC-SHA256 の署名を付けます。
- API の仕様: <https://docs.sisa.jp/api/alert> ／ 設計ガイド: <https://docs.sisa.jp/api/alert-design>

English: [README.md](README.md)

## インストール

crates.io にはまだ登録していません。GitHub から入れてください。

```sh
cargo add --git https://github.com/bathtimefish/sisa-alert-sdk-rust --tag v0.1.0 sisa-alert-sdk
cargo add tokio --features macros,rt-multi-thread
```

## 使い方

```rust
use sisa_alert_sdk::{AlertLevel, AlertStatus, SendAlertInput, SisaAlertClient};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 監視ユニットの Webhook API Key
    let client = SisaAlertClient::new(std::env::var("SISA_WEBHOOK_KEY")?)?;

    let sent = client
        .send_alert(SendAlertInput {
            situation_unit_id: "su_...".into(),
            level: AlertLevel::High, // Low | Medium | High | Critical
            title: "水位が警戒値を超えました(2.31 m)".into(),
            description: "警戒値 2.00 m。水位計 3 番。現地でポンプの運転を確認してください。".into(),
        })
        .await;

    match sent {
        Ok(result) if result.status == AlertStatus::SkippedCooldown => {
            // エラーではありませんが、アラートは記録されず、誰にも通知されていません。
            // result.retry_after_seconds の後もまだ異常が続いていれば、いまの状況を送り直します。
        }
        Ok(_) => {}
        Err(error) if error.is_retryable() => {
            // 通信の失敗・タイムアウト・429・5xx: 間隔を空けて送り直す
        }
        // 401・422: キー・署名・入力を直す。410: 送信を止める
        Err(error) => return Err(error.into()),
    }
    Ok(())
}
```

Webhook API Key はソースコードに書かず（環境変数などから読みます）、ログにも出さないでください。
クライアントを `{:?}` で出力しても、キーは表示されません。

## API

### `SisaAlertClient::new(api_key)` ／ `SisaAlertClient::builder(api_key)…build()`

どちらも `Result<SisaAlertClient, SisaAlertError>` を返します。ビルダーのメソッド:

| メソッド | 既定 | |
|---|---|---|
| `base_url(..)` | `https://api.sisa.jp` | `https` だけ（`http` はループバックに限り使えます）。 |
| `sign(bool)` | `true` | `X-Sisa-Signature-256` を付けます。監視ユニットは既定で署名を検証します。署名検証を無効にした監視ユニットのときだけ外してください。 |
| `timeout(Duration)` | 10 秒 | 1 回のリクエストのタイムアウト。 |

`api_key` は送り先の監視ユニットの Webhook API Key です（組織の API キーではありません）。
クライアントは軽く複製でき、タスクの間で共有できます。

### `client.send_alert(SendAlertInput).await`

`title` は 1〜255 文字、`description` は 1〜1000 文字です。`Ok(SendAlertResult)`:

| フィールド | |
|---|---|
| `status` | `AlertStatus::Created`、または `AlertStatus::SkippedCooldown`（監視ユニットのクールダウンで受け付けなかった。記録されません）。 |
| `alert_event_id` | `Option<String>`: `ae_…`。スキップされたときは `None`。 |
| `cooldown_seconds` | `Option<u32>`: 監視ユニットのクールダウンの秒数（`0` はなし）。 |
| `retry_after_seconds` | `Option<u32>`: スキップされたときだけ、次のアラートが受け付けられるまでの秒数。 |
| `auth_status` | サーバーが返した `api_key`・`hmac_signature`。 |
| `warnings` | 通常は空です。 |

`Err(SisaAlertError)`:

| バリアント | |
|---|---|
| `InvalidInput(String)` | 通信の前に入力を拒否しました。何も送っていません。 |
| `Transport { timed_out, source }` | 応答がありませんでした（通信の失敗・タイムアウト）。 |
| `Server { status, code, request_id, body }` | 2xx 以外。`code` は SISA の `error.code`（`UNAUTHORIZED`・`WEBHOOK_SIGNATURE_MISSING`・`ORGANIZATION_CANCELED`・`VALIDATION_ERROR` など）。問い合わせのときは `request_id` を添えてください。 |
| `UnexpectedResponse { status, body }` | 2xx だがアラートの応答ではない（Wi-Fi の認証画面など）。 |

補助: `is_retryable()`（`Transport`・`429`・`5xx` のとき `true`）・`status()`・`code()`。

このクライアントは自分では再送しません。再送の方針（間隔・どれだけ古いアラートまで送るか）は、
機器やシステムの側で決めてください。

## 知っておくこと

- クールダウンは監視ユニットごとに働き、`level` を見ません。クールダウン中は、重要度が上がったアラートも
  スキップされます。`retry_after_seconds` の後に、いまの状況を送り直してください。
- `/alert` に月間の回数の上限はありませんが、同じ接続元から短い時間に大量に送ると `429` が返ることがあります。
- リクエストの本文は 1 回だけ JSON にし、その同じバイト列に署名して送ります。
- リダイレクトは追いません。

## テスト

```sh
cargo test   # 手元の HTTP サーバーを相手にします（外部とは通信しません）
```

## ライセンス

[MIT](LICENSE)
