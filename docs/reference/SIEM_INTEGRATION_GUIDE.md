# SIEM Integration Guide

The `chio-siem` crate forwards Chio tool receipts to external SIEM systems. It is an optional dependency of `chio-cli`, enabled with the `siem` Cargo feature. The crate is deliberately isolated from `chio-kernel` to keep the kernel TCB free of HTTP client dependencies.

## Building with SIEM Support

```bash
cargo build -p chio-cli --features siem
```

Without `--features siem`, the `chio-siem` crate is not compiled and the binary has no SIEM functionality. The rest of Chio operates identically.

## Architecture

`chio-siem` opens its own read-only SQLite connection to the kernel's receipt database. It never writes to the kernel store and does not link against `chio-kernel`. The `ExporterManager` pulls receipts using a seq-based cursor, builds `SiemEvent` values, and fans each batch out to all registered exporters.

```
chio-kernel (writes receipts) --> receipts.sqlite3 <-- ExporterManager (read-only)
                                                               |
                                                     +------ fan out ------+
                                                     v                     v
                                             SplunkHecExporter   ElasticsearchExporter
```

## ExporterManager Cursor Pull

`ExporterManager` is configured with `SiemConfig`:

```rust
pub struct SiemConfig {
    pub db_path: PathBuf,         // path to kernel receipt SQLite file
    pub poll_interval: Duration,  // default: 5 seconds
    pub batch_size: usize,        // default: 100 receipts per poll
    pub max_retries: u32,         // default: 3 attempts per exporter
    pub base_backoff_ms: u64,     // default: 500 ms (doubles on each retry)
    pub dlq_capacity: usize,      // default: 1000 entries
    pub rate_limit: Option<RateLimitConfig>, // optional per-exporter batch throttle
    pub trusted_kernel_keys: BTreeSet<String>, // kernel keys whose receipt signatures are accepted
    pub read_context: ReceiptReadContext,      // must be the local operator admin-all boundary
    pub cursor_db_path: PathBuf,  // SIEM-owned writable SQLite file for per-exporter progress
}
```

On each tick the manager reads from its read-only connection, queries `SELECT seq, raw_json FROM chio_tool_receipts WHERE seq > cursor ORDER BY seq ASC LIMIT batch_size`, parses receipts into `SiemEvent` values, and calls `export_batch` on each registered exporter. Each exporter's high-water mark advances only over events it accepted; the read cursor resumes at the slowest registered exporter, so a failed batch is redelivered (at-least-once).

If `rate_limit` is set, each exporter gets its own token bucket keyed by
exporter name. The manager waits for capacity before sending the next batch, so
burst traffic is delayed rather than silently dropped.

High-water marks persist in `cursor_db_path`, so a restart resumes where each exporter stopped. Redelivered events are duplicates; Splunk HEC (timestamp dedup) and Elasticsearch (idempotent `_id` upsert) handle them safely.

Run the manager:

```rust
let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
manager.run(cancel_rx).await;
// To stop: let _ = cancel_tx.send(true);
```

## Splunk HEC Setup

```rust
use chio_siem::exporters::splunk::{SplunkConfig, SplunkHecExporter};

let config = SplunkConfig {
    endpoint: "https://splunk.example.com:8088".to_string(),
    hec_token: "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx".to_string(),
    sourcetype: "chio:receipt".to_string(),  // default
    index: Some("chio_audit".to_string()),   // omit to use HEC token default
    host: Some("chio-node-01".to_string()),  // optional
};
let exporter = SplunkHecExporter::new(config)?;
manager.add_exporter(Box::new(exporter));
```

The exporter POSTs newline-separated JSON event envelopes to `{endpoint}/services/collector/event`. Each envelope wraps the full `ChioReceipt` JSON under the `"event"` key with `time`, `sourcetype`, and optional `index`/`host` fields.

The `Authorization` header is `Splunk {hec_token}`. The exporter's TLS configuration comes from `chio-tls` with `Profile::External`: TLS 1.3, the hybrid key-exchange group `X25519MLKEM768` or `SECP384R1MLKEM1024`, and WebPKI roots ([CHIO-PQ-1.md](../../spec/CHIO-PQ-1.md) section 14). The SIEM's certificate chain is boundary-register row 12. `TODO(pq-code)`: confirm the root store (`webpki-roots` or the native store) that `chio-tls` uses for exporters.

## Elasticsearch Bulk Setup

```rust
use chio_siem::exporters::elastic::{ElasticAuthConfig, ElasticConfig, ElasticsearchExporter};

let config = ElasticConfig {
    endpoint: "https://es.example.com:9200".to_string(),
    index_name: "chio-receipts".to_string(),  // default
    auth: ElasticAuthConfig::ApiKey("base64encodedkey==".to_string()),
    // or: auth: ElasticAuthConfig::Basic { username: "user".to_string(), password: "pass".to_string() },
};
let exporter = ElasticsearchExporter::new(config)?;
manager.add_exporter(Box::new(exporter));
```

The exporter POSTs NDJSON to `{endpoint}/_bulk`. Each receipt produces two lines: an index action using `receipt.id` as `_id` (making the operation idempotent), and the full receipt document. Partial failures (HTTP 200 with `errors: true` in the response body) are detected and reported as `ExportError::PartialFailure`.

## Dead-Letter Queue

When all retry attempts for an exporter are exhausted, failed events go to the bounded `DeadLetterQueue`. The DLQ capacity defaults to 1000. When the queue is full, the oldest entry is silently dropped and a `tracing::error` is emitted.

```rust
let dlq_len = manager.dlq_len();
```

Events in the DLQ are not automatically retried. They are lost unless drained and reprocessed externally. Because both exporters are idempotent, re-feeding DLQ events is safe.

## FinancialReceiptMetadata in SIEM Events

`SiemEvent` wraps a full `ChioReceipt` and optionally extracts `FinancialReceiptMetadata`:

```rust
pub struct SiemEvent {
    pub receipt: ChioReceipt,
    pub financial: Option<FinancialReceiptMetadata>,
}
```

The `financial` field is extracted from `receipt.metadata["financial"]`. It provides direct access to `cost_charged`, `currency`, `budget_remaining`, `budget_total`, `delegation_depth`, `root_budget_holder`, `settlement_status`, and `attempted_cost` without requiring JSON path traversal in SIEM search queries.

In Splunk you can search for denied-budget events with:

```
sourcetype="chio:receipt" event.decision.deny.guard="monetary_budget"
  | stats sum(event.metadata.financial.attempted_cost) as total_attempted by event.capability_id
```
