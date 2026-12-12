//! Startup posture of the trusted proxy's client certificate thumbprint option.
use super::*;
use std::sync::Mutex;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// Collects the message of every WARN event dispatched on this thread.
struct WarnCollector(Arc<Mutex<Vec<String>>>);

struct MessageVisitor(String);
impl tracing::field::Visit for MessageVisitor {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.0 = format!("{value:?}");
        }
    }
}

impl tracing::Subscriber for WarnCollector {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        if *event.metadata().level() != tracing::Level::WARN {
            return;
        }
        let mut visitor = MessageVisitor(String::new());
        event.record(&mut visitor);
        if let Ok(mut messages) = self.0.lock() {
            messages.push(visitor.0);
        }
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

#[tokio::test]
async fn proxy_thumbprint_option_warns_once_at_startup() -> TestResult {
    let directory = tempfile::tempdir()?;
    let token = directory.path().join("proxy-token");
    std::fs::write(&token, "independent-proxy-credential-32-bytes\n")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600))?;
    }
    for (enabled, expected) in [(true, 1), (false, 0)] {
        // Hold the port so startup stops at bind, after the proxy checks ran.
        let occupied = std::net::TcpListener::bind("127.0.0.1:0")?;
        let mut config = test_remote_config();
        config.listen = occupied.local_addr()?;
        config.trusted_proxy = Some(TrustedProxyConfig::from_token_file(
            vec!["127.0.0.1".parse()?],
            &token,
            enabled,
        )?);
        let collected = Arc::new(Mutex::new(Vec::new()));
        let guard = tracing::subscriber::set_default(WarnCollector(collected.clone()));
        let result = serve_http_async(config).await;
        drop(guard);
        drop(occupied);
        let error = result.err().ok_or("startup bound an occupied port")?;
        assert!(
            matches!(&error, CliError::Io(cause) if cause.kind() == std::io::ErrorKind::AddrInUse),
            "startup stopped before bind: {error}"
        );
        let messages = collected
            .lock()
            .map_err(|_| "warning collector poisoned")?
            .clone();
        let warnings: Vec<&String> = messages
            .iter()
            .filter(|message| message.contains("--trusted-proxy-mtls-thumbprints"))
            .collect();
        assert_eq!(warnings.len(), expected, "{messages:?}");
        assert!(warnings
            .iter()
            .all(|message| message.contains("not from a certificate this process verified")));
    }
    Ok(())
}
