//! Bounded authenticated loopback HTTPS shared by host-owned adapters.
use crate::{BrokerError, Result};
use std::{
    io::{self, Read, Write},
    os::unix::fs::MetadataExt,
    path::PathBuf,
    time::{Duration, Instant},
};

pub(crate) fn denied() -> BrokerError {
    BrokerError::AuthorizationDenied("Host adapter identity or request refused".into())
}
pub(crate) fn unavailable() -> BrokerError {
    BrokerError::Upstream("Host adapter outcome unavailable; automatic retry forbidden".into())
}
use rustls::{
    pki_types::{CertificateDer, PrivatePkcs8KeyDer},
    ServerConfig, ServerConnection, StreamOwned,
};
use std::{
    fs::OpenOptions,
    net::{SocketAddr, TcpListener, TcpStream},
    os::unix::fs::OpenOptionsExt,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// A fixed host-owned JSON operation. The bearer never reaches this adapter.
pub trait JsonAdapter: Send + Sync + 'static {
    fn timeout_ms(&self) -> u64;
    fn execute_json(&self, bytes: &[u8]) -> Result<Vec<u8>>;
}

pub struct HttpsEndpoint {
    pub bind: SocketAddr,
    /// One self-signed ML-DSA-87 certificate, trusted by SHA-256 pin.
    pub certificate_der: Vec<u8>,
    pub private_key_file: PathBuf,
    pub bearer_file: PathBuf,
}

pub struct HostHttpsServer {
    listener: TcpListener,
    tls: Arc<ServerConfig>,
    bearer: Zeroizing<Vec<u8>>,
    adapter: Box<dyn JsonAdapter>,
}

pub(crate) fn private_bytes(path: &std::path::Path, maximum: u64) -> Result<Zeroizing<Vec<u8>>> {
    if !path.is_absolute() {
        return Err(denied());
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(crate::adapter_error::denied)?;
    let metadata = file.metadata().map_err(crate::adapter_error::denied)?;
    if !metadata.is_file()
        || metadata.nlink() != 1
        || metadata.uid() != rustix::process::geteuid().as_raw()
        || metadata.mode() & 0o077 != 0
        || metadata.len() == 0
        || metadata.len() > maximum
    {
        return Err(denied());
    }
    let mut bytes = Zeroizing::new(Vec::new());
    Read::by_ref(&mut file)
        .take(maximum + 1)
        .read_to_end(&mut bytes)
        .map_err(crate::adapter_error::denied)?;
    if u64::try_from(bytes.len()).map_err(|_| denied())? != metadata.len() {
        return Err(denied());
    }
    Ok(bytes)
}

impl HostHttpsServer {
    /// Compare credential identity without exposing bearer material. Operators
    /// composing fixed resource endpoints use this to refuse shared authority.
    pub fn shares_credential_with(&self, other: &Self) -> bool {
        bool::from(self.bearer.as_slice().ct_eq(other.bearer.as_slice()))
    }

    pub fn bind(config: HttpsEndpoint, adapter: impl JsonAdapter) -> Result<Self> {
        if !config.bind.ip().is_loopback()
            || config.bind.port() == 0
            || config.certificate_der.len() > 16_384
            || !(1..=120_000).contains(&adapter.timeout_ms())
        {
            return Err(denied());
        }
        let bearer = private_bytes(&config.bearer_file, 64)?;
        if bearer.len() != 64
            || !bearer
                .iter()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
        {
            return Err(denied());
        }
        let mut key = private_bytes(&config.private_key_file, 16_384)?;
        let identity = chio_tls::Identity::new(
            vec![CertificateDer::from(config.certificate_der)],
            PrivatePkcs8KeyDer::from(std::mem::take(&mut *key)).into(),
        )
        .map_err(|_| denied())?;
        let tls = chio_tls::chio_server(identity, chio_tls::ClientAuth::None, &[b"http/1.1"])
            .map_err(|_| denied())?;
        let listener = TcpListener::bind(config.bind).map_err(|_| unavailable())?;
        Ok(Self {
            listener,
            tls: Arc::new(tls),
            bearer,
            adapter: Box::new(adapter),
        })
    }

    /// Bounded concurrency and one request per TLS connection. Closing any
    /// failed exchange preserves uncertainty in the original broker operation.
    pub fn serve(self) -> Result<()> {
        let server = Arc::new(self);
        let active = Arc::new(AtomicUsize::new(0));
        loop {
            let (stream, peer) = server.listener.accept().map_err(|_| unavailable())?;
            if !peer.ip().is_loopback()
                || active
                    .fetch_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                        (count < 4).then_some(count + 1)
                    })
                    .is_err()
            {
                continue;
            }
            let active = active.clone();
            let selected = server.clone();
            std::thread::Builder::new()
                .name("host-adapter".into())
                .spawn(move || {
                    struct Active(Arc<AtomicUsize>);
                    impl Drop for Active {
                        fn drop(&mut self) {
                            self.0.fetch_sub(1, Ordering::AcqRel);
                        }
                    }
                    let _active = Active(active);
                    let _result = selected.handle(stream);
                })
                .map_err(|_| unavailable())?;
        }
    }

    fn handle(&self, stream: TcpStream) -> Result<()> {
        let deadline = Instant::now()
            .checked_add(Duration::from_millis(self.adapter.timeout_ms() + 5_000))
            .ok_or_else(unavailable)?;
        let mut socket = DeadlineTcp { stream, deadline };
        let mut connection = ServerConnection::new(self.tls.clone()).map_err(|_| unavailable())?;
        connection
            .complete_io(&mut socket)
            .map_err(|_| unavailable())?;
        chio_tls::ensure_negotiated(&connection, chio_tls::Profile::Chio).map_err(|_| denied())?;
        let mut tls = StreamOwned::new(connection, socket);
        let bytes = read_request(&mut tls, &self.bearer)?;
        let body = self.adapter.execute_json(&bytes)?;
        // Docker bounds raw output to 512 KiB. JSON escapes can expand each
        // byte sixfold; retain room for the fixed result fields as well. The
        // repository pipe independently enforces its smaller frame bound.
        if body.len() > 4 * 1024 * 1024 {
            return Err(unavailable());
        }
        let head = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
        tls.write_all(head.as_bytes())
            .and_then(|()| tls.write_all(&body))
            .and_then(|()| tls.flush())
            .map_err(|_| unavailable())?;
        tls.conn.send_close_notify();
        tls.flush().map_err(|_| unavailable())
    }
}

fn read_request(reader: &mut impl Read, bearer: &[u8]) -> Result<Vec<u8>> {
    let mut head = Zeroizing::new(Vec::new());
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() >= 16_384 {
            return Err(denied());
        }
        let mut byte = [0];
        reader.read_exact(&mut byte).map_err(|_| unavailable())?;
        head.push(byte[0]);
    }
    let text = std::str::from_utf8(&head).map_err(|_| denied())?;
    let mut lines = text.split("\r\n");
    if lines.next() != Some("POST /execute HTTP/1.1") {
        return Err(denied());
    }
    let mut headers = std::collections::BTreeMap::new();
    for line in lines.filter(|line| !line.is_empty()) {
        let (name, value) = line.split_once(':').ok_or_else(denied)?;
        if !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || headers
                .insert(name.to_ascii_lowercase(), value.trim())
                .is_some()
        {
            return Err(denied());
        }
    }
    let Some(token) = headers
        .get("authorization")
        .and_then(|value| value.strip_prefix("Bearer "))
    else {
        return Err(denied());
    };
    if token.len() != bearer.len()
        || !bool::from(token.as_bytes().ct_eq(bearer))
        || headers.get("content-type") != Some(&"application/json")
        || headers.contains_key("transfer-encoding")
        || headers.contains_key("expect")
        || headers.contains_key("upgrade")
    {
        return Err(denied());
    }
    let length = headers
        .get("content-length")
        .filter(|value| !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()))
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|length| (1..=131_072).contains(length))
        .ok_or_else(denied)?;
    let mut body = vec![0; length];
    reader.read_exact(&mut body).map_err(|_| unavailable())?;
    Ok(body)
}

struct DeadlineTcp {
    stream: TcpStream,
    deadline: Instant,
}
impl DeadlineTcp {
    fn remaining(&self) -> io::Result<Duration> {
        self.deadline
            .checked_duration_since(Instant::now())
            .filter(|value| !value.is_zero())
            .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "adapter deadline"))
    }
}
impl Read for DeadlineTcp {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(Some(self.remaining()?))?;
        self.stream.read(bytes)
    }
}
impl Write for DeadlineTcp {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.stream.set_write_timeout(Some(self.remaining()?))?;
        self.stream.write(bytes)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chio_pki::fixtures::{chio_self_signed_fixture, external_fixture, Fixture};
    use rustls::{ClientConfig as StockClient, ClientConnection, RootCertStore};

    type Test = std::result::Result<(), Box<dyn std::error::Error>>;

    struct NoRequests;

    impl JsonAdapter for NoRequests {
        fn timeout_ms(&self) -> u64 {
            2000
        }
        fn execute_json(&self, _: &[u8]) -> Result<Vec<u8>> {
            Err(denied())
        }
    }

    fn bind(
        fixture: &Fixture,
    ) -> std::result::Result<Result<HostHttpsServer>, Box<dyn std::error::Error>> {
        let dir = crate::private_tempdir()?;
        let private_key_file = dir.path().join("key");
        let bearer_file = dir.path().join("bearer");
        chio_pki::write_private_new(&private_key_file, fixture.leaf_key_der.secret_pkcs8_der())?;
        chio_pki::write_private_new(&bearer_file, &[b'a'; 64])?;
        let bind = TcpListener::bind("127.0.0.1:0")?.local_addr()?;
        Ok(HostHttpsServer::bind(
            HttpsEndpoint {
                bind,
                certificate_der: fixture.leaf_der.to_vec(),
                private_key_file,
                bearer_file,
            },
            NoRequests,
        ))
    }

    #[test]
    fn host_listener_refuses_a_non_ml_dsa_87_key() -> Test {
        let result = bind(&external_fixture(&["localhost"])?)?;
        assert!(matches!(result, Err(error) if error.to_string() == denied().to_string()));
        Ok(())
    }

    #[test]
    fn host_listener_refuses_a_stock_rustls_client() -> Test {
        let fixture = chio_self_signed_fixture(&["localhost"])?;
        let server = bind(&fixture)??;
        let mut roots = RootCertStore::empty();
        roots.add(fixture.leaf_der)?;
        let config = StockClient::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
        let mut client = ClientConnection::new(Arc::new(config), "localhost".try_into()?)?;
        let mut socket = TcpStream::connect(server.listener.local_addr()?)?;
        socket.set_read_timeout(Some(Duration::from_secs(5)))?;
        let thread = std::thread::spawn(move || {
            let (stream, _) = server.listener.accept().map_err(|_| unavailable())?;
            server.handle(stream)
        });
        let error = client
            .complete_io(&mut socket)
            .err()
            .ok_or("stock client accepted")?;
        assert!(matches!(
            error
                .get_ref()
                .and_then(|inner| inner.downcast_ref::<rustls::Error>()),
            Some(rustls::Error::AlertReceived(_) | rustls::Error::PeerIncompatible(_))
        ));
        assert!(matches!(thread.join(), Ok(Err(BrokerError::Upstream(_)))));
        Ok(())
    }
}
