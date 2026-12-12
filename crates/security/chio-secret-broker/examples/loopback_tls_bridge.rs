//! Test tool. Forwards plaintext on loopback. Must not be deployed.
use chio_tls::{ChioTrust, ClientAuth, Identity, Profile};
use rustix::event::{poll, PollFd, PollFlags};
use rustls::{
    pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName},
    ClientConfig, ClientConnection, Connection, ServerConfig, ServerConnection,
};
use std::{
    collections::BTreeMap,
    env,
    fs::File,
    io::{self, Read, Write},
    net::{Shutdown, SocketAddr, TcpListener, TcpStream},
    path::Path,
    sync::Arc,
    time::Duration,
};
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
const HELP: &str = "Test tool. Forwards plaintext on loopback. Must not be deployed.
terminate --listen ADDR --cert DER --key PKCS8 --forward ADDR
originate --listen ADDR --connect ADDR --server-name NAME --pin-cert DER";
// The provider fixtures deliberately delay some replies by 65 or 90 seconds.
const TIMEOUT: Duration = Duration::from_secs(120);

enum Bridge {
    Terminate(Arc<ServerConfig>, SocketAddr),
    Originate(Arc<ClientConfig>, ServerName<'static>, SocketAddr),
}

fn loopback(value: &str) -> Result<SocketAddr> {
    let addr: SocketAddr = value.parse()?;
    if !addr.ip().is_loopback() {
        return Err("loopback address required".into());
    }
    Ok(addr)
}

fn certificate(path: &str) -> Result<CertificateDer<'static>> {
    let mut bytes = Vec::new();
    File::open(path)?.take(16_385).read_to_end(&mut bytes)?;
    if bytes.is_empty() || bytes.len() > 16_384 {
        return Err("invalid certificate size".into());
    }
    Ok(bytes.into())
}

// Same custody checks as host_https::private_bytes, without exporting a
// private file reader from the broker library for this example.
#[cfg(unix)]
fn private_key(path: &Path) -> Result<PrivatePkcs8KeyDer<'static>> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    if !path.is_absolute() {
        return Err("absolute key path required".into());
    }
    let file = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.nlink() != 1
        || meta.uid() != rustix::process::geteuid().as_raw()
        || meta.mode() & 0o077 != 0
        || !(1..=16_384).contains(&meta.len())
    {
        return Err("key custody refused".into());
    }
    let mut key = Zeroizing::new(Vec::new());
    file.take(16_385).read_to_end(&mut key)?;
    if u64::try_from(key.len())? != meta.len() {
        return Err("key size changed".into());
    }
    Ok(std::mem::take(&mut *key).into())
}

#[cfg(not(unix))]
fn private_key(_: &Path) -> Result<PrivatePkcs8KeyDer<'static>> {
    Err("Unix file custody required".into())
}

fn parse(args: &[String]) -> Result<(SocketAddr, Bridge)> {
    let (mode, options) = args.split_first().ok_or("missing command")?;
    let mut flags = BTreeMap::new();
    for pair in options.chunks(2) {
        let [flag, value] = pair else {
            return Err("missing value".into());
        };
        if flags.insert(flag.as_str(), value.as_str()).is_some() {
            return Err("duplicate option".into());
        }
    }
    let mut take = |key: &str| flags.remove(key).ok_or("missing option");
    let listen = loopback(take("--listen")?)?;
    let bridge = match mode.as_str() {
        "terminate" => {
            let forward = loopback(take("--forward")?)?;
            let cert = certificate(take("--cert")?)?;
            let key = private_key(Path::new(take("--key")?))?;
            let identity = Identity::new(vec![cert], key.into())?;
            Bridge::Terminate(
                Arc::new(chio_tls::chio_server(
                    identity,
                    ClientAuth::None,
                    &[b"http/1.1"],
                )?),
                forward,
            )
        }
        "originate" => {
            let connect = loopback(take("--connect")?)?;
            let name = ServerName::try_from(take("--server-name")?.to_owned())?;
            let cert = certificate(take("--pin-cert")?)?;
            let pin = chio_tls::leaf_sha256(&cert);
            let trust = ChioTrust::from_roots(vec![cert])?.with_leaf_pin(pin);
            Bridge::Originate(
                Arc::new(chio_tls::chio_client(&trust, None, &[b"http/1.1"])?),
                name,
                connect,
            )
        }
        _ => return Err("unknown command".into()),
    };
    if !flags.is_empty() {
        return Err("unexpected option".into());
    }
    Ok((listen, bridge))
}

fn bounded(socket: TcpStream) -> Result<TcpStream> {
    socket.set_read_timeout(Some(TIMEOUT))?;
    socket.set_write_timeout(Some(TIMEOUT))?;
    Ok(socket)
}

impl Bridge {
    fn handle(&self, incoming: TcpStream) -> Result<()> {
        let incoming = bounded(incoming)?;
        let (mut tls, mut wire, mut plain) = match self {
            Self::Terminate(config, forward) => {
                let mut tls = ServerConnection::new(config.clone())?;
                let mut wire = incoming;
                tls.complete_io(&mut wire)?;
                chio_tls::ensure_negotiated(&tls, Profile::Chio)?;
                let plain = bounded(TcpStream::connect_timeout(forward, TIMEOUT)?)?;
                (Connection::Server(tls), wire, plain)
            }
            Self::Originate(config, name, connect) => {
                let mut tls = ClientConnection::new(config.clone(), name.clone())?;
                let mut wire = bounded(TcpStream::connect_timeout(connect, TIMEOUT)?)?;
                tls.complete_io(&mut wire)?;
                chio_tls::ensure_negotiated(&tls, Profile::Chio)?;
                (Connection::Client(tls), wire, incoming)
            }
        };
        relay(&mut tls, &mut wire, &mut plain)
    }
}

// One owner of the TLS state. Drain buffered records (including any read
// with Finished) before polling. Each EOF closes only the opposite writer.
fn relay(tls: &mut Connection, wire: &mut TcpStream, plain: &mut TcpStream) -> Result<()> {
    let mut buf = Zeroizing::new([0u8; 16_384]);
    let (mut from_tls, mut from_plain) = (true, true);
    loop {
        while from_tls {
            match tls.reader().read(&mut *buf) {
                Ok(0) => {
                    plain.shutdown(Shutdown::Write)?;
                    from_tls = false;
                }
                Ok(n) => plain.write_all(&buf[..n])?,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(e.into()),
            }
        }
        while tls.wants_write() {
            if tls.write_tls(wire)? == 0 {
                return Err("TLS write stalled".into());
            }
        }
        if !from_tls && !from_plain {
            return Ok(());
        }
        let mut fds = Vec::with_capacity(2);
        if from_tls {
            fds.push(PollFd::new(&*wire, PollFlags::IN));
        }
        if from_plain {
            fds.push(PollFd::new(&*plain, PollFlags::IN));
        }
        if poll(&mut fds, Some(&TIMEOUT.try_into()?))? == 0 {
            return Err("idle connection".into());
        }
        let read_wire = from_tls && fds.first().is_some_and(|fd| !fd.revents().is_empty());
        let read_plain = from_plain && fds.last().is_some_and(|fd| !fd.revents().is_empty());
        if read_wire {
            if tls.read_tls(wire)? == 0 {
                return Err("truncated TLS connection".into());
            }
            tls.process_new_packets()?;
        }
        if read_plain {
            let n = plain.read(&mut *buf)?;
            if n == 0 {
                tls.send_close_notify();
                from_plain = false;
            } else {
                tls.writer().write_all(&buf[..n])?;
            }
        }
    }
}

fn help(args: &[String]) -> Option<&'static str> {
    args.iter().any(|arg| arg == "--help").then_some(HELP)
}

fn main() -> Result<()> {
    let args: Vec<_> = env::args().skip(1).collect();
    if let Some(text) = help(&args) {
        writeln!(io::stdout(), "{text}")?;
        return Ok(());
    }
    let (listen, bridge) = parse(&args).map_err(|_| "bridge configuration refused")?;
    let bridge = Arc::new(bridge);
    let listener = TcpListener::bind(listen)?;
    writeln!(
        io::stdout(),
        "{}",
        serde_json::json!({"ready":true,"listen":listener.local_addr()?})
    )?;
    io::stdout().flush()?;
    for incoming in listener.incoming() {
        let socket = incoming?;
        // Each worker holds one reference. Only this loop creates workers.
        if !socket.peer_addr()?.ip().is_loopback() || Arc::strong_count(&bridge) > 16 {
            continue;
        }
        let bridge = bridge.clone();
        std::thread::Builder::new().spawn(move || {
            let _ = bridge.handle(socket);
        })?;
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use chio_pki::fixtures::{chio_self_signed_fixture, external_fixture, Fixture};
    use rustls::{crypto::aws_lc_rs, ClientConfig as ClassicalClient, RootCertStore};
    use std::thread::{self, JoinHandle};

    type Worker = JoinHandle<Result<()>>;
    const LOCAL: &str = "127.0.0.1:0";

    fn args(line: &str) -> Vec<String> {
        line.split_whitespace().map(str::to_owned).collect()
    }

    fn files(dir: &Path, fixture: &Fixture) -> Result<()> {
        chio_pki::write_private_new(&dir.join("key"), fixture.leaf_key_der.secret_pkcs8_der())?;
        chio_pki::write_public_new(&dir.join("cert"), fixture.leaf_der.as_ref())?;
        Ok(())
    }

    fn terminate(dir: &Path, forward: SocketAddr) -> Result<(SocketAddr, Bridge)> {
        let mut options = args(&format!(
            "terminate --listen {LOCAL} --forward {forward} --cert"
        ));
        options.push(dir.join("cert").to_string_lossy().into_owned());
        options.push("--key".into());
        options.push(dir.join("key").to_string_lossy().into_owned());
        parse(&options)
    }

    fn once((listen, bridge): (SocketAddr, Bridge)) -> Result<(SocketAddr, Worker)> {
        let listener = TcpListener::bind(listen)?;
        Ok((
            listener.local_addr()?,
            thread::spawn(move || bridge.handle(listener.accept()?.0)),
        ))
    }

    fn pair(echo: &TcpListener, wrong_pin: bool) -> Result<(TcpStream, Worker, Worker)> {
        let dir = tempfile::tempdir()?;
        files(dir.path(), &chio_self_signed_fixture(&["localhost"])?)?;
        let (addr, server) = once(terminate(dir.path(), echo.local_addr()?)?)?;
        let pin = if wrong_pin {
            let path = dir.path().join("other");
            chio_pki::write_public_new(
                &path,
                chio_self_signed_fixture(&["localhost"])?.leaf_der.as_ref(),
            )?;
            path
        } else {
            dir.path().join("cert")
        };
        let mut options = args(&format!(
            "originate --listen {LOCAL} --connect {addr} --server-name localhost --pin-cert"
        ));
        options.push(pin.to_string_lossy().into_owned());
        let (front, client) = once(parse(&options)?)?;
        let socket = bounded(TcpStream::connect(front)?)?;
        socket.set_read_timeout(Some(Duration::from_secs(5)))?;
        Ok((socket, client, server))
    }

    #[test]
    fn terminate_then_originate_carries_bytes_both_ways() -> Result<()> {
        let echo = TcpListener::bind(LOCAL)?;
        let (mut socket, client, server) = pair(&echo, false)?;
        let payload = vec![0x7bu8; 40_000];
        socket.write_all(&payload)?;
        socket.shutdown(Shutdown::Write)?;
        let mut ready = [PollFd::new(&echo, PollFlags::IN)];
        assert_eq!(
            poll(&mut ready, Some(&Duration::from_secs(5).try_into()?))?,
            1
        );
        let mut backend = bounded(echo.accept()?.0)?;
        let mut received = Vec::new();
        backend.read_to_end(&mut received)?;
        assert_eq!(received, payload);
        backend.write_all(&received)?;
        backend.shutdown(Shutdown::Write)?;
        let mut reply = Vec::new();
        socket.read_to_end(&mut reply)?;
        assert_eq!(reply, payload);
        client.join().map_err(|_| "originate panicked")??;
        server.join().map_err(|_| "terminate panicked")??;
        Ok(())
    }

    fn no_forward(echo: TcpListener) -> Result<()> {
        echo.set_nonblocking(true)?;
        assert!(matches!(echo.accept(),Err(e) if e.kind()==io::ErrorKind::WouldBlock));
        Ok(())
    }

    #[test]
    fn originate_refuses_a_certificate_other_than_the_pin() -> Result<()> {
        let echo = TcpListener::bind(LOCAL)?;
        let (mut socket, client, server) = pair(&echo, true)?;
        socket.write_all(b"must not arrive")?;
        let mut received = Vec::new();
        match socket.read_to_end(&mut received) {
            Ok(0) => (),
            Err(e) if e.kind() == io::ErrorKind::ConnectionReset => (),
            _ => return Err("unexpected plaintext result".into()),
        }
        assert!(received.is_empty());
        let error = client
            .join()
            .map_err(|_| "originate panicked")?
            .err()
            .ok_or("wrong pin accepted")?;
        assert!(
            matches!(error.downcast_ref::<io::Error>(),Some(e) if e.kind()==io::ErrorKind::InvalidData)
        );
        assert!(matches!(server.join(), Ok(Err(_))));
        no_forward(echo)
    }

    #[test]
    fn terminate_refuses_a_stock_classical_client() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let fixture = chio_self_signed_fixture(&["localhost"])?;
        files(dir.path(), &fixture)?;
        let echo = TcpListener::bind(LOCAL)?;
        let (addr, server) = once(terminate(dir.path(), echo.local_addr()?)?)?;
        let mut roots = RootCertStore::empty();
        roots.add(fixture.leaf_der)?;
        let provider = rustls::crypto::CryptoProvider {
            kx_groups: vec![aws_lc_rs::kx_group::X25519],
            ..aws_lc_rs::default_provider()
        };
        let config = ClassicalClient::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut client = ClientConnection::new(Arc::new(config), "localhost".try_into()?)?;
        let mut socket = bounded(TcpStream::connect(addr)?)?;
        assert!(
            matches!(client.complete_io(&mut socket),Err(e) if e.kind()==io::ErrorKind::InvalidData)
        );
        assert!(matches!(server.join(), Ok(Err(_))));
        no_forward(echo)
    }

    #[test]
    fn non_loopback_address_is_refused_before_binding() {
        for command in [
            "terminate --listen 0.0.0.0:0 --forward 127.0.0.1:1",
            "terminate --listen 127.0.0.1:0 --forward 192.0.2.1:80",
            "originate --listen 127.0.0.1:0 --connect [2001:db8::1]:80",
        ] {
            assert!(
                matches!(parse(&args(command)),Err(e) if e.to_string()=="loopback address required")
            );
        }
    }

    #[test]
    fn help_text_says_it_is_a_test_tool() {
        for command in ["--help", "terminate --help", "originate --help"] {
            assert!(help(&args(command)).is_some_and(|text| text.contains("Must not be deployed")));
        }
    }

    #[test]
    fn terminate_refuses_a_p384_key() -> Result<()> {
        let dir = tempfile::tempdir()?;
        files(dir.path(), &external_fixture(&["localhost"])?)?;
        let error = terminate(dir.path(), LOCAL.parse()?)
            .err()
            .ok_or("P-384 accepted")?;
        assert!(error.downcast_ref::<chio_tls::TlsError>().is_some());
        Ok(())
    }
}
