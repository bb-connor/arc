//! Runs in its own process because `CHIO_TLS_EXTRA_ROOTS` is read once per
//! process and must be set before any other thread starts.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use chio_egress_contract::{
    ureq_tls_config, BlockingContractAgent, BlockingContractTls, ContractLookup,
    HttpEgressContract, HttpEgressError,
};
use chio_tls::rustls::pki_types::PrivateKeyDer;
use chio_tls::rustls::{ServerConfig, ServerConnection, StreamOwned};
use chio_tls::{ClientAuth, Identity};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::Arc;
use std::thread;
use std::time::Duration;
use ureq::tls::RootCerts;

const HOST: &str = "localhost";
const HTTP_1_1: &[&[u8]] = &[b"http/1.1"];

fn identity(fixture: &chio_pki::fixtures::Fixture) -> Identity {
    Identity::new(
        vec![fixture.leaf_der.clone()],
        PrivateKeyDer::Pkcs8(fixture.leaf_key_der.clone_key()),
    )
    .expect("identity")
}

/// Serves one connection and reports whether an HTTP request arrived over a
/// completed handshake.
fn serve_once(config: ServerConfig) -> (u16, thread::JoinHandle<bool>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = listener.local_addr().expect("address").port();
    let config = Arc::new(config);
    let handle = thread::spawn(move || {
        let Ok((tcp, _)) = listener.accept() else {
            return false;
        };
        if tcp.set_read_timeout(Some(Duration::from_secs(10))).is_err() {
            return false;
        }
        let Ok(connection) = ServerConnection::new(config) else {
            return false;
        };
        let mut stream = StreamOwned::new(connection, tcp);
        let mut head = Vec::new();
        let mut byte = [0_u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            match stream.read(&mut byte) {
                Ok(1) => head.push(byte[0]),
                _ => return false,
            }
        }
        let _ = stream
            .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .and_then(|()| stream.flush());
        true
    });
    (port, handle)
}

fn agent(port: u16) -> BlockingContractAgent {
    let contract = HttpEgressContract::permissive_for_tests(&format!("{HOST}:{port}"));
    let lookup = ContractLookup::new(|_host: &str, port: u16| {
        Ok(vec![SocketAddr::from(([127, 0, 0, 1], port))])
    });
    BlockingContractAgent::with_lookup(
        &contract,
        Duration::from_secs(2),
        Duration::from_secs(10),
        lookup,
    )
    .expect("agent")
}

#[test]
fn operator_roots_reach_external_agents_and_never_chio_agents() {
    let external = chio_pki::fixtures::external_fixture(&[HOST]).expect("fixture");
    let chio = chio_pki::fixtures::chio_fixture(&[HOST]).expect("fixture");
    let other_chio = chio_pki::fixtures::chio_fixture(&[HOST]).expect("fixture");

    let bundle = std::env::temp_dir().join(format!(
        "chio-egress-extra-roots-{}.pem",
        std::process::id()
    ));
    std::fs::write(&bundle, format!("{}{}", external.root_pem, chio.root_pem))
        .expect("write bundle");
    std::env::set_var(chio_tls::EXTRA_ROOTS_ENV, &bundle);

    // An agent with no TLS setting trusts the operator root.
    let (port, server) = serve_once(
        chio_tls::public_server(identity(&external), ClientAuth::None, HTTP_1_1)
            .expect("server config"),
    );
    let response = agent(port)
        .get(&format!("https://{HOST}:{port}/"))
        .expect("allowed")
        .call()
        .expect("an operator root is trusted by the default agent");
    assert_eq!(response.status(), 204);
    assert!(server.join().expect("server"));

    // So does an explicit External setting with no custom roots.
    let (port, server) = serve_once(
        chio_tls::public_server(identity(&external), ClientAuth::None, HTTP_1_1)
            .expect("server config"),
    );
    let tls = BlockingContractTls::external(&[], None).expect("tls");
    let response = agent(port)
        .with_tls(tls)
        .get(&format!("https://{HOST}:{port}/"))
        .expect("allowed")
        .call()
        .expect("an operator root is trusted by an External setting");
    assert_eq!(response.status(), 204);
    assert!(server.join().expect("server"));

    // A Chio setting trusts its own roots alone, even when the operator
    // bundle holds the server's Chio root.
    let tls =
        BlockingContractTls::chio(std::slice::from_ref(&other_chio.root_pem), None).expect("tls");
    match ureq_tls_config(&tls).root_certs() {
        RootCerts::Specific(roots) => assert_eq!(roots.len(), 1),
        _ => panic!("the Chio profile must name its roots"),
    }
    let (port, server) = serve_once(
        chio_tls::chio_server(identity(&chio), ClientAuth::None, HTTP_1_1).expect("server config"),
    );
    let outcome = agent(port)
        .with_tls(tls)
        .get(&format!("https://{HOST}:{port}/"))
        .expect("allowed")
        .call();
    assert!(
        matches!(outcome, Err(HttpEgressError::Transport(_))),
        "{outcome:?}"
    );
    assert!(!server.join().expect("server"));

    std::fs::remove_file(&bundle).expect("remove bundle");
}
