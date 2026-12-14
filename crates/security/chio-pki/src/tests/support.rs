//! An in-memory handshake pump, copied from `chio-tls`'s test support. No
//! sockets.

use std::ops::DerefMut;
use std::sync::Arc;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, ConnectionCommon, ServerConfig, ServerConnection};

const MAX_ROUNDS: usize = 32;

/// Run a handshake in memory. Returns the first error either side raises.
pub(super) fn handshake(
    client: ClientConfig,
    server: ServerConfig,
    name: &str,
) -> Result<(ClientConnection, ServerConnection), rustls::Error> {
    let server_name = ServerName::try_from(name.to_owned())
        .map_err(|_| rustls::Error::General("invalid test server name".to_owned()))?;
    let mut client = ClientConnection::new(Arc::new(client), server_name)?;
    let mut server = ServerConnection::new(Arc::new(server))?;
    for _ in 0..MAX_ROUNDS {
        let to_server = transfer(&mut client, &mut server)?;
        let to_client = transfer(&mut server, &mut client)?;
        let done = !client.is_handshaking()
            && !server.is_handshaking()
            && !client.wants_write()
            && !server.wants_write();
        if done {
            return Ok((client, server));
        }
        if to_server == 0 && to_client == 0 {
            return Err(rustls::Error::General("test handshake stalled".to_owned()));
        }
    }
    Err(rustls::Error::General(
        "test handshake did not finish".to_owned(),
    ))
}

/// Move every pending TLS byte from `from` to `to` and let `to` process it.
/// A server flight with ML-DSA-87 certificates is about 20 KB, more than one
/// `read_tls` call takes, so the reader drains the whole buffer.
fn transfer<A, B, DA, DB>(from: &mut A, to: &mut B) -> Result<usize, rustls::Error>
where
    A: DerefMut<Target = ConnectionCommon<DA>>,
    B: DerefMut<Target = ConnectionCommon<DB>>,
{
    let mut buffer = Vec::new();
    while from.wants_write() {
        let written = from
            .write_tls(&mut buffer)
            .map_err(|error| rustls::Error::General(error.to_string()))?;
        if written == 0 {
            break;
        }
    }
    let mut rest: &[u8] = &buffer;
    while !rest.is_empty() {
        let read = to
            .read_tls(&mut rest)
            .map_err(|error| rustls::Error::General(error.to_string()))?;
        to.process_new_packets()?;
        if read == 0 {
            break;
        }
    }
    Ok(buffer.len())
}
