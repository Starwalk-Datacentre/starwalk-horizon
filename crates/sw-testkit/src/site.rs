//! A stand-in for a web server on the internet, for the lookup of a node (C10 5.1): HTTPS on this computer, with a
//! certificate of a test CA. What it answers is bytes, so it can also answer what no server should.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustls::{ServerConfig, ServerConnection, StreamOwned};

use crate::Fault;
use crate::horizon::{Ca, fault};

/// What a stand-in does with the head of a request: it gives back all the bytes of the reply.
type Answers = dyn Fn(&str) -> Vec<u8> + Send + Sync;

/// A stand-in that listens until the test ends.
#[derive(Clone, Debug)]
pub struct Site {
    address: SocketAddr,
    met: Arc<AtomicUsize>,
    heads: Arc<Mutex<Vec<String>>>,
}

impl Site {
    /// Listens on this computer as `name`.
    ///
    /// # Errors
    /// No certificate or no port.
    pub fn open(
        ca: &Ca,
        name: &str,
        answers: impl Fn(&str) -> Vec<u8> + Send + Sync + 'static,
    ) -> Result<Site, Fault> {
        let (chain, key) = ca.server(name)?;
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(fault("versions"))?
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .map_err(fault("certificate"))?;
        let config = Arc::new(config);
        let listener = TcpListener::bind("127.0.0.1:0").map_err(fault("bind"))?;
        let site = Site {
            address: listener.local_addr().map_err(fault("address"))?,
            met: Arc::default(),
            heads: Arc::default(),
        };
        let answers: Arc<Answers> = Arc::new(answers);
        let here = site.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                here.met.fetch_add(1, Ordering::SeqCst);
                let (config, answers, heads) =
                    (config.clone(), answers.clone(), here.heads.clone());
                std::thread::spawn(move || one(stream, config, &*answers, &heads));
            }
        });
        Ok(site)
    }

    /// Where it listens.
    #[must_use]
    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// How many connections there have been, also those that said nothing.
    #[must_use]
    pub fn met(&self) -> usize {
        self.met.load(Ordering::SeqCst)
    }

    /// The heads of the requests so far.
    #[must_use]
    pub fn heads(&self) -> Vec<String> {
        self.heads.lock().map(|h| h.clone()).unwrap_or_default()
    }
}

/// One request and its reply. Then the connection ends.
fn one(
    stream: TcpStream,
    config: Arc<ServerConfig>,
    answers: &Answers,
    heads: &Mutex<Vec<String>>,
) -> Option<()> {
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .ok()?;
    let mut tls = StreamOwned::new(ServerConnection::new(config).ok()?, stream);
    let mut head = Vec::new();
    let mut byte = [0];
    while !head.ends_with(b"\r\n\r\n") {
        tls.read_exact(&mut byte).ok()?;
        head.push(byte[0]);
    }
    let head = String::from_utf8(head).ok()?;
    heads.lock().ok()?.push(head.clone());
    tls.write_all(&answers(&head)).ok()?;
    tls.conn.send_close_notify();
    tls.flush().ok()
}
