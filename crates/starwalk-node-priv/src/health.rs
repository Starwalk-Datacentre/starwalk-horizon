//! The health check of a deploy (C2 3.1 step 2, C9 9). The helper makes it itself, from the host:
//! never the app and never Podman. It runs it as a program of its own and as a throwaway user, so
//! that what an app answers is read by a process that can do nothing.
//!
//! A connection alone proves nothing, because a port forwarder accepts before the app listens
//! (spike S1). So the listener on `127.0.0.1` must belong to the app's user, and then the
//! connection must stay open (`tcp`) or answer with a good status line (`http:`).
//!
//! An app of today is asked in its own network, by [`ask`], which runs as the app's user (C2 3.10). There is no
//! forwarder in between, so a connection is one to the container. What it answers is the app's own word.

use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use sw_text::Health;

/// Between two tries.
pub const BETWEEN: Duration = Duration::from_millis(200);
/// How long a connection may take.
const CONNECT: Duration = Duration::from_secs(1);
/// How long a `tcp` connection must stay open.
const HOLD: Duration = Duration::from_millis(500);
/// How long the first line of an answer may take.
const ANSWER: Duration = Duration::from_secs(2);
/// How long a connection to a container of today may take. It stays inside this server. When the container has just ended,
/// its network is gone too, and nobody would ever refuse the connection.
const CONNECT_INSIDE: Duration = Duration::from_secs(5);
/// How long an app of today may take for all of it. Its check has 60 seconds with the start of the program (C2 3.10).
const PATIENCE: Duration = Duration::from_secs(55);
/// The most bytes read of an answer's first line.
const LINE_MAX: usize = 256;

/// The users that listen on `127.0.0.1:<port>`, read from the text of `/proc/net/tcp`.
#[must_use]
pub fn listeners(table: &str, port: u16) -> Vec<u32> {
    listeners_at(table, Ipv4Addr::LOCALHOST, port)
}

/// The same at any address of the server.
#[must_use]
pub fn listeners_at(table: &str, address: Ipv4Addr, port: u16) -> Vec<u32> {
    // The address as the kernel writes it, and the state `LISTEN`.
    let local = format!("{:08X}:{port:04X}", u32::from_ne_bytes(address.octets()));
    table
        .lines()
        .skip(1)
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let address = fields.nth(1)?;
            let state = fields.nth(1)?;
            let uid = fields.nth(3)?;
            if address == local && state == "0A" {
                uid.parse().ok()
            } else {
                None
            }
        })
        .collect()
}

/// Whether the first line of an answer is `HTTP/1.0` or `HTTP/1.1` with a status from 200 to 399.
/// The line must have ended.
#[must_use]
pub fn good_status(answer: &[u8]) -> bool {
    let mut lines = answer.split_inclusive(|&b| b == b'\n');
    let Some(line) = lines.next().and_then(|l| l.strip_suffix(b"\n")) else {
        return false;
    };
    let Some(rest) = line
        .strip_prefix(b"HTTP/1.0 ")
        .or_else(|| line.strip_prefix(b"HTTP/1.1 "))
    else {
        return false;
    };
    matches!(
        rest,
        [b'2' | b'3', b'0'..=b'9', b'0'..=b'9', after @ ..]
            if after.first().is_none_or(|&c| c == b' ' || c == b'\r')
    )
}

/// One try. The reason never holds anything that the app sent.
///
/// # Errors
/// Why the app is not healthy.
pub fn once(port: u16, uid: u32, check: &Health, table: &str) -> Result<(), String> {
    let found = listeners(table, port);
    if found.is_empty() {
        return Err(format!("nothing listens on 127.0.0.1:{port}"));
    }
    if let Some(other) = found.iter().find(|&&other| other != uid) {
        return Err(format!("another user listens there, uid {other}"));
    }
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let mut stream = TcpStream::connect_timeout(&address, CONNECT)
        .map_err(|e| format!("cannot connect: {}", e.kind()))?;
    match check {
        Health::Tcp => held(&mut stream),
        Health::Http(path) => answered(&mut stream, path, ANSWER),
    }
}

/// One question to a container of today, at its address in the app's network: whether it takes a connection and keeps
/// it, or with a path, whether it answers there. The reason never holds anything that the app sent.
///
/// # Errors
/// Why the container is not healthy.
pub fn ask(at: SocketAddr, path: Option<&str>) -> Result<(), String> {
    let until = Instant::now() + PATIENCE;
    let mut stream = TcpStream::connect_timeout(&at, CONNECT_INSIDE)
        .map_err(|e| format!("cannot connect: {}", e.kind()))?;
    match path {
        None => held(&mut stream),
        Some(path) => {
            let left = until.saturating_duration_since(Instant::now());
            answered(&mut stream, path, left.max(HOLD))
        }
    }
}

/// The connection stays open for half a second, or the app sends something.
fn held(stream: &mut TcpStream) -> Result<(), String> {
    stream
        .set_read_timeout(Some(HOLD))
        .map_err(|e| format!("cannot set a timeout: {}", e.kind()))?;
    match stream.read(&mut [0u8; 1]) {
        Ok(0) => Err("the connection was closed at once".to_owned()),
        Ok(_) => Ok(()),
        Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => Ok(()),
        Err(e) => Err(format!("the connection failed: {}", e.kind())),
    }
}

/// A `GET` of the path, answered with a good status line. The path is from a signed intent, and
/// its type allows no space and no line end.
fn answered(stream: &mut TcpStream, path: &str, within: Duration) -> Result<(), String> {
    let until = Instant::now() + within;
    let failed = |e: std::io::Error| format!("the connection failed: {}", e.kind());
    stream.set_write_timeout(Some(within)).map_err(failed)?;
    let request = format!("GET {path} HTTP/1.0\r\nHost: 127.0.0.1\r\n\r\n");
    stream.write_all(request.as_bytes()).map_err(failed)?;
    let mut answer = Vec::new();
    let mut chunk = [0u8; 64];
    while !answer.contains(&b'\n') && answer.len() < LINE_MAX {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err("no status line in time".to_owned());
        }
        stream.set_read_timeout(Some(left)).map_err(failed)?;
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(read) => answer.extend_from_slice(chunk.get(..read).unwrap_or_default()),
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                return Err("no status line in time".to_owned());
            }
            Err(e) => return Err(failed(e)),
        }
    }
    answer.truncate(LINE_MAX);
    if good_status(&answer) {
        Ok(())
    } else {
        Err("the answer is not a good status line".to_owned())
    }
}

/// Tries every 200 milliseconds until a try passes or `within` has gone, and then gives the
/// reason of the last try.
///
/// # Errors
/// Why the last try failed.
pub fn wait(
    port: u16,
    uid: u32,
    check: &Health,
    within: Duration,
    table: impl Fn() -> String,
) -> Result<(), String> {
    let until = Instant::now() + within;
    loop {
        match once(port, uid, check, &table()) {
            Ok(()) => return Ok(()),
            Err(why) if Instant::now() + BETWEEN >= until => return Err(why),
            Err(_) => std::thread::sleep(BETWEEN),
        }
    }
}
