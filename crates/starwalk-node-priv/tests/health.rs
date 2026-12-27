//! C2 `health_check`, with real sockets on this machine and a table of listeners as the kernel
//! would write it.
#![cfg(test)]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use starwalk_node_priv::health::{ask, good_status, listeners, once, wait};
use sw_text::Health;

/// The app's user.
const APP: u32 = 997;

/// A line of `/proc/net/tcp` for a listener on 127.0.0.1.
fn table(port: u16, uid: u32) -> String {
    format!(
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
         \x20  0: 0100007F:{port:04X} 00000000:0000 0A 00000000:00000000 00:00000000 00000000  {uid}        0 1234 1 0 100 0 0 10 0\n"
    )
}

/// A listener that does `serve` with every connection, and its port.
fn listener(serve: impl Fn(TcpStream) + Send + 'static) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            serve(stream);
        }
    });
    port
}

/// Reads the request and answers with `answer`.
fn answers(answer: &'static str) -> u16 {
    listener(move |mut stream| {
        let _ = stream.read(&mut [0u8; 512]);
        let _ = stream.write_all(answer.as_bytes());
    })
}

/// Holds every connection open, as an app that waits for its client.
fn holds() -> u16 {
    listener(|mut stream| {
        thread::spawn(move || {
            let _ = stream.read(&mut [0u8; 512]);
            thread::sleep(Duration::from_secs(3));
        });
    })
}

fn http() -> Health {
    Health::Http("/healthz".to_owned())
}

#[test]
fn health_check() {
    // A port forwarder with no app behind it: it accepts, and closes at once.
    let empty = listener(drop);
    let found = once(empty, APP, &Health::Tcp, &table(empty, APP));
    assert_eq!(found, Err("the connection was closed at once".to_owned()));
    assert!(once(empty, APP, &http(), &table(empty, APP)).is_err());
    // A connection that closes within the half second is not held either.
    let closes = listener(|stream| {
        thread::sleep(Duration::from_millis(100));
        drop(stream);
    });
    assert!(once(closes, APP, &Health::Tcp, &table(closes, APP)).is_err());

    // A good app, and a listener that belongs to another user on its port.
    let good = answers("HTTP/1.1 200 OK\r\n\r\n");
    assert_eq!(once(good, APP, &http(), &table(good, APP)), Ok(()));
    let taken = once(good, APP, &http(), &table(good, 0));
    assert_eq!(taken, Err("another user listens there, uid 0".to_owned()));
    // And two listeners, one of them another's.
    let both = format!(
        "{}{}",
        table(good, APP),
        &table(good, 0)[table(good, 0).find('\n').unwrap() + 1..]
    );
    assert!(once(good, APP, &http(), &both).is_err());
    // Nothing in the table is nothing to check.
    let none = once(good, APP, &http(), &table(1, APP));
    assert!(none.unwrap_err().starts_with("nothing listens"));

    // `tcp` passes on a held connection, and on one that speaks first.
    let held = holds();
    assert_eq!(once(held, APP, &Health::Tcp, &table(held, APP)), Ok(()));
    let speaks = listener(|mut stream| {
        let _ = stream.write_all(b"220 ready\r\n");
    });
    assert_eq!(once(speaks, APP, &Health::Tcp, &table(speaks, APP)), Ok(()));

    // Answers that are no status line, or a bad status.
    for bad in [
        "HTTP/1.1 500 Internal Server Error\r\n\r\n",
        "HTTP/1.1 404 Not Found\r\n\r\n",
        "HTTP/2 200\r\n\r\n",
        "SSH-2.0-OpenSSH_9.6\r\n",
        "HTTP/1.1 200 OK",
        "",
    ] {
        let port = answers(bad);
        assert!(
            once(port, APP, &http(), &table(port, APP)).is_err(),
            "{bad:?}"
        );
    }
    let redirect = answers("HTTP/1.0 302 Found\r\nLocation: /\r\n\r\n");
    assert_eq!(once(redirect, APP, &http(), &table(redirect, APP)), Ok(()));
    // An app that never answers is cut off.
    let silent = holds();
    let started = Instant::now();
    assert!(once(silent, APP, &http(), &table(silent, APP)).is_err());
    assert!(started.elapsed() < Duration::from_secs(4));

    // A slow starter passes at the end: nothing listens at first.
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let up = Arc::new(AtomicBool::new(false));
    let started_at = up.clone();
    thread::spawn(move || {
        thread::sleep(Duration::from_millis(600));
        let listener = TcpListener::bind(("127.0.0.1", port)).unwrap();
        started_at.store(true, Ordering::SeqCst);
        for mut stream in listener.incoming().flatten() {
            let _ = stream.read(&mut [0u8; 512]);
            let _ = stream.write_all(b"HTTP/1.1 204 No Content\r\n\r\n");
        }
    });
    let kernel = || {
        if up.load(Ordering::SeqCst) {
            table(port, APP)
        } else {
            table(1, APP)
        }
    };
    assert_eq!(
        wait(port, APP, &http(), Duration::from_secs(5), kernel),
        Ok(())
    );
    // And one that never comes gives the last reason when the time is up.
    let started = Instant::now();
    let never = wait(1, APP, &http(), Duration::from_secs(1), || table(2, APP));
    assert!(never.unwrap_err().starts_with("nothing listens"));
    assert!(started.elapsed() >= Duration::from_millis(700));
}

/// C2 3.10 `tcp` and `http` for an app of today. Any answer counts for a connection, and 200 to 399 for a path.
#[test]
fn a_container_is_asked_at_its_address() {
    let at = |port: u16| ([127, 0, 0, 1], port).into();
    let good = answers("HTTP/1.1 204 No Content\r\n\r\n");
    let missing = answers("HTTP/1.1 404 Not Found\r\n\r\nHTTP/1.1 200 OK\r\n");
    let closes = listener(drop);
    assert_eq!(ask(at(holds()), None), Ok(()));
    assert_eq!(ask(at(good), Some("/healthz")), Ok(()));
    assert!(ask(at(missing), Some("/healthz")).is_err());
    assert!(ask(at(closes), None).is_err());
    assert!(ask(at(closes), Some("/")).is_err());
    // Nobody listens there.
    let free = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = free.local_addr().unwrap().port();
    drop(free);
    assert!(ask(at(port), None).is_err());
    // An app may take longer for its answer than the check of 0.1.0 allowed.
    let slow = listener(|mut stream| {
        let _ = stream.read(&mut [0u8; 512]);
        thread::sleep(Duration::from_millis(2500));
        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n");
    });
    assert_eq!(ask(at(slow), Some("/")), Ok(()));
}

#[test]
fn the_table_and_the_status_line() {
    let kernel = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
                  \x20  0: 0100007F:4E20 00000000:0000 0A 00000000:00000000 00:00000000 00000000   997        0 1 1 0 100 0 0 10 0\n\
                  \x20  1: 00000000:4E20 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2 1 0 100 0 0 10 0\n\
                  \x20  2: 0100007F:4E20 0100007F:D431 01 00000000:00000000 00:00000000 00000000     0        0 3 1 0 100 0 0 10 0\n\
                  \x20  3: 0100007F:4E21 00000000:0000 0A 00000000:00000000 00:00000000 00000000   998        0 4 1 0 100 0 0 10 0\n";
    // Only the listener on 127.0.0.1 at that port: not every address, not a connection.
    assert_eq!(listeners(kernel, 20_000), [997]);
    assert_eq!(listeners(kernel, 20_001), [998]);
    assert_eq!(listeners(kernel, 20_002), Vec::<u32>::new());
    assert_eq!(listeners("", 20_000), Vec::<u32>::new());
    for (answer, good) in [
        (&b"HTTP/1.1 200 OK\r\n"[..], true),
        (b"HTTP/1.0 399\n", true),
        (b"HTTP/1.1 200\r\nX: y\r\n", true),
        (b"HTTP/1.1 400 Bad\r\n", false),
        (b"HTTP/1.1 199\r\n", false),
        (b"HTTP/1.1 2000\r\n", false),
        (b"HTTP/1.1  200\r\n", false),
        (b"http/1.1 200\r\n", false),
        (b" HTTP/1.1 200\r\n", false),
        (b"HTTP/1.1 200", false),
        (b"", false),
    ] {
        assert_eq!(
            good_status(answer),
            good,
            "{:?}",
            String::from_utf8_lossy(answer)
        );
    }
}
