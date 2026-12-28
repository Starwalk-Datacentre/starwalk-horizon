//! The lookup over real HTTPS, with a stand-in for the registry on this computer (contract C10 5.1).

#![allow(clippy::unwrap_used)]

use std::net::{IpAddr, SocketAddr};
use std::os::unix::net::UnixListener;
use std::time::{Duration, Instant};

use starwalk_node_lookup::registry::answer;
use starwalk_node_lookup::serve;
use starwalk_node_lookup::web::{Internet, MAX_REPLY, Request, Url, Web};
use sw_docs::v2::lookup::{Ask, Found, Lookup, Miss, Outcome, Said};
use sw_frame::{ERROR_TYPE, Frame, OK_TYPE};
use sw_testkit::horizon::Ca;
use sw_testkit::site::Site;
use sw_text::{Scalar, Value};
use ureq::Error;
use ureq::config::Config;
use ureq::http::Uri;
use ureq::unversioned::resolver::{ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::NextTimeout;

const LONG: Duration = Duration::from_secs(20);

/// The names of a made-up internet.
#[derive(Clone, Debug)]
struct Book(Vec<(&'static str, SocketAddr)>);

impl Resolver for Book {
    fn resolve(&self, uri: &Uri, _: &Config, _: NextTimeout) -> Result<ResolvedSocketAddrs, Error> {
        let mut found = self.empty();
        for (name, address) in &self.0 {
            if uri.host() == Some(*name) {
                found.push(*address);
            }
        }
        Ok(found)
    }
}

fn latest(private: bool) -> Lookup {
    ask(Ask::Digest("latest".to_owned()), private)
}

fn ask(ask: Ask, private: bool) -> Lookup {
    let source = Scalar::Source.parse("registry.example.com/shop").unwrap();
    Lookup {
        ask,
        source: source.as_source().unwrap().clone(),
        private,
    }
}

fn look(ca: &Ca, book: &Book, question: &Lookup, within: Duration) -> Found {
    let own = &question.source.registry;
    let mut web = Internet::with(
        own,
        question.private,
        ca.pem().as_bytes(),
        within,
        book.clone(),
    )
    .unwrap();
    answer(question, "amd64", &mut web)
}

fn missed(found: &Found) -> Outcome {
    found.result.as_ref().unwrap_err().outcome
}

fn reply(head: &str, body: &[u8]) -> Vec<u8> {
    let mut out = format!("HTTP/1.1 {head}\r\ncontent-length: {}\r\n\r\n", body.len()).into_bytes();
    out.extend_from_slice(body);
    out
}

fn with_digest(_: &str) -> Vec<u8> {
    let digest = Value::Digest([7; 32]);
    reply(&format!("200 OK\r\nDocker-Content-Digest: {digest}"), b"")
}

/// C10 `lookup_refuses_private_addresses`: the registry, the host of the token and a host that a reply leads to are not
/// asked at an address inside a private network, whatever their names say.
#[test]
fn lookup_refuses_private_addresses() {
    let ca = Ca::new().unwrap();
    let registry = Site::open(&ca, "registry.example.com", with_digest).unwrap();
    let book = Book(vec![("registry.example.com", registry.address())]);

    // The name of a registry leads to this server.
    assert_eq!(
        missed(&look(&ca, &book, &latest(false), LONG)),
        Outcome::Unreachable
    );
    assert_eq!(registry.met(), 0, "it was asked");
    // The policy's own registry has that address.
    let found = look(&ca, &book, &latest(true), LONG);
    assert_eq!(found.result, Ok(Said::Digest([7; 32])));
    assert_eq!(registry.met(), 1);

    // Nobody is even tried at an address of a private network.
    for address in [
        "10.0.0.7",
        "192.168.1.1",
        "169.254.169.254",
        "fd00::7",
        "::ffff:10.0.0.7",
    ] {
        let ip: IpAddr = address.parse().unwrap();
        let book = Book(vec![("registry.example.com", SocketAddr::new(ip, 443))]);
        let before = Instant::now();
        let found = look(&ca, &book, &latest(false), LONG);
        assert_eq!(missed(&found), Outcome::Unreachable, "{address}");
        assert!(
            before.elapsed() < Duration::from_secs(2),
            "{address} was tried"
        );
    }

    // The registry sends us to this server, for the token and for the answer.
    let inside = Site::open(&ca, "inside.example.com", |_| {
        reply("200 OK", b"{\"token\":\"a\"}")
    })
    .unwrap();
    for head in [
        "401 Unauthorized\r\nWWW-Authenticate: Bearer realm=\"https://inside.example.com/t\"",
        "307 Temporary Redirect\r\nLocation: https://inside.example.com/x",
    ] {
        let sends = Site::open(&ca, "registry.example.com", move |_| reply(head, b"")).unwrap();
        let book = Book(vec![
            ("registry.example.com", sends.address()),
            ("inside.example.com", inside.address()),
        ]);
        assert_eq!(
            missed(&look(&ca, &book, &latest(true), LONG)),
            Outcome::Unreachable
        );
        assert_eq!((sends.met(), inside.met()), (1, 0));
    }
}

/// Where a reply leads is for the talk to decide: the client goes nowhere by itself.
#[test]
fn the_client_follows_nothing() {
    let ca = Ca::new().unwrap();
    let head = "302 Found\r\nLocation: https://registry.example.com/other";
    let registry = Site::open(&ca, "registry.example.com", move |_| reply(head, b"")).unwrap();
    let book = Book(vec![("registry.example.com", registry.address())]);
    let pem = ca.pem().as_bytes();
    let mut web = Internet::with("registry.example.com", true, pem, LONG, book).unwrap();
    let request = Request {
        head: false,
        url: &Url::new("registry.example.com", "/x").unwrap(),
        accept: "*/*",
        token: None,
    };
    let found = web.send(&request).unwrap();
    assert_eq!(found.status, 302);
    assert_eq!(
        found.location.as_deref(),
        Some("https://registry.example.com/other")
    );
    assert_eq!(registry.met(), 1);
}

#[test]
fn what_is_sent_tells_nothing_about_us() {
    let ca = Ca::new().unwrap();
    let registry = Site::open(&ca, "registry.example.com", with_digest).unwrap();
    let book = Book(vec![("registry.example.com", registry.address())]);
    assert!(look(&ca, &book, &latest(true), LONG).result.is_ok());
    let heads = registry.heads();
    let mut lines: Vec<String> = heads[0]
        .trim_end()
        .split("\r\n")
        .map(str::to_lowercase)
        .collect();
    lines.sort();
    assert_eq!(
        lines,
        [
            "accept: application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json",
            "head /v2/shop/manifests/latest http/1.1",
            "host: registry.example.com",
            "user-agent: registry-lookup",
        ]
    );
}

#[test]
fn a_registry_must_have_a_certificate_that_the_server_trusts() {
    let (ca, other) = (Ca::new().unwrap(), Ca::new().unwrap());
    for (by, name) in [(&other, "registry.example.com"), (&ca, "other.example.com")] {
        let site = Site::open(by, name, with_digest).unwrap();
        let book = Book(vec![("registry.example.com", site.address())]);
        assert_eq!(
            missed(&look(&ca, &book, &latest(true), LONG)),
            Outcome::Unreachable
        );
        assert!(site.heads().is_empty(), "it was told what we want");
    }
    let book = Book(Vec::new());
    assert!(Internet::with("r.io", true, b"no certificate", LONG, book).is_none());
}

fn tags_from(body: impl Fn(&str) -> Vec<u8> + Send + Sync + 'static, within: Duration) -> Found {
    let ca = Ca::new().unwrap();
    let site = Site::open(&ca, "registry.example.com", body).unwrap();
    let book = Book(vec![("registry.example.com", site.address())]);
    look(&ca, &book, &ask(Ask::Tags(None), true), within)
}

#[test]
fn replies_have_a_limit() {
    let filled = |bytes: usize| {
        let mut body = b"{\"tags\":[]}".to_vec();
        body.resize(bytes, b' ');
        body
    };
    let whole = move |bytes: usize| move |_: &str| reply("200 OK", &filled(bytes));
    assert!(tags_from(whole(MAX_REPLY), LONG).result.is_ok());
    assert_eq!(
        missed(&tags_from(whole(MAX_REPLY + 1), LONG)),
        Outcome::TooLarge
    );
    // In pieces, without saying how much there is.
    let pieces = |bytes: usize| {
        move |_: &str| {
            let mut out = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n".to_vec();
            for piece in filled(bytes).chunks(65_536) {
                out.extend_from_slice(format!("{:x}\r\n", piece.len()).as_bytes());
                out.extend_from_slice(piece);
                out.extend_from_slice(b"\r\n");
            }
            out.extend_from_slice(b"0\r\n\r\n");
            out
        }
    };
    assert!(tags_from(pieces(MAX_REPLY), LONG).result.is_ok());
    assert_eq!(
        missed(&tags_from(pieces(MAX_REPLY + 1), LONG)),
        Outcome::TooLarge
    );
}

#[test]
fn a_question_has_an_end() {
    // It takes the request and never replies.
    let before = Instant::now();
    let silent = |_: &str| {
        std::thread::sleep(Duration::from_secs(4));
        Vec::new()
    };
    let found = tags_from(silent, Duration::from_millis(600));
    assert_eq!(missed(&found), Outcome::Unreachable);
    assert!(before.elapsed() < Duration::from_secs(3));
    // Every page comes quickly, and there is always another one.
    let slow = |_: &str| {
        std::thread::sleep(Duration::from_millis(250));
        let link = "</v2/shop/tags/list?last=1>; rel=\"next\"";
        reply(&format!("200 OK\r\nLink: {link}"), b"{\"tags\":[\"1\"]}")
    };
    let before = Instant::now();
    assert_eq!(
        missed(&tags_from(slow, Duration::from_secs(1))),
        Outcome::Unreachable
    );
    assert!(before.elapsed() < Duration::from_secs(3));
}

#[test]
fn nonsense_is_a_bad_answer_and_nothing_worse() {
    for bytes in [
        &b"SSH-2.0-OpenSSH_9.9\r\n\r\n"[..],
        b"HTTP/1.1 200 OK\r\ncontent-length: -1\r\n\r\n",
        b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\nzz\r\n",
        b"HTTP/1.1 999\r\n\r\n",
        b"HTTP/1.1 200 OK\r\n: x\r\n\r\n",
        b"HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\n{}",
        b"\0\0\0\0\r\n\r\n",
        b"",
    ] {
        let found = tags_from(move |_| bytes.to_vec(), Duration::from_secs(5));
        let outcome = missed(&found);
        assert!(
            matches!(outcome, Outcome::BadAnswer | Outcome::Unreachable),
            "{outcome:?} {bytes:?}"
        );
    }
}

/// One question over a socket, as the helper asks it.
fn over_the_socket(question: &[u8]) -> (Frame, Result<(), &'static str>) {
    let dir = std::env::temp_dir().join(format!("swl-{}-{}", std::process::id(), question.len()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("lookup.sock");
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).unwrap();
    let serving = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        serve::one(stream, |question| Found {
            ask: question.ask.kind(),
            result: Err(Miss {
                outcome: Outcome::NotFound,
                retry: None,
            }),
        })
    });
    let frame = sw_frame::ask_lookup(&path, question.to_vec(), LONG).unwrap();
    let served = serving.join().unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    (frame, served)
}

#[test]
fn one_question_over_the_socket() {
    let (frame, served) = over_the_socket(&latest(false).to_bytes().unwrap());
    assert_eq!((frame.ftype, served), (OK_TYPE, Ok(())));
    let found = Found::parse(&frame.parts[0]).unwrap();
    assert_eq!(
        (found.ask, missed(&found)),
        (sw_docs::v2::lookup::Kind::Digest, Outcome::NotFound)
    );

    let (frame, served) = over_the_socket(b"format = starwalk-lookup\nversion = 2\nask = tags\n");
    assert_eq!((frame.ftype, served), (ERROR_TYPE, Err("bad_version")));
    let (frame, _) = over_the_socket(&[b'x'; 1025]);
    assert_eq!(
        frame.parts[0],
        sw_docs::ErrorDoc::new("too_large").to_bytes().unwrap()
    );
}

/// The helper has given up. Its question still stands in the queue, and no registry hears of it.
#[test]
fn a_question_that_nobody_waits_for_is_not_asked() {
    use std::io::Write;
    let question = latest(false).to_bytes().unwrap();
    let (mut helper, stream) = std::os::unix::net::UnixStream::pair().unwrap();
    let frame = Frame::new(0x01, vec![question]).to_bytes().unwrap();
    helper.write_all(&frame).unwrap();
    // macOS refuses to set a time limit on a socket whose other end is all gone, so only this half is closed.
    helper.shutdown(std::net::Shutdown::Write).unwrap();
    let served = serve::one(stream, |_| panic!("a registry was asked"));
    assert_eq!(served, Err("nobody waits for the answer any more"));
}
