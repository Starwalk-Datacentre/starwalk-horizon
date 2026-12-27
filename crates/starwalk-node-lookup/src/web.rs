//! One request over HTTPS and its reply. The client is `ureq` on the TLS library that everything here uses. It is told
//! to follow nothing, to ask no proxy and to connect only to addresses that may be asked.

use std::io::Read;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use sw_text::Scalar;
use ureq::config::Config;
use ureq::http::{HeaderMap, Uri};
use ureq::tls::{Certificate, PemItem, RootCerts, TlsConfig, TlsProvider, parse_pem};
use ureq::unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{DefaultConnector, NextTimeout};
use ureq::{Agent, Error};

use crate::address;

/// The most bytes of one reply (C10 5.1).
pub const MAX_REPLY: usize = 4 * 1024 * 1024;

/// The longest address that is asked.
const MAX_URL: usize = 8192;

/// How long one server may take to accept a connection. A name can have more than one.
const CONNECT: Duration = Duration::from_secs(10);

/// What this program calls itself. It does not tell a registry which software runs here.
const NAME: &str = "registry-lookup";

/// Where the systems that we support keep the certificates that a server trusts.
pub const TRUSTED: [&str; 3] = [
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/cert.pem",
];

/// The most bytes of the certificates that a server trusts.
const MAX_TRUSTED: u64 = 8 * 1024 * 1024;

/// An address on the web: always HTTPS, and always a name, never a number.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Url {
    host: String,
    path: String,
}

impl Url {
    /// The address of a path on a host. The path starts with `/` and may have a query.
    #[must_use]
    pub fn new(host: &str, path: &str) -> Option<Url> {
        let host = host.to_ascii_lowercase();
        let host = host.strip_suffix(":443").unwrap_or(&host);
        // What follows a `#` is for the reader of a page.
        let path = path.split('#').next().unwrap_or(path);
        let good = Scalar::Registry.parse(host).is_ok()
            && path.starts_with('/')
            && path
                .bytes()
                .all(|b| b.is_ascii_graphic() && !b"\"<>\\^`{|}".contains(&b))
            && host.len() + path.len() <= MAX_URL;
        good.then(|| Url {
            host: host.to_owned(),
            path: path.to_owned(),
        })
    }

    /// Where a reply from here leads: a whole address, or a path on the same host.
    #[must_use]
    pub fn join(&self, to: &str) -> Option<Url> {
        if to.starts_with('/') && !to.starts_with("//") {
            return Url::new(&self.host, to);
        }
        let (scheme, rest) = to.split_at_checked(8)?;
        if !scheme.eq_ignore_ascii_case("https://") {
            return None;
        }
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (host, path) = rest.split_at_checked(end)?;
        if path.starts_with('/') {
            Url::new(host, path)
        } else {
            Url::new(host, &format!("/{path}"))
        }
    }

    /// The host, with its port unless that is the usual one.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The path and the query.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }
}

impl std::fmt::Display for Url {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "https://{}{}", self.host, self.path)
    }
}

/// What is sent.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    /// Only the head of the reply is wanted.
    pub head: bool,
    /// Where to.
    pub url: &'a Url,
    /// Which kinds of document are understood.
    pub accept: &'a str,
    /// The word that lets us in, when the registry gave one.
    pub token: Option<&'a str>,
}

/// What came back. A header that is no printable text counts as not there.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Reply {
    /// The number of the status line.
    pub status: u16,
    /// `Docker-Content-Digest`.
    pub digest: Option<String>,
    /// `Link`.
    pub link: Option<String>,
    /// `Location`.
    pub location: Option<String>,
    /// `Retry-After`.
    pub retry: Option<String>,
    /// Every `WWW-Authenticate`.
    pub challenges: Vec<String>,
    /// The body, unless only the head was wanted.
    pub body: Vec<u8>,
}

/// Why nothing came back that can be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trouble {
    /// No connection, no TLS, no time left, or an address that may not be asked.
    Unreachable,
    /// More than [`MAX_REPLY`].
    TooLarge,
    /// It does not speak HTTP.
    BadAnswer,
}

/// Sends one request.
pub trait Web {
    /// Sends a request and gives back the reply, whatever its status.
    ///
    /// # Errors
    /// A [`Trouble`].
    fn send(&mut self, request: &Request<'_>) -> Result<Reply, Trouble>;
}

/// Finds the addresses of names and leaves out those that may not be asked. The client connects to what comes out here
/// and looks nothing up again, so a name cannot have another address a moment later.
struct Names<R> {
    inner: R,
    /// The policy's registry has a private address.
    private: bool,
    /// The policy's registry.
    own: String,
}

impl<R> std::fmt::Debug for Names<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Names").finish_non_exhaustive()
    }
}

impl<R> Names<R> {
    fn may(&self, uri: &Uri, ip: IpAddr) -> bool {
        let own = uri.authority().is_some_and(|a| a.as_str() == self.own);
        address::allowed(ip, self.private, own)
    }
}

impl<R: Resolver> Resolver for Names<R> {
    fn resolve(
        &self,
        uri: &Uri,
        config: &Config,
        timeout: NextTimeout,
    ) -> Result<ResolvedSocketAddrs, Error> {
        let mut good = self.empty();
        for address in &*self.inner.resolve(uri, config, timeout)? {
            if self.may(uri, address.ip()) {
                good.push(*address);
            }
        }
        if good.is_empty() {
            Err(Error::HostNotFound)
        } else {
            Ok(good)
        }
    }
}

/// The web as this server sees it, for one question.
#[derive(Debug)]
pub struct Internet {
    agent: Agent,
    until: Instant,
}

impl Internet {
    /// For a question to the registry `own`, with so much time for all requests together. `trusted` is the certificates
    /// that the server trusts, in PEM.
    ///
    /// `None` when none of them can be read.
    #[must_use]
    pub fn new(own: &str, private: bool, trusted: &[u8], within: Duration) -> Option<Internet> {
        Internet::with(own, private, trusted, within, DefaultResolver::default())
    }

    /// As [`Internet::new`], with another way to look names up. The rule for addresses holds for what it says too.
    #[must_use]
    pub fn with(
        own: &str,
        private: bool,
        trusted: &[u8],
        within: Duration,
        names: impl Resolver,
    ) -> Option<Internet> {
        let roots: Vec<Certificate<'static>> = parse_pem(trusted)
            .filter_map(|item| match item {
                Ok(PemItem::Certificate(certificate)) => Some(certificate),
                _ => None,
            })
            .collect();
        if roots.is_empty() {
            return None;
        }
        let tls = TlsConfig::builder()
            .provider(TlsProvider::Rustls)
            .root_certs(RootCerts::Specific(Arc::new(roots)))
            .unversioned_rustls_crypto_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .build();
        let config = Agent::config_builder()
            .https_only(true)
            .http_status_as_error(false)
            .max_redirects(0)
            .max_redirects_will_error(false)
            .proxy(None)
            .user_agent(NAME)
            .timeout_connect(Some(CONNECT))
            .tls_config(tls)
            .build();
        let names = Names {
            inner: names,
            private,
            own: own.to_owned(),
        };
        Some(Internet {
            agent: Agent::with_parts(config, DefaultConnector::default(), names),
            until: Instant::now() + within,
        })
    }
}

/// The certificates that this server trusts.
#[must_use]
pub fn trusted() -> Option<Vec<u8>> {
    TRUSTED.iter().find_map(|path| {
        let mut bytes = Vec::new();
        let file = std::fs::File::open(path).ok()?;
        file.take(MAX_TRUSTED).read_to_end(&mut bytes).ok()?;
        Some(bytes)
    })
}

fn trouble(error: &Error) -> Trouble {
    match error {
        Error::BodyExceedsLimit(_) | Error::LargeResponseHeader(..) => Trouble::TooLarge,
        Error::Protocol(_) | Error::Http(_) | Error::BadUri(_) => Trouble::BadAnswer,
        _ => Trouble::Unreachable,
    }
}

fn header(headers: &HeaderMap, name: &str) -> Option<String> {
    headers.get(name)?.to_str().ok().map(str::to_owned)
}

impl Web for Internet {
    fn send(&mut self, request: &Request<'_>) -> Result<Reply, Trouble> {
        let left = self.until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(Trouble::Unreachable);
        }
        let url = request.url.to_string();
        let call = if request.head {
            self.agent.head(url)
        } else {
            self.agent.get(url)
        };
        let mut call = call
            .config()
            .timeout_global(Some(left))
            .build()
            .header("accept", request.accept);
        if let Some(token) = request.token {
            call = call.header("authorization", format!("Bearer {token}"));
        }
        let mut response = call.call().map_err(|e| trouble(&e))?;
        let headers = response.headers();
        let mut reply = Reply {
            status: response.status().as_u16(),
            digest: header(headers, "docker-content-digest"),
            link: header(headers, "link"),
            location: header(headers, "location"),
            retry: header(headers, "retry-after"),
            challenges: headers
                .get_all("www-authenticate")
                .iter()
                .filter_map(|value| value.to_str().ok().map(str::to_owned))
                .collect(),
            body: Vec::new(),
        };
        // A page that says why it did not work is not read.
        if !request.head && reply.status == 200 {
            let limit = u64::try_from(MAX_REPLY).unwrap_or(u64::MAX);
            reply.body = response
                .body_mut()
                .with_config()
                .limit(limit)
                .read_to_vec()
                .map_err(|e| trouble(&e))?;
        }
        Ok(reply)
    }
}

#[cfg(test)]
mod tests {
    use super::Url;

    fn url(host: &str, path: &str) -> Option<String> {
        Url::new(host, path).map(|u| u.to_string())
    }

    #[test]
    fn an_address_is_a_name_and_a_path() {
        assert_eq!(url("R.io:443", "/v2/#x").unwrap(), "https://r.io/v2/");
        assert_eq!(
            url("r.io:5000", "/a?b=c").unwrap(),
            "https://r.io:5000/a?b=c"
        );
        for (host, path) in [
            ("10.0.0.7", "/"),
            ("[::1]", "/"),
            ("me@r.io", "/"),
            ("r.io:0", "/"),
            ("", "/"),
            ("r.io", "v2"),
            ("r.io", "/a b"),
            ("r.io", "/a\r\nhost: x"),
            ("r.io", "/\u{e9}"),
        ] {
            assert_eq!(url(host, path), None, "{host}{path}");
        }
        assert!(Url::new("r.io", &format!("/{}", "a".repeat(9000))).is_none());
    }

    #[test]
    fn where_a_reply_leads() {
        let from = Url::new("r.io", "/v2/a").unwrap();
        let to = |text: &str| from.join(text).map(|u| u.to_string());
        assert_eq!(to("/b?c").unwrap(), "https://r.io/b?c");
        assert_eq!(
            to("HTTPS://cdn.example.com/x").unwrap(),
            "https://cdn.example.com/x"
        );
        assert_eq!(
            to("https://cdn.example.com?x=1").unwrap(),
            "https://cdn.example.com/?x=1"
        );
        assert_eq!(
            to("https://cdn.example.com").unwrap(),
            "https://cdn.example.com/"
        );
        for text in [
            "http://r.io/x",
            "//cdn.example.com/x",
            "ftp://r.io/x",
            "https:/r.io/x",
            "https://169.254.169.254/latest",
            "https://r.io@evil.example.com/",
            "x",
            "",
        ] {
            assert_eq!(to(text), None, "{text}");
        }
    }
}
