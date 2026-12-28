//! A browser with one person's certificate, as the tests press it.

use std::net::SocketAddr;
use std::sync::Arc;

use rustls::ClientConfig;

use super::{Browser, Person, TLS13, World, now};

/// A password that every rule lets through.
pub(crate) const PASSWORD: &str = "tulip-orbit-quartz-lamp";
pub(crate) struct Answer {
    pub(crate) status: u16,
    pub(crate) head: String,
    pub(crate) body: Vec<u8>,
}

impl Answer {
    pub(crate) fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    pub(crate) fn header(&self, name: &str) -> Option<String> {
        self.head.lines().find_map(|line| {
            let (key, value) = line.split_once(": ")?;
            key.eq_ignore_ascii_case(name).then(|| value.to_owned())
        })
    }
}

pub(crate) fn encode(value: &str) -> String {
    value
        .bytes()
        .map(|b| match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'.' => char::from(b).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// A browser with one person's certificate, and its cookie.
pub(crate) struct Visitor {
    pub(crate) address: SocketAddr,
    pub(crate) config: Arc<ClientConfig>,
    pub(crate) cookie: Option<String>,
}

impl Visitor {
    pub(crate) fn new(world: &World, address: SocketAddr, person: &Person) -> Visitor {
        Visitor {
            address,
            config: world.client(Some(person), TLS13),
            cookie: None,
        }
    }

    /// One request on a connection of its own. `None` when the server sent nothing and closed.
    pub(crate) fn send(&mut self, method: &str, path: &str, body: Option<&str>) -> Option<Answer> {
        self.send_with(method, path, "", body)
    }

    /// The same with header lines of its own.
    pub(crate) fn send_with(
        &mut self,
        method: &str,
        path: &str,
        lines: &str,
        body: Option<&str>,
    ) -> Option<Answer> {
        let mut browser = Browser::connect(self.address, self.config.clone())?;
        let mut request = format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n{lines}");
        if let Some(cookie) = &self.cookie {
            request.push_str(&format!("Cookie: {cookie}\r\n"));
        }
        if let Some(body) = body {
            request.push_str(&format!(
                "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            ));
        } else {
            request.push_str("\r\n");
        }
        let got = browser.ask_bytes(request.as_bytes())?;
        let at = got.windows(4).position(|w| w == b"\r\n\r\n")?;
        let head = String::from_utf8_lossy(&got[..at]).into_owned();
        let status = head.split(' ').nth(1)?.parse().ok()?;
        let answer = Answer {
            status,
            head,
            body: got[at + 4..].to_vec(),
        };
        if let Some(cookie) = answer.header("set-cookie") {
            let value = cookie.split(';').next().unwrap().to_owned();
            self.cookie = (!cookie.contains("Max-Age=0")).then_some(value);
        }
        Some(answer)
    }

    pub(crate) fn get(&mut self, path: &str) -> Answer {
        self.send("GET", path, None).expect("an answer")
    }

    /// The page looks again by itself.
    pub(crate) fn look_again(&mut self, path: &str) -> Answer {
        self.send_with("GET", path, "Cache-Control: max-age=0\r\n", None)
            .expect("an answer")
    }

    pub(crate) fn post(&mut self, path: &str, fields: &[(&str, &str)]) -> Answer {
        let body = fields
            .iter()
            .map(|(name, value)| format!("{name}={}", encode(value)))
            .collect::<Vec<_>>()
            .join("&");
        self.send("POST", path, Some(&body)).expect("an answer")
    }

    /// The token of the sign in or activation form.
    pub(crate) fn token(&mut self) -> String {
        hidden(&self.get("/").text(), "t")
    }

    pub(crate) fn sign_in(&mut self, password: &str) -> Answer {
        let token = self.token();
        self.post("/sign-in", &[("t", &token), ("password", password)])
    }

    /// Signs in and gives the session's token for forms.
    pub(crate) fn signed_in(&mut self) -> String {
        let answer = self.sign_in(PASSWORD);
        assert_eq!(answer.status, 303, "{}", answer.text());
        hidden(&self.get("/").text(), "csrf")
    }
}

/// The value of a hidden input.
pub(crate) fn hidden(page: &str, name: &str) -> String {
    let mark = format!("name=\"{name}\" value=\"");
    let from = page
        .find(&mark)
        .unwrap_or_else(|| panic!("no {name} in {page}"))
        + mark.len();
    page[from..].split('"').next().unwrap().to_owned()
}

/// Gives a person who is recorded a password, so that they are active.
pub(crate) fn with_password(world: &World, name: &str) {
    let hash = sw_password::hash(PASSWORD).unwrap();
    assert!(world.people().set_password(name, &hash, now()).unwrap());
}

/// Who a package is for, as their browser holds it.
pub(crate) fn person_of(package: &[u8], passphrase: &str) -> Person {
    let opened = sw_pkcs12::read(package, passphrase).unwrap();
    let serial = sw_pki::read_client(&opened.leaf_cert)
        .unwrap()
        .serial
        .to_hex();
    Person {
        certificate: opened.leaf_cert.clone(),
        key: opened.key_pkcs8.to_vec(),
        serial,
    }
}

/// Presses the button of a request, and takes the code out of the page.
pub(crate) fn pressed_open(visitor: &mut Visitor, csrf: &str, short: &str) -> String {
    let page = visitor.post(&format!("/requests/{short}/open"), &[("csrf", csrf)]);
    assert_eq!(page.status, 200);
    let page = page.text();
    let address = page.split("content=\"0;url=").nth(1).unwrap();
    let address = address.split('"').next().unwrap();
    sw_docs::v2::open::Address::parse(address).unwrap().code
}
