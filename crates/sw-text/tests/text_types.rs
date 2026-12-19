#![cfg(test)]
//! `text_types` (C1 section 10): every type of section 3.4 at its boundary values, just inside
//! and just outside.
//!
//! Each accepted text is also checked to be the type's own writing of its value, so a type cannot
//! accept a second spelling of a value.

use sw_text::{Health, Refusal, Scalar, Type, Value};

struct Cases {
    failures: Vec<String>,
    checked: usize,
}

impl Cases {
    fn new() -> Cases {
        Cases {
            failures: Vec::new(),
            checked: 0,
        }
    }

    /// `text` is a good value of `ty`, and writing the value gives `text` back.
    fn accept(&mut self, ty: Type, text: &str) -> Option<Value> {
        self.checked += 1;
        match ty.parse(text) {
            Ok(value) if value.to_string() == text => Some(value),
            Ok(value) => {
                self.failures
                    .push(format!("{ty} {text:?}: accepted but written as {value}"));
                None
            }
            Err(code) => {
                self.failures
                    .push(format!("{ty} {text:?}: refused as {code}"));
                None
            }
        }
    }

    /// `text` is refused as `bad_format`.
    fn refuse(&mut self, ty: Type, text: &str) {
        self.refuse_with(ty, text, Refusal::BadFormat);
    }

    /// `text` is refused as `too_large`.
    fn too_large(&mut self, ty: Type, text: &str) {
        self.refuse_with(ty, text, Refusal::TooLarge);
    }

    fn refuse_with(&mut self, ty: Type, text: &str, want: Refusal) {
        self.checked += 1;
        let shown: String = text.chars().take(80).collect();
        match ty.parse(text) {
            Err(code) if code == want => {}
            Err(code) => {
                self.failures
                    .push(format!("{ty} {shown:?}: refused as {code}, wanted {want}"));
            }
            Ok(value) => {
                self.failures.push(format!(
                    "{ty} {shown:?}: accepted as {value:?}, wanted {want}"
                ));
            }
        }
    }

    fn accept_all(&mut self, ty: Type, texts: &[&str]) {
        for text in texts {
            self.accept(ty, text);
        }
    }

    fn refuse_all(&mut self, ty: Type, texts: &[&str]) {
        for text in texts {
            self.refuse(ty, text);
        }
    }
}

const DIGEST: &str = "3f9a41c21e7b05d4aa6e90b2c7d8e1f45a6b7c8d9e0f1a2b3c4d5e6f708192a3";

// Public keys of the worked examples (docs/contracts/examples).
const HARDWARE_KEY: &str = "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIGYaYlf5Fn5PmI+TgRayFXdFzUHP5rGD2q0KEKcO+ckrAAAABHNzaDo=";
const SOFTWARE_KEY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBA3KpkvhKJXqj/s04nkR/ifucQWhXGg6Kbgij0SYRxH";

/// A DNS name of exactly `len` characters made of labels of at most 63.
fn dns_name(len: usize) -> String {
    let mut name = String::new();
    while name.len() < len {
        let room = len - name.len();
        if !name.is_empty() {
            name.push('.');
        }
        let label = room.saturating_sub(usize::from(!name.is_empty())).min(63);
        name.push_str(&"a".repeat(label.max(1)));
    }
    name.truncate(len);
    name
}

// Our own base64 and SSH wire builders, so that key blobs can be made with any defect.
fn b64(data: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk.first().copied().unwrap_or(0),
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        let symbols = [(n >> 18) & 63, (n >> 12) & 63, (n >> 6) & 63, n & 63];
        for (i, s) in symbols.iter().enumerate() {
            if i <= chunk.len() {
                out.push(char::from(A[usize::try_from(*s).unwrap_or(0)]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

fn wire(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for part in parts {
        out.extend_from_slice(&u32::try_from(part.len()).unwrap_or(0).to_be_bytes());
        out.extend_from_slice(part);
    }
    out
}

fn key_text(kind: &str, blob: &[u8]) -> String {
    format!("{kind} {}", b64(blob))
}

#[test]
fn text_types() {
    let mut c = Cases::new();

    // name: [a-z0-9][a-z0-9-]{0,39}
    c.accept_all(
        Type::NAME,
        &["a", "0", "a-", "a-b-c", "0a", "a0", "web-1", "9"],
    );
    c.accept(Type::NAME, &"a".repeat(40));
    c.accept(Type::NAME, &format!("a{}", "-".repeat(39)));
    c.refuse_all(
        Type::NAME,
        &[
            "", "-a", "A", "a_b", "a.b", "a b", " a", "a ", "a\tb", "a\u{7f}", "a\n", "\u{e9}",
            "a/b",
        ],
    );
    c.refuse(Type::NAME, &"a".repeat(41));

    // id: 26 characters of lowercase Crockford base32, the first from 0 to 7
    c.accept_all(
        Type::ID,
        &[
            "00000000000000000000000000",
            "7zzzzzzzzzzzzzzzzzzzzzzzzz",
            "7k2f9qxm4a8b6c3d5e1g0h2j4n",
        ],
    );
    c.refuse_all(
        Type::ID,
        &[
            "0000000000000000000000000",
            "000000000000000000000000000",
            "80000000000000000000000000",
            "z0000000000000000000000000",
            "00000i0000000000000000000a",
            "00000l0000000000000000000a",
            "00000o0000000000000000000a",
            "00000u0000000000000000000a",
            "0000000000000000000000000A",
            "0000000000000000000000000-",
            "",
        ],
    );

    // digest: sha256: and 64 lowercase hex characters
    c.accept(Type::DIGEST, &format!("sha256:{}", "0".repeat(64)));
    c.accept(Type::DIGEST, &format!("sha256:{}", "f".repeat(64)));
    c.accept(Type::DIGEST, &format!("sha256:{DIGEST}"));
    c.refuse(Type::DIGEST, &format!("sha256:{}", "0".repeat(63)));
    c.refuse(Type::DIGEST, &format!("sha256:{}", "0".repeat(65)));
    c.refuse(Type::DIGEST, &format!("sha256:{}A", "0".repeat(63)));
    c.refuse(Type::DIGEST, &format!("sha256:{}g", "0".repeat(63)));
    c.refuse(Type::DIGEST, &format!("sha512:{}", "0".repeat(64)));
    c.refuse(Type::DIGEST, &format!("SHA256:{}", "0".repeat(64)));
    c.refuse(Type::DIGEST, &format!("sha256: {}", "0".repeat(64)));
    c.refuse(Type::DIGEST, &"0".repeat(64));
    c.refuse(Type::DIGEST, "");

    // uint: 0, or 1 to 10 digits with no leading zero, at most 4294967295
    c.accept_all(
        Type::UINT,
        &[
            "0",
            "1",
            "9",
            "10",
            "99",
            "1000000000",
            "4294967294",
            "4294967295",
        ],
    );
    c.refuse_all(
        Type::UINT,
        &[
            "",
            "00",
            "01",
            "007",
            "+1",
            "-1",
            "-0",
            "4294967296",
            "4294967300",
            "9999999999",
            "10000000000",
            " 1",
            "1 ",
            "1.0",
            "0x10",
            "1e3",
            "\u{661}",
        ],
    );

    // time: 1 to 11 digits with no leading zero. A lone 0 is refused (stricter reading).
    c.accept_all(
        Type::TIME,
        &["1", "9", "10", "1797603410", "10000000000", "99999999999"],
    );
    c.refuse_all(
        Type::TIME,
        &[
            "0",
            "00",
            "01",
            "100000000000",
            "999999999999",
            "",
            "-1",
            "+1",
            "1.5",
            "\u{ff11}",
            "1 ",
        ],
    );

    // bool
    c.accept_all(Type::BOOL, &["yes", "no"]);
    c.refuse_all(
        Type::BOOL,
        &[
            "Yes", "YES", "No", "true", "false", "1", "0", "y", "n", "yes ", " yes", "no\n", "",
        ],
    );

    // port: a uint from 1 to 65535
    c.accept_all(Type::PORT, &["1", "2", "80", "8080", "65534", "65535"]);
    c.refuse_all(
        Type::PORT,
        &[
            "0",
            "65536",
            "65537",
            "00080",
            "080",
            "-1",
            "99999",
            "100000",
            "",
            "1.0",
            "4294967295",
        ],
    );

    // text: 1 to 200 characters from 0x20 to 0x7E, no space at either end
    c.accept_all(
        Type::TEXT,
        &[
            "a",
            "a b",
            "~",
            "!",
            "a  b",
            "Release 2026.12.3: checkout fix",
            "a = b",
            "[x y]",
            "\"q\"",
        ],
    );
    c.accept(Type::TEXT, &"a".repeat(200));
    c.accept(Type::TEXT, &format!("a{}a", " ".repeat(198)));
    c.refuse_all(
        Type::TEXT,
        &[
            "", " ", "  ", " a", "a ", "a\tb", "a\u{7f}b", "a\nb", "a\rb", "\u{0}", "\u{e9}",
            "a\u{e9}",
        ],
    );
    c.refuse(Type::TEXT, &"a".repeat(201));
    c.refuse(Type::TEXT, &format!("a{}a", " ".repeat(199)));

    // registry: a lowercase host name with an optional :port, at most 255 characters
    c.accept_all(
        Type::REGISTRY,
        &[
            "docker.io",
            "registry.example.com",
            "localhost",
            "a",
            "a-b.example.com",
            "r:1",
            "r:65535",
            "reg.example.com:5000",
            "1a.example.com",
        ],
    );
    c.accept(Type::REGISTRY, &"a".repeat(63));
    c.accept(Type::REGISTRY, &dns_name(253));
    c.accept(Type::REGISTRY, &format!("{}:1", dns_name(253)));
    c.refuse(Type::REGISTRY, &format!("{}:12", dns_name(253)));
    c.refuse(Type::REGISTRY, &dns_name(254));
    c.refuse(Type::REGISTRY, &"a".repeat(64));
    c.refuse_all(
        Type::REGISTRY,
        &[
            "",
            "Docker.io",
            "docker.io:",
            "docker.io:0",
            "docker.io:65536",
            "docker.io:05",
            "docker.io:5000:1",
            ":5000",
            ".docker.io",
            "docker.io.",
            "docker..io",
            "-a.io",
            "a-.io",
            "a_b.io",
            "user@docker.io",
            "docker.io/x",
            "10.0.0.5",
            "10.0.0.5:5000",
            "a b",
            "1.2.3.4.5",
            "a.123",
        ],
    );

    // image: <registry>/<path>@sha256:<64 hex>, at most 255 characters, no tag
    let at = format!("@sha256:{DIGEST}");
    c.accept_all(
        Type::IMAGE,
        &[
            &format!("registry.example.com/shop{at}"),
            &format!("docker.io/traefik/whoami{at}"),
            &format!("localhost:5000/a{at}"),
            &format!("r.io/a.b_c-d/e1{at}"),
            &format!("r.io/a/b/c/d{at}"),
            &format!("r.io/0{at}"),
        ],
    );
    // 255 characters: registry r.io (4), "/" (1), the path, and 72 for "@sha256:" and the digest.
    let path_255 = 255 - 4 - 1 - 72;
    c.accept(Type::IMAGE, &format!("r.io/{}{at}", "a".repeat(path_255)));
    c.refuse(
        Type::IMAGE,
        &format!("r.io/{}{at}", "a".repeat(path_255 + 1)),
    );
    c.refuse_all(
        Type::IMAGE,
        &[
            "r.io/a",
            "r.io/a:1",
            &format!("r.io/a:1{at}"),
            &format!("r.io/{at}"),
            &format!("r.io//a{at}"),
            &format!("r.io/A{at}"),
            &format!("r.io/a/{at}"),
            &format!("r.io/./a{at}"),
            &format!("r.io/../a{at}"),
            &format!("r.io/-a{at}"),
            &format!("r.io/a-{at}"),
            &format!("r.io/.a{at}"),
            &format!("r.io/a.{at}"),
            &format!("r.io/a b{at}"),
            &format!("user@r.io/a{at}"),
            &format!("user:pw@r.io/a{at}"),
            &format!("https://r.io/a{at}"),
            &format!("a{at}"),
            &format!("R.io/a{at}"),
            &format!("r.io:0/a{at}"),
            &format!("r.io/a{at}{at}"),
            &format!("r.io/a@sha256:{}", &DIGEST[..63]),
            &format!("r.io/a@sha256:{}0", DIGEST),
            &format!("r.io/a@sha256:{}", DIGEST.to_uppercase()),
            &format!("r.io/a@sha512:{DIGEST}"),
            &format!("r.io/a@{DIGEST}"),
            &format!("10.0.0.5/a{at}"),
            "",
        ],
    );

    // keyfp: SHA256: and 43 base64 characters, and the last one must be canonical
    c.accept_all(
        Type::KEYFP,
        &[
            "SHA256:O6yycnyl9UV8ER/uPrSMDVEWxhuPpZm6/C4fgQ0Ng5c",
            "SHA256:dsPLrVhK3zxfg9VzmwfAenAv8vV8B7YG+VmMUoyQ9bc",
            "SHA256:YAdmHaCCmQlHO2zRx8DpIPnf1fahFM/uyujbeKqus5w",
        ],
    );
    for last in "AEIMQUYcgkosw048".chars() {
        c.accept(Type::KEYFP, &format!("SHA256:{}{last}", "A".repeat(42)));
    }
    for last in "BCDFGHJKLNOPRSTVWXZabdefhijlmnpqrtuvxyz12356792+/".chars() {
        c.refuse(Type::KEYFP, &format!("SHA256:{}{last}", "A".repeat(42)));
    }
    c.refuse_all(
        Type::KEYFP,
        &[
            "",
            "SHA256:",
            "SHA1:O6yycnyl9UV8ER/uPrSMDVEWxhuPpZm6/C4fgQ0Ng5c",
            "sha256:O6yycnyl9UV8ER/uPrSMDVEWxhuPpZm6/C4fgQ0Ng5c",
            "SHA256O6yycnyl9UV8ER/uPrSMDVEWxhuPpZm6/C4fgQ0Ng5c",
            "SHA256:O6yycnyl9UV8ER/uPrSMDVEWxhuPpZm6/C4fgQ0Ng5",
            "SHA256:O6yycnyl9UV8ER/uPrSMDVEWxhuPpZm6/C4fgQ0Ng5cA",
            "SHA256:O6yycnyl9UV8ER/uPrSMDVEWxhuPpZm6/C4fgQ0Ng5=",
            "SHA256:O6yycnyl9UV8ER/uPrSMDVEWxhuPpZm6/C4fgQ0Ng5c=",
            "SHA256:O6yycnyl9UV8ER-uPrSMDVEWxhuPpZm6/C4fgQ0Ng5c",
            "SHA256:O6yycnyl9UV8ER_uPrSMDVEWxhuPpZm6/C4fgQ0Ng5c",
            "SHA256:O6yycnyl9UV8ER uPrSMDVEWxhuPpZm6/C4fgQ0Ng5c",
            "SHA256: 6yycnyl9UV8ER/uPrSMDVEWxhuPpZm6/C4fgQ0Ng5c",
        ],
    );

    // code: [a-z][a-z_]{0,31}
    c.accept_all(Type::CODE, &["a", "a_b", "a_", "bad_format", "too_large"]);
    c.accept(Type::CODE, &"a".repeat(32));
    c.refuse_all(
        Type::CODE,
        &["", "_a", "1a", "A", "a1", "a-b", "a b", "aB", "a\n"],
    );
    c.refuse(Type::CODE, &"a".repeat(33));

    // version: three numbers of 1 to 4 digits joined by '.', with no leading zeros
    c.accept_all(
        Type::VERSION,
        &[
            "0.0.0",
            "0.1.0",
            "1.22.333",
            "9999.9999.9999",
            "10.20.30",
            "1.0.0",
        ],
    );
    c.refuse_all(
        Type::VERSION,
        &[
            "",
            "1",
            "1.2",
            "1.2.3.4",
            "01.2.3",
            "1.02.3",
            "1.2.03",
            "10000.0.0",
            "0.10000.0",
            "0.0.10000",
            "-1.0.0",
            "1..3",
            ".1.2",
            "1.2.",
            "a.b.c",
            "1.2.3-rc1",
            "1.2.3 ",
            "+1.2.3",
        ],
    );

    // host: a lowercase DNS name, or an IPv4 address with no leading zeros, at most 253 characters
    c.accept_all(
        Type::HOST,
        &[
            "a",
            "example.com",
            "web-1.example.com",
            "10.0.0.5",
            "255.255.255.255",
            "0.0.0.0",
            "1.2.3.com",
            "1.2.3.4a",
        ],
    );
    c.accept(Type::HOST, &"a".repeat(63));
    c.accept(Type::HOST, &dns_name(253));
    c.refuse(Type::HOST, &dns_name(254));
    c.refuse(Type::HOST, &"a".repeat(64));
    c.refuse_all(
        Type::HOST,
        &[
            "",
            "10.0.0.256",
            "10.0.0.05",
            "010.0.0.1",
            "1.2.3",
            "1.2.3.4.5",
            "999.1.1.1",
            "1.2.3.4 ",
            "1.2.3.4:80",
            "Example.com",
            ".a",
            "a.",
            "a..b",
            "-a",
            "a-",
            "a_b",
            "a b",
            "::1",
            "[::1]",
            "fe80::1",
            "http://x",
            "123",
            "a.123",
        ],
    );

    // pubkey: exactly as OpenSSH writes it, with no comment
    c.accept_all(Type::PUBKEY, &[HARDWARE_KEY, SOFTWARE_KEY]);
    let key = [9u8; 32];
    let software = wire(&[b"ssh-ed25519", &key]);
    let hardware = |app: &[u8]| wire(&[b"sk-ssh-ed25519@openssh.com", &key, app]);
    c.accept(Type::PUBKEY, &key_text("ssh-ed25519", &software));
    c.accept(
        Type::PUBKEY,
        &key_text("sk-ssh-ed25519@openssh.com", &hardware(b"ssh:")),
    );
    c.accept(
        Type::PUBKEY,
        &key_text("sk-ssh-ed25519@openssh.com", &hardware(b"x")),
    );
    c.accept(
        Type::PUBKEY,
        &key_text("sk-ssh-ed25519@openssh.com", &hardware(&[b'a'; 64])),
    );
    c.refuse(
        Type::PUBKEY,
        &key_text("sk-ssh-ed25519@openssh.com", &hardware(&[b'a'; 65])),
    );
    c.too_large(
        Type::PUBKEY,
        &key_text("sk-ssh-ed25519@openssh.com", &hardware(&[b'a'; 678])),
    );
    let with_key = |len: usize| wire(&[b"ssh-ed25519", &vec![9u8; len]]);
    c.refuse(Type::PUBKEY, &key_text("ssh-ed25519", &with_key(31)));
    c.refuse(Type::PUBKEY, &key_text("ssh-ed25519", &with_key(33)));
    c.refuse(Type::PUBKEY, &key_text("ssh-ed25519", &with_key(0)));
    let mut trailing = software.clone();
    trailing.push(0);
    c.refuse(Type::PUBKEY, &key_text("ssh-ed25519", &trailing));
    c.refuse(
        Type::PUBKEY,
        &key_text("ssh-ed25519", &software[..software.len() - 1]),
    );
    c.refuse(
        Type::PUBKEY,
        &key_text("ssh-ed25519", &wire(&[b"ssh-rsa", &key])),
    );
    c.refuse(Type::PUBKEY, &key_text("ssh-ed25519", &hardware(b"ssh:")));
    c.refuse(
        Type::PUBKEY,
        &key_text("sk-ssh-ed25519@openssh.com", &software),
    );
    c.refuse(
        Type::PUBKEY,
        &key_text("sk-ssh-ed25519@openssh.com", &hardware(b"")),
    );
    c.refuse(
        Type::PUBKEY,
        &key_text("sk-ssh-ed25519@openssh.com", &hardware(b"ssh:\x7f")),
    );
    c.refuse(
        Type::PUBKEY,
        &key_text("sk-ssh-ed25519@openssh.com", &hardware(b"ssh:\x00")),
    );
    c.refuse(
        Type::PUBKEY,
        &key_text(
            "sk-ssh-ed25519@openssh.com",
            &hardware("ssh:\u{e9}".as_bytes()),
        ),
    );
    c.refuse(
        Type::PUBKEY,
        &key_text(
            "sk-ssh-ed25519@openssh.com",
            &wire(&[b"sk-ssh-ed25519@openssh.com", &key]),
        ),
    );
    let mut extra = hardware(b"ssh:");
    extra.extend_from_slice(&wire(&[b"x"]));
    c.refuse(
        Type::PUBKEY,
        &key_text("sk-ssh-ed25519@openssh.com", &extra),
    );
    // The base64 must be the canonical text of the blob: the padding bits must be zero.
    let canonical = key_text("sk-ssh-ed25519@openssh.com", &hardware(b"ssh:"));
    let loosened = canonical.replacen("o=", "p=", 1);
    c.refuse(Type::PUBKEY, &loosened);
    c.refuse_all(
        Type::PUBKEY,
        &[
            "",
            "ssh-ed25519",
            "ssh-ed25519 ",
            "ssh-ed25519  AAAAC3NzaC1lZDI1NTE5AAAAIBA3KpkvhKJXqj/s04nkR/ifucQWhXGg6Kbgij0SYRxH",
            "ssh-ed25519\tAAAAC3NzaC1lZDI1NTE5AAAAIBA3KpkvhKJXqj/s04nkR/ifucQWhXGg6Kbgij0SYRxH",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBA3KpkvhKJXqj/s04nkR/ifucQWhXGg6Kbgij0SYRxH me",
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBA3KpkvhKJXqj/s04nkR/ifucQWhXGg6Kbgij0SYRxH ",
            "SSH-ED25519 AAAAC3NzaC1lZDI1NTE5AAAAIBA3KpkvhKJXqj/s04nkR/ifucQWhXGg6Kbgij0SYRxH",
            "ssh-rsa AAAAC3NzaC1lZDI1NTE5AAAAIBA3KpkvhKJXqj/s04nkR/ifucQWhXGg6Kbgij0SYRxH",
            "ecdsa-sha2-nistp256 AAAAC3NzaC1lZDI1NTE5AAAAIBA3KpkvhKJXqj/s04nkR/ifucQWhXGg6Kbgij0SYRxH",
        ],
    );

    // health: tcp, or http: and a path of / and up to 127 characters from A-Za-z0-9._~/-
    c.accept_all(
        Type::HEALTH,
        &[
            "tcp",
            "http:/",
            "http:/healthz",
            "http:/a/b-c_d.e~f",
            "http:/A1",
            "http://",
        ],
    );
    c.accept(Type::HEALTH, &format!("http:/{}", "a".repeat(127)));
    c.refuse(Type::HEALTH, &format!("http:/{}", "a".repeat(128)));
    c.refuse_all(
        Type::HEALTH,
        &[
            "",
            "http:",
            "http:healthz",
            "http:/a?b=1",
            "http:/a#b",
            "http:/a b",
            "TCP",
            "tcp:",
            "tcp ",
            "https:/",
            "HTTP:/",
            "http:/\u{e9}",
            "http: /a",
            "tcp\n",
            "http:/a%20b",
            "http:/a:b",
            "http:/*",
        ],
    );

    // list(T): items joined by ',', no spaces, sorted by byte value, no repeats, 1 to 64 items
    let names = Type::List(Scalar::Name);
    c.accept_all(
        names,
        &["a", "a,b", "a,b,c", "a-b,a0", "0,9,a", "web-1,web-2"],
    );
    let items: Vec<String> = (0..64).map(|i| format!("n{i:02}")).collect();
    c.accept(names, &items.join(","));
    let items65: Vec<String> = (0..65).map(|i| format!("n{i:02}")).collect();
    c.too_large(names, &items65.join(","));
    c.refuse_all(
        names,
        &[
            "", ",", "a,", ",a", "a,,b", "b,a", "a,a", "a, b", "a ,b", "A", "a,B", "a,b,a", "a;b",
            "a\tb",
        ],
    );
    let uints = Type::List(Scalar::Uint);
    // Sorted by the bytes of the text: "10" comes before "9".
    c.accept_all(uints, &["1", "1,2,3", "10,9", "1,10,2", "0,1"]);
    c.refuse_all(uints, &["9,10", "1,1", "01,2", "1,2,", "2,1", "a"]);
    c.accept(
        Type::List(Scalar::Registry),
        "docker.io,registry.example.com:5000",
    );
    c.refuse(
        Type::List(Scalar::Registry),
        "registry.example.com:5000,docker.io",
    );
    // "No spaces": a list value has no space anywhere (stricter reading), so a key, which has a
    // space in it, cannot be listed, and a text item must have none either.
    c.accept_all(Type::List(Scalar::Text), &["abc", "abc,abd", "a!,b~"]);
    c.refuse_all(
        Type::List(Scalar::Text),
        &["a b", "a b,c", "a, b", "a ,b", "b,a", "a,a"],
    );
    c.refuse(Type::List(Scalar::Pubkey), HARDWARE_KEY);
    c.refuse(Type::List(Scalar::Pubkey), SOFTWARE_KEY);
    c.refuse(
        Type::List(Scalar::Pubkey),
        &format!("{SOFTWARE_KEY},{SOFTWARE_KEY}"),
    );
    c.accept(Type::Star(Scalar::Pubkey), "*");
    c.refuse(Type::Star(Scalar::Pubkey), SOFTWARE_KEY);

    // star(T): '*', or a list(T)
    let star = Type::Star(Scalar::Name);
    c.accept_all(star, &["*", "a", "a,b"]);
    c.refuse_all(
        star,
        &["**", "*,a", "a,*", "* ", " *", "", "A,b", "b,a", "a,a"],
    );
    c.accept_all(Type::Star(Scalar::Uint), &["*", "3", "10,9"]);

    // Every type: 1024 characters pass the value limit and then meet the rule of the type. 1025
    // characters are over the limit of C1 3.6 and are `too_large`.
    for scalar in Scalar::ALL {
        for ty in [Type::Scalar(scalar), Type::List(scalar), Type::Star(scalar)] {
            c.refuse(ty, &"a".repeat(1024));
            c.too_large(ty, &"a".repeat(1025));
            c.too_large(ty, &"0".repeat(5000));
        }
    }

    // The typed values that the accessors give.
    let typed = |ty: Type, text: &str| ty.parse(text).ok();
    let mut check = |name: &str, ok: bool| {
        c.checked += 1;
        if !ok {
            c.failures.push(format!("typed value: {name}"));
        }
    };
    check(
        "uint max",
        typed(Type::UINT, "4294967295").and_then(|v| v.as_uint()) == Some(u32::MAX),
    );
    check(
        "time",
        typed(Type::TIME, "99999999999").and_then(|v| v.as_time()) == Some(99_999_999_999),
    );
    check(
        "port",
        typed(Type::PORT, "65535").and_then(|v| v.as_port()) == Some(65535),
    );
    check(
        "bool",
        typed(Type::BOOL, "yes").and_then(|v| v.as_bool()) == Some(true),
    );
    check(
        "bool no",
        typed(Type::BOOL, "no").and_then(|v| v.as_bool()) == Some(false),
    );
    check(
        "name",
        typed(Type::NAME, "web-1").as_ref().and_then(Value::as_str) == Some("web-1"),
    );
    check(
        "version",
        typed(Type::VERSION, "0.1.0").and_then(|v| v.as_version()) == Some((0, 1, 0)),
    );
    check(
        "digest",
        typed(Type::DIGEST, &format!("sha256:{}", "ab".repeat(32)))
            .and_then(|v| v.as_digest().copied())
            == Some([0xab; 32]),
    );
    check(
        "image",
        typed(Type::IMAGE, &format!("registry.example.com/shop{at}")).and_then(|v| {
            v.as_image().map(|i| {
                (
                    i.registry.clone(),
                    i.path.clone(),
                    i.digest.first().copied(),
                )
            })
        }) == Some((
            "registry.example.com".to_owned(),
            "shop".to_owned(),
            Some(0x3f),
        )),
    );
    check(
        "health",
        typed(Type::HEALTH, "http:/healthz")
            .as_ref()
            .and_then(Value::as_health)
            == Some(&Health::Http("/healthz".to_owned())),
    );
    check(
        "health tcp",
        typed(Type::HEALTH, "tcp")
            .as_ref()
            .and_then(Value::as_health)
            == Some(&Health::Tcp),
    );
    check(
        "list",
        typed(names, "a,b")
            .as_ref()
            .and_then(Value::as_list)
            .map(<[Value]>::len)
            == Some(2),
    );
    check("star", typed(star, "*").is_some_and(|v| v.is_all()));
    check(
        "pubkey",
        typed(Type::PUBKEY, HARDWARE_KEY)
            .as_ref()
            .and_then(Value::as_pubkey)
            .and_then(|k| k.application())
            == Some("ssh:"),
    );

    assert!(
        c.failures.is_empty(),
        "{} of {} cases failed:\n{}",
        c.failures.len(),
        c.checked,
        c.failures.join("\n")
    );
    assert!(c.checked > 600, "only {} cases ran", c.checked);
}
