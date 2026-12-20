//! `package` (contract C7 14): a made package, with real certificates, is read by OpenSSL and, on macOS, imported
//! with `security import`, and a wrong passphrase fails in both. The macOS part changes the machine's keychain
//! tools only through a throwaway keychain file, and it runs only when `SW_TEST_KEYCHAIN=1` is set. Where
//! `openssl` is not installed the OpenSSL part is skipped, and says so.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::print_stderr)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
};
use sw_pkcs12::{Material, read, write};

const PASSPHRASE: &str = "tulip-anchor-river-mosaic-pine";
const NAME: &str = "StarWalk example-org admin-ops";

struct Made {
    key: Vec<u8>,
    leaf: Vec<u8>,
    root: Vec<u8>,
}

/// A P-256 root and a person certificate under it, as the issuer will make them.
fn certificates() -> Made {
    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.distinguished_name
        .push(DnType::CommonName, "example-org access CA");
    ca.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let root = ca.self_signed(&ca_key).unwrap();
    let issuer = Issuer::from_params(&ca, &ca_key);

    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let mut person = CertificateParams::new(vec!["admin-ops.invalid".to_string()]).unwrap();
    person
        .distinguished_name
        .push(DnType::CommonName, "admin-ops");
    person.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    person.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    let leaf = person.signed_by(&key, &issuer).unwrap();
    Made {
        key: key.serialize_der(),
        leaf: leaf.der().to_vec(),
        root: root.der().to_vec(),
    }
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("sw-pkcs12-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn run(program: &str, args: &[&str]) -> Option<Output> {
    Command::new(program).args(args).output().ok()
}

fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// OpenSSL reads the package with the right passphrase and refuses the wrong one. The passphrase goes in a
/// file, as the product's own tools do.
fn with_openssl(file: &Path, dir: &Path) {
    if run("openssl", &["version"]).is_none() {
        eprintln!("package: no openssl on this machine, so the OpenSSL part is skipped");
        return;
    }
    let good = dir.join("good.pass");
    let bad = dir.join("bad.pass");
    std::fs::write(&good, PASSPHRASE).unwrap();
    std::fs::write(&bad, "tulip-anchor-river-mosaic-pinf").unwrap();
    let file_s = file.to_str().unwrap();
    let args = |pass: &Path| {
        vec![
            "pkcs12".to_string(),
            "-info".to_string(),
            "-noout".to_string(),
            "-in".to_string(),
            file_s.to_string(),
            "-passin".to_string(),
            format!("file:{}", pass.display()),
        ]
    };
    let call = |pass: &Path| {
        let a = args(pass);
        let refs: Vec<&str> = a.iter().map(String::as_str).collect();
        run("openssl", &refs).unwrap()
    };
    let ok = call(&good);
    assert!(
        ok.status.success(),
        "openssl refused the package: {}",
        text(&ok)
    );
    let said = text(&ok);
    assert!(
        said.contains("100000"),
        "the iteration count is not in: {said}"
    );
    let refused = call(&bad);
    assert!(!refused.status.success(), "openssl took a wrong passphrase");
}

/// macOS imports the package into a throwaway keychain and lists one identity, and refuses a wrong passphrase.
fn with_security(file: &Path, dir: &Path) {
    if std::env::var("SW_TEST_KEYCHAIN").as_deref() != Ok("1") || !cfg!(target_os = "macos") {
        return;
    }
    let keychain = dir.join("t.keychain-db");
    let keychain_s = keychain.to_str().unwrap();
    let file_s = file.to_str().unwrap();
    let sec = |args: &[&str]| run("security", args).expect("the security tool runs");
    assert!(
        sec(&["create-keychain", "-p", "test", keychain_s])
            .status
            .success()
    );
    assert!(
        sec(&["unlock-keychain", "-p", "test", keychain_s])
            .status
            .success()
    );
    let wrong = sec(&[
        "import",
        file_s,
        "-k",
        keychain_s,
        "-f",
        "pkcs12",
        "-P",
        "tulip-anchor-river-mosaic-pinf",
    ]);
    assert!(!wrong.status.success(), "macOS took a wrong passphrase");
    let right = sec(&[
        "import", file_s, "-k", keychain_s, "-f", "pkcs12", "-P", PASSPHRASE,
    ]);
    assert!(
        right.status.success(),
        "macOS refused the package: {}",
        text(&right)
    );
    let found = sec(&["find-identity", keychain_s]);
    let said = text(&found);
    assert!(said.contains("1 identities found"), "no identity: {said}");
    assert!(sec(&["delete-keychain", keychain_s]).status.success());
}

#[test]
fn package() {
    let made = certificates();
    let material = Material {
        key_pkcs8: &made.key,
        leaf_cert: &made.leaf,
        ca_cert: &made.root,
        friendly_name: NAME,
    };
    let bytes = write(PASSPHRASE, &material).unwrap();
    assert!(
        bytes.len() < 4096,
        "a package is a few kilobytes: {}",
        bytes.len()
    );

    // Our own reader gives back what went in.
    let opened = read(&bytes, PASSPHRASE).unwrap();
    assert_eq!(opened.key_pkcs8.as_slice(), made.key.as_slice());
    assert_eq!(opened.leaf_cert, made.leaf);
    assert_eq!(opened.ca_certs, vec![made.root.clone()]);
    assert_eq!(opened.friendly_name.as_deref(), Some(NAME));
    assert!(read(&bytes, "tulip-anchor-river-mosaic-pinf").is_err());

    // Other readers.
    let dir = scratch("package");
    let file = dir.join("starwalk-access-admin-ops.p12");
    std::fs::write(&file, &bytes).unwrap();
    with_openssl(&file, &dir);
    with_security(&file, &dir);
    std::fs::remove_dir_all(&dir).unwrap();
}
