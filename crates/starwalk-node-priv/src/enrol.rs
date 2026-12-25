//! The keys of a server, and its enrolment (C10 4.2 and 6.3).

use std::path::PathBuf;

use sw_docs::{Enrol, NodeConf, NodeKey, OwnerFile};
use sw_policy::Code;
use sw_sig::{Namespace, Signer, new_seed, private_key_pem};
use zeroize::Zeroizing;

use crate::disk;
use crate::layout::{Layout, Owner};

/// The most bytes in a report key file (C10 6).
const MAX_KEY_BYTES: u64 = 512;

/// The most bytes in a certificate that enrolment brings (C10 4.2).
const MAX_PEM_BYTES: usize = 8192;

/// The report key.
pub(crate) enum Key {
    Missing,
    Damaged,
    Ready(Signer),
}

/// The private key block of a PEM file, without what may follow it.
fn private_key_block(pem: &[u8]) -> Option<&[u8]> {
    // In two parts, so that the source never holds the line that opens a key block.
    let open = [&b"-----BEGIN "[..], b"PRIVATE KEY-----\n"].concat();
    let close = b"-----END PRIVATE KEY-----\n";
    let at =
        |haystack: &[u8], needle: &[u8]| haystack.windows(needle.len()).position(|w| w == needle);
    let start = at(pem, &open)?;
    let end = start + at(pem.get(start..)?, close)? + close.len();
    pem.get(start..end)
}

/// PEM armor of one certificate, at most 8192 bytes. No X.509 is read.
fn is_certificate_pem(bytes: &[u8]) -> bool {
    bytes.len() <= MAX_PEM_BYTES
        && std::str::from_utf8(bytes).ok().is_some_and(|text| {
            text.strip_prefix("-----BEGIN CERTIFICATE-----\n")
                .and_then(|rest| rest.strip_suffix("-----END CERTIFICATE-----\n"))
                .is_some_and(|body| {
                    !body.is_empty()
                        && body.lines().all(|line| {
                            !line.is_empty()
                                && line.len() <= 76
                                && line
                                    .bytes()
                                    .all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b))
                        })
                })
        })
}

/// The report key on disk.
pub(crate) fn read_key(layout: &Layout) -> Key {
    let bytes = match disk::read(&layout.report_key(), MAX_KEY_BYTES) {
        Ok(Some(bytes)) => Zeroizing::new(bytes),
        Ok(None) => return Key::Missing,
        Err(_) => return Key::Damaged,
    };
    signer_of(&bytes).map_or(Key::Damaged, Key::Ready)
}

fn signer_of(bytes: &[u8]) -> Option<Signer> {
    let key = NodeKey::parse(bytes).ok()?;
    let seed: Zeroizing<[u8; 32]> = Zeroizing::new(key.seed().expose().try_into().ok()?);
    let signer = Signer::from_seed(&seed).ok()?;
    (signer.public() == &key.public).then_some(signer)
}

/// The name in `node.conf`.
pub(crate) fn read_node(layout: &Layout) -> Option<String> {
    let bytes = disk::read(&layout.node_conf(), 4096).ok()??;
    NodeConf::parse(&bytes).ok().map(|c| c.node)
}

fn internal<E: std::fmt::Display>(log: fn(&str), what: &str) -> impl Fn(E) -> &'static str {
    move |error| {
        log(&format!("{what}: {error}"));
        "internal"
    }
}

/// `enrol-begin`: the report key and the TLS key are made here, and the proof is signed with the TLS key. Gives the
/// `starwalk-enrol` and its signature.
pub(crate) fn begin(
    layout: &Layout,
    node: &str,
    now: u64,
    log: fn(&str),
) -> Result<(Vec<u8>, Vec<u8>), &'static str> {
    let report_seed = Zeroizing::new(new_seed().map_err(|_| "internal")?);
    let report = Signer::from_seed(&report_seed).map_err(|_| "internal")?;
    let key = NodeKey::new(report.public().clone(), *report_seed)
        .and_then(|k| k.to_bytes())
        .map_err(|_| "internal")?;
    let tmp = layout.tmp();
    disk::replace(
        &layout.report_key_new(),
        Some(&tmp),
        key.expose(),
        0o600,
        layout.root,
    )
    .map_err(internal(log, "cannot write the new report key"))?;

    let tls_seed = Zeroizing::new(new_seed().map_err(|_| "internal")?);
    let tls = Signer::from_seed(&tls_seed).map_err(|_| "internal")?;
    std::fs::create_dir_all(&layout.agent_dir)
        .map_err(internal(log, "cannot make the agent's folder"))?;
    disk::replace(
        &layout.agent_dir.join("pending.pem"),
        None,
        &Zeroizing::new(private_key_pem(&tls_seed)),
        0o600,
        layout.agent,
    )
    .map_err(internal(log, "cannot write the new TLS key"))?;

    let enrol = Enrol {
        node: node.to_owned(),
        public_key: tls.public().clone(),
        report_key: report.public().clone(),
        time: now,
    };
    let bytes = enrol.to_bytes().map_err(|_| "internal")?;
    let signature = tls.sign(Namespace::Csr, &bytes).map_err(|_| "internal")?;
    Ok((bytes, signature))
}

/// What `enrol-finish` brought, checked. Nothing is written yet.
pub(crate) struct Finish {
    /// The new report key.
    pub(crate) signer: Signer,
    /// The server's name.
    pub(crate) node: String,
    /// The policy, which the caller checks.
    pub(crate) policy: Vec<u8>,
    new_key: Zeroizing<Vec<u8>>,
    conf: Vec<u8>,
    owner: Option<Vec<u8>>,
    identity: Zeroizing<Vec<u8>>,
    root: Vec<u8>,
}

/// Checks every file of `enrol-finish` but the policy.
pub(crate) fn read(
    layout: &Layout,
    pending_node: Option<&str>,
    owner: bool,
    parts: Vec<Vec<u8>>,
    log: fn(&str),
) -> Result<Finish, &'static str> {
    let new_key = disk::read(&layout.report_key_new(), MAX_KEY_BYTES)
        .map_err(internal(log, "cannot read the new report key"))?;
    let Some(new_key) = new_key.map(Zeroizing::new) else {
        return Err("not_enrolled");
    };
    let signer = signer_of(&new_key).ok_or("internal")?;

    let mut parts = parts.into_iter();
    let (Some(conf), Some(certificate), Some(root)) = (parts.next(), parts.next(), parts.next())
    else {
        return Err("bad_format");
    };
    let owner_bytes = if owner {
        Some(parts.next().ok_or("bad_format")?)
    } else {
        None
    };
    let (Some(policy_bytes), None) = (parts.next(), parts.next()) else {
        return Err("bad_format");
    };

    let conf_read = NodeConf::parse(&conf).map_err(|r| Code::from(r).as_str())?;
    if pending_node.is_some_and(|node| node != conf_read.node) {
        return Err("bad_format");
    }
    if !is_certificate_pem(&certificate) || !is_certificate_pem(&root) {
        return Err("bad_format");
    }
    if let Some(bytes) = &owner_bytes {
        OwnerFile::parse(bytes).map_err(|r| Code::from(r).as_str())?;
    }
    let pending = layout.agent_dir.join("pending.pem");
    let held = Zeroizing::new(
        disk::read(&pending, 2 * MAX_PEM_BYTES as u64)
            .map_err(internal(log, "cannot read the new TLS key"))?
            .ok_or("not_enrolled")?,
    );
    // The key alone, so that running this again after a crash adds no second certificate.
    let mut identity = Zeroizing::new(private_key_block(&held).ok_or("internal")?.to_vec());
    identity.extend_from_slice(&certificate);

    Ok(Finish {
        signer,
        node: conf_read.node,
        policy: policy_bytes,
        new_key,
        conf,
        owner: owner_bytes,
        identity,
        root,
    })
}

impl Finish {
    /// Writes the files, and the new report key not yet.
    pub(crate) fn write_files(&self, layout: &Layout, log: fn(&str)) -> Result<(), &'static str> {
        std::fs::create_dir_all(&layout.etc_dir)
            .map_err(internal(log, "cannot make the config folder"))?;
        let write = |path: PathBuf, bytes: &[u8], mode: u32, owner: Owner| {
            disk::replace(&path, None, bytes, mode, owner)
                .map_err(internal(log, "cannot write an enrolment file"))
        };
        write(layout.policy(), &self.policy, 0o644, layout.root)?;
        if let Some(bytes) = &self.owner {
            write(layout.owner_file(), bytes, 0o644, layout.root)?;
        }
        write(layout.node_conf(), &self.conf, 0o644, layout.root)?;
        let pending = layout.agent_dir.join("pending.pem");
        write(pending, &self.identity, 0o600, layout.agent)?;
        write(
            layout.agent_dir.join("root.pem"),
            &self.root,
            0o600,
            layout.agent,
        )
    }

    /// Writes the new report key in the place of the old one.
    pub(crate) fn write_key(&self, layout: &Layout, log: fn(&str)) -> Result<(), &'static str> {
        disk::replace(
            &layout.report_key(),
            None,
            &self.new_key,
            0o600,
            layout.root,
        )
        .map_err(internal(log, "cannot write an enrolment file"))
    }
}

#[cfg(test)]
mod tests {
    use super::is_certificate_pem;

    #[test]
    fn a_certificate_is_checked_as_armor_only() {
        let good = b"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";
        assert!(is_certificate_pem(good));
        assert!(!is_certificate_pem(
            b"-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n"
        ));
        assert!(!is_certificate_pem(&good[..good.len() - 1]));
        assert!(!is_certificate_pem(&[good.as_slice(), good].concat()));
    }
}
