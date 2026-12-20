//! The reader, which `sw` runs on every sign in. It takes bytes it does not trust: the size,
//! the iteration counts, the number of parts and the algorithms are all checked before any
//! work is done on them, the MAC is checked before anything is decrypted, and every failure
//! is a value.

use zeroize::Zeroizing;

use crate::der::{self, Reader};
use crate::{Error, kdf, legacy, oid};

/// A real package is under 3 KiB.
pub const MAX_FILE: usize = 64 * 1024;
/// The profile uses 100000. Above this the reader refuses before it hashes anything.
pub const MAX_ITERATIONS: u32 = 1_000_000;
const MIN_SALT: usize = 8;
const MAX_SALT: usize = 64;
const MAX_CONTENTS: usize = 4;
const MAX_BAGS: usize = 8;
const MAX_DECRYPTS: usize = 4;
const MAX_ATTRIBUTES: usize = 8;
const MAX_NAME_UNITS: usize = 128;
const MAX_KEY_ID: usize = 64;

/// What `sw` needs for a mutual TLS connection.
pub struct Opened {
    /// PKCS#8 `PrivateKeyInfo`. Wiped when dropped.
    pub key_pkcs8: Zeroizing<Vec<u8>>,
    /// The certificate whose localKeyID matches the key.
    pub leaf_cert: Vec<u8>,
    /// The other certificates: the access CA root.
    pub ca_certs: Vec<Vec<u8>>,
    pub friendly_name: Option<String>,
}

impl core::fmt::Debug for Opened {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Opened")
            .field(
                "key_pkcs8",
                &format_args!("<{} bytes, hidden>", self.key_pkcs8.len()),
            )
            .field(
                "leaf_cert",
                &format_args!("<{} bytes>", self.leaf_cert.len()),
            )
            .field("ca_certs", &self.ca_certs.len())
            .field("friendly_name", &self.friendly_name)
            .finish()
    }
}

pub fn read(file: &[u8], passphrase: &str) -> Result<Opened, Error> {
    let pw = crate::bmp_password(passphrase)?;
    read_with(file, &pw)
}

/// `pw` is the passphrase already in its BMPString form (see `bmp_password`).
pub fn read_with(file: &[u8], pw: &[u8]) -> Result<Opened, Error> {
    if file.len() > MAX_FILE {
        return Err(Error::TooLarge);
    }
    let mut top = Reader::new(file);
    let pfx = top.expect(der::SEQUENCE)?;
    top.finish()?;
    let mut pfx = Reader::new(pfx);
    if pfx.expect(der::INTEGER)? != [3] {
        return Err(Error::Unsupported("PFX version"));
    }
    let auth_ci = pfx.expect(der::SEQUENCE)?;
    // A package without a MAC is refused: nothing would vouch for the rest.
    let mac_data = pfx.expect(der::SEQUENCE)?;
    pfx.finish()?;

    let mut ci = Reader::new(auth_ci);
    if ci.expect(der::OID)? != oid::DATA {
        return Err(Error::Unsupported("authSafe content type"));
    }
    let mut wrap = Reader::new(ci.expect(der::EXPLICIT_0)?);
    ci.finish()?;
    let auth_safe = wrap.expect(der::OCTET_STRING)?;
    wrap.finish()?;

    verify_mac(pw, mac_data, auth_safe)?;

    let mut outer = Reader::new(auth_safe);
    let mut contents = Reader::new(outer.expect(der::SEQUENCE)?);
    outer.finish()?;
    let mut acc = Acc::default();
    let mut count = 0;
    while !contents.is_empty() {
        count += 1;
        if count > MAX_CONTENTS {
            return Err(Error::Layout("too many contents"));
        }
        let mut ci = Reader::new(contents.expect(der::SEQUENCE)?);
        let kind = ci.expect(der::OID)?;
        let mut body = Reader::new(ci.expect(der::EXPLICIT_0)?);
        ci.finish()?;
        if kind == oid::DATA {
            let plain = body.expect(der::OCTET_STRING)?;
            body.finish()?;
            safe_contents(pw, plain, &mut acc)?;
        } else if kind == oid::ENCRYPTED_DATA {
            let plain = encrypted_data(pw, body, &mut acc)?;
            safe_contents(pw, &plain, &mut acc)?;
        } else {
            return Err(Error::Unsupported("content type"));
        }
    }
    acc.finish()
}

fn verify_mac(pw: &[u8], mac_data: &[u8], auth_safe: &[u8]) -> Result<(), Error> {
    let mut r = Reader::new(mac_data);
    let mut digest_info = Reader::new(r.expect(der::SEQUENCE)?);
    let mut alg = Reader::new(digest_info.expect(der::SEQUENCE)?);
    if alg.expect(der::OID)? != oid::SHA1 {
        return Err(Error::Unsupported("MAC algorithm"));
    }
    if !alg.is_empty() && !alg.expect(der::NULL)?.is_empty() {
        return Err(Error::Der("MAC algorithm parameters"));
    }
    alg.finish()?;
    let tag = digest_info.expect(der::OCTET_STRING)?;
    digest_info.finish()?;
    if tag.len() != legacy::SHA1_LEN {
        return Err(Error::Der("MAC length"));
    }
    let salt = salt(r.expect(der::OCTET_STRING)?)?;
    // The iteration count is required: the DER default of 1 is refused by its absence.
    let iterations = iterations(r.expect(der::INTEGER)?)?;
    r.finish()?;
    let mut key = Zeroizing::new([0u8; legacy::SHA1_LEN]);
    kdf::derive(kdf::ID_MAC, pw, salt, iterations, key.as_mut_slice())?;
    legacy::hmac_sha1_verify(key.as_slice(), auth_safe, tag)
}

fn salt(bytes: &[u8]) -> Result<&[u8], Error> {
    if (MIN_SALT..=MAX_SALT).contains(&bytes.len()) {
        Ok(bytes)
    } else {
        Err(Error::Der("salt length"))
    }
}

fn iterations(content: &[u8]) -> Result<u32, Error> {
    match der::uint(content)? {
        n @ 1..=MAX_ITERATIONS => Ok(n),
        _ => Err(Error::Iterations),
    }
}

struct Pbe<'a> {
    salt: &'a [u8],
    iterations: u32,
}

/// The AlgorithmIdentifier of a key or certificate encryption. The identifier is checked
/// before its parameters are read, because other algorithms have other parameters.
fn read_pbe(alg: &[u8]) -> Result<Pbe<'_>, Error> {
    let mut r = Reader::new(alg);
    if r.expect(der::OID)? != oid::PBE_SHA1_3DES {
        return Err(Error::Unsupported("encryption algorithm"));
    }
    let mut params = Reader::new(r.expect(der::SEQUENCE)?);
    r.finish()?;
    let salt = salt(params.expect(der::OCTET_STRING)?)?;
    let iterations = iterations(params.expect(der::INTEGER)?)?;
    params.finish()?;
    Ok(Pbe { salt, iterations })
}

fn pbe_decrypt(
    pw: &[u8],
    pbe: &Pbe<'_>,
    ciphertext: &[u8],
    acc: &mut Acc,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    acc.decrypts += 1;
    if acc.decrypts > MAX_DECRYPTS {
        return Err(Error::Layout("too many encrypted parts"));
    }
    let mut key = Zeroizing::new([0u8; legacy::DES3_KEY_LEN]);
    let mut iv = Zeroizing::new([0u8; legacy::DES3_IV_LEN]);
    kdf::derive(
        kdf::ID_KEY,
        pw,
        pbe.salt,
        pbe.iterations,
        key.as_mut_slice(),
    )?;
    kdf::derive(kdf::ID_IV, pw, pbe.salt, pbe.iterations, iv.as_mut_slice())?;
    legacy::des3_cbc_decrypt(key.as_slice(), iv.as_slice(), ciphertext)
}

fn encrypted_data(pw: &[u8], body: Reader<'_>, acc: &mut Acc) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut body = body;
    let mut data = Reader::new(body.expect(der::SEQUENCE)?);
    body.finish()?;
    if data.expect(der::INTEGER)? != [0] {
        return Err(Error::Unsupported("EncryptedData version"));
    }
    let mut eci = Reader::new(data.expect(der::SEQUENCE)?);
    data.finish()?;
    if eci.expect(der::OID)? != oid::DATA {
        return Err(Error::Unsupported("encrypted content type"));
    }
    let alg = eci.expect(der::SEQUENCE)?;
    let ciphertext = eci.expect(der::IMPLICIT_0)?;
    eci.finish()?;
    let pbe = read_pbe(alg)?;
    pbe_decrypt(pw, &pbe, ciphertext, acc)
}

#[derive(Default)]
struct Attrs {
    name: Option<String>,
    key_id: Option<Vec<u8>>,
}

struct Cert {
    der: Vec<u8>,
    key_id: Option<Vec<u8>>,
}

#[derive(Default)]
struct Acc {
    decrypts: usize,
    bags: usize,
    key: Option<(Zeroizing<Vec<u8>>, Attrs)>,
    certs: Vec<Cert>,
}

impl Acc {
    fn finish(self) -> Result<Opened, Error> {
        let (key_pkcs8, key_attrs) = self.key.ok_or(Error::Layout("no private key"))?;
        let key_id = key_attrs
            .key_id
            .ok_or(Error::Layout("the key has no localKeyID"))?;
        let mut leaf_cert = None;
        let mut ca_certs = Vec::new();
        for cert in self.certs {
            if leaf_cert.is_none() && cert.key_id.as_ref() == Some(&key_id) {
                leaf_cert = Some(cert.der);
            } else {
                ca_certs.push(cert.der);
            }
        }
        let leaf_cert = leaf_cert.ok_or(Error::Layout("no certificate matches the key"))?;
        if ca_certs.is_empty() {
            return Err(Error::Layout("no CA certificate"));
        }
        Ok(Opened {
            key_pkcs8,
            leaf_cert,
            ca_certs,
            friendly_name: key_attrs.name,
        })
    }
}

fn safe_contents(pw: &[u8], plain: &[u8], acc: &mut Acc) -> Result<(), Error> {
    let mut outer = Reader::new(plain);
    let mut bags = Reader::new(outer.expect(der::SEQUENCE)?);
    outer.finish()?;
    while !bags.is_empty() {
        acc.bags += 1;
        if acc.bags > MAX_BAGS {
            return Err(Error::Layout("too many bags"));
        }
        let mut bag = Reader::new(bags.expect(der::SEQUENCE)?);
        let id = bag.expect(der::OID)?;
        let mut wrap = Reader::new(bag.expect(der::EXPLICIT_0)?);
        let value = wrap.expect(der::SEQUENCE)?;
        wrap.finish()?;
        let attrs = if bag.is_empty() {
            Attrs::default()
        } else {
            attributes(bag.expect(der::SET)?)?
        };
        bag.finish()?;
        if id == oid::SHROUDED_KEY_BAG {
            if acc.key.is_some() {
                return Err(Error::Layout("more than one private key"));
            }
            let mut r = Reader::new(value);
            let alg = r.expect(der::SEQUENCE)?;
            let ciphertext = r.expect(der::OCTET_STRING)?;
            r.finish()?;
            let pkcs8 = pbe_decrypt(pw, &read_pbe(alg)?, ciphertext, acc)?;
            let mut check = Reader::new(&pkcs8);
            check.expect(der::SEQUENCE)?;
            check.finish()?;
            acc.key = Some((pkcs8, attrs));
        } else if id == oid::CERT_BAG {
            let mut r = Reader::new(value);
            if r.expect(der::OID)? != oid::X509_CERT {
                return Err(Error::Unsupported("certificate type"));
            }
            let mut inner = Reader::new(r.expect(der::EXPLICIT_0)?);
            r.finish()?;
            let cert = inner.expect(der::OCTET_STRING)?;
            inner.finish()?;
            let mut check = Reader::new(cert);
            check.expect(der::SEQUENCE)?;
            check.finish()?;
            acc.certs.push(Cert {
                der: cert.to_vec(),
                key_id: attrs.key_id,
            });
        } else {
            return Err(Error::Unsupported("bag type"));
        }
    }
    Ok(())
}

fn attributes(set: &[u8]) -> Result<Attrs, Error> {
    let mut out = Attrs::default();
    let mut r = Reader::new(set);
    let mut count = 0;
    while !r.is_empty() {
        count += 1;
        if count > MAX_ATTRIBUTES {
            return Err(Error::Layout("too many attributes"));
        }
        let mut attr = Reader::new(r.expect(der::SEQUENCE)?);
        let kind = attr.expect(der::OID)?;
        let mut values = Reader::new(attr.expect(der::SET)?);
        attr.finish()?;
        if kind == oid::FRIENDLY_NAME {
            let value = values.expect(der::BMP_STRING)?;
            values.finish()?;
            if out.name.replace(bmp_to_string(value)?).is_some() {
                return Err(Error::Layout("duplicate friendlyName"));
            }
        } else if kind == oid::LOCAL_KEY_ID {
            let value = values.expect(der::OCTET_STRING)?;
            values.finish()?;
            if value.len() > MAX_KEY_ID || out.key_id.replace(value.to_vec()).is_some() {
                return Err(Error::Layout("localKeyID"));
            }
        }
        // Any other attribute (a Windows provider name, for one) is well formed and ignored.
    }
    Ok(out)
}

fn bmp_to_string(bytes: &[u8]) -> Result<String, Error> {
    let (pairs, rest) = bytes.as_chunks::<2>();
    if !rest.is_empty() || pairs.len() > MAX_NAME_UNITS {
        return Err(Error::Layout("friendlyName"));
    }
    char::decode_utf16(pairs.iter().map(|p| u16::from_be_bytes(*p)))
        .map(|c| {
            c.ok()
                .filter(|c| !c.is_control())
                .ok_or(Error::Layout("friendlyName"))
        })
        .collect()
}
