//! The writer. One key bag, the person's certificate and the access CA root, all tied
//! together by a friendlyName and a localKeyID, and a SHA-1 MAC over the lot.

use zeroize::Zeroizing;

use crate::{Error, der, kdf, legacy, oid};

/// The profile of C7 section 5.
pub const ITERATIONS: u32 = 100_000;
const SALT_LEN: usize = 16;

#[derive(Debug, Clone, Copy)]
pub struct Params {
    pub iterations: u32,
    pub salt_len: usize,
}

impl Default for Params {
    fn default() -> Self {
        Self {
            iterations: ITERATIONS,
            salt_len: SALT_LEN,
        }
    }
}

/// What goes into the package. All of it is DER.
#[derive(Debug, Clone, Copy)]
pub struct Material<'a> {
    /// PKCS#8 `PrivateKeyInfo`. Secret: the caller wipes its own copy.
    pub key_pkcs8: &'a [u8],
    pub leaf_cert: &'a [u8],
    pub ca_cert: &'a [u8],
    pub friendly_name: &'a str,
}

pub fn write(passphrase: &str, material: &Material<'_>) -> Result<Vec<u8>, Error> {
    let pw = crate::bmp_password(passphrase)?;
    write_with(&pw, material, Params::default())
}

/// `pw` is the passphrase already in its BMPString form (see `bmp_password`). Taking it
/// encoded lets the tests write the wrong encodings on purpose.
pub fn write_with(pw: &[u8], m: &Material<'_>, p: Params) -> Result<Vec<u8>, Error> {
    let (certs, keys) = contents(pw, m, p)?;
    assemble(pw, &certs, &keys, p)
}

/// The two SafeContents of a package, before they are wrapped: the certificates (to be
/// encrypted as a whole) and the shrouded key bag (already encrypted on its own).
pub fn contents(pw: &[u8], m: &Material<'_>, p: Params) -> Result<(Vec<u8>, Vec<u8>), Error> {
    // The localKeyID is the SHA-1 of the certificate, as OpenSSL makes it.
    let key_id = legacy::sha1(m.leaf_cert);
    let attrs = attributes(m.friendly_name, key_id.as_ref());
    let leaf_bag = safe_bag(oid::CERT_BAG, &cert_bag(m.leaf_cert), Some(&attrs));
    let ca_bag = safe_bag(oid::CERT_BAG, &cert_bag(m.ca_cert), None);
    let certs = der::seq(&[&leaf_bag, &ca_bag]);

    let (alg, ciphertext) = pbe_encrypt(pw, m.key_pkcs8, p)?;
    let shrouded = der::seq(&[&alg, &der::octets(&ciphertext)]);
    let key_bag = safe_bag(oid::SHROUDED_KEY_BAG, &shrouded, Some(&attrs));
    Ok((certs, der::seq(&[&key_bag])))
}

/// Encrypts `certs` into an EncryptedData, wraps `keys` as a plain data content, and adds the
/// MAC over both. Public so that the mutation tests can feed it changed contents.
pub fn assemble(pw: &[u8], certs: &[u8], keys: &[u8], p: Params) -> Result<Vec<u8>, Error> {
    let (alg, ciphertext) = pbe_encrypt(pw, certs, p)?;
    let enc_eci = der::seq(&[
        &der::oid(oid::DATA),
        &alg,
        &der::tlv(der::IMPLICIT_0, &ciphertext),
    ]);
    let enc_data = der::seq(&[&der::integer(0), &enc_eci]);
    let content_1 = der::seq(&[&der::oid(oid::ENCRYPTED_DATA), &der::explicit0(&enc_data)]);
    let content_2 = data_content(keys);
    let auth_safe = der::seq(&[&content_1, &content_2]);
    finish(pw, &auth_safe, p)
}

/// The PFX around an AuthenticatedSafe: the MAC over it, with its own salt.
fn finish(pw: &[u8], auth_safe: &[u8], p: Params) -> Result<Vec<u8>, Error> {
    let mac_salt = random(p.salt_len)?;
    let mut mac_key = Zeroizing::new([0u8; legacy::SHA1_LEN]);
    kdf::derive(
        kdf::ID_MAC,
        pw,
        &mac_salt,
        p.iterations,
        mac_key.as_mut_slice(),
    )?;
    let tag = legacy::hmac_sha1(mac_key.as_slice(), auth_safe);
    let sha1_alg = der::seq(&[&der::oid(oid::SHA1), &der::tlv(der::NULL, &[])]);
    let digest_info = der::seq(&[&sha1_alg, &der::octets(tag.as_ref())]);
    let mac_data = der::seq(&[
        &digest_info,
        &der::octets(&mac_salt),
        &der::integer(p.iterations),
    ]);

    Ok(der::seq(&[
        &der::integer(3),
        &data_content(auth_safe),
        &mac_data,
    ]))
}

/// Wraps any list of ContentInfos in a PFX with a right MAC, so that a test or the fuzz target can
/// give the reader a file that is authentic and still has the wrong shape. Not for the product.
#[doc(hidden)]
pub fn assemble_raw(pw: &[u8], content_infos: &[Vec<u8>], p: Params) -> Result<Vec<u8>, Error> {
    let auth_safe = der::tlv(der::SEQUENCE, &content_infos.concat());
    finish(pw, &auth_safe, p)
}

/// A ContentInfo of type data: `[0] EXPLICIT OCTET STRING`.
fn data_content(inner: &[u8]) -> Vec<u8> {
    der::seq(&[&der::oid(oid::DATA), &der::explicit0(&der::octets(inner))])
}

fn cert_bag(cert: &[u8]) -> Vec<u8> {
    der::seq(&[
        &der::oid(oid::X509_CERT),
        &der::explicit0(&der::octets(cert)),
    ])
}

fn safe_bag(bag_id: &[u8], value: &[u8], attrs: Option<&[u8]>) -> Vec<u8> {
    let (id, value) = (der::oid(bag_id), der::explicit0(value));
    match attrs {
        Some(attrs) => der::seq(&[&id, &value, attrs]),
        None => der::seq(&[&id, &value]),
    }
}

fn attributes(name: &str, key_id: &[u8]) -> Vec<u8> {
    let friendly = der::seq(&[
        &der::oid(oid::FRIENDLY_NAME),
        &der::set_of(vec![der::bmp_string(name)]),
    ]);
    let local = der::seq(&[
        &der::oid(oid::LOCAL_KEY_ID),
        &der::set_of(vec![der::octets(key_id)]),
    ]);
    der::set_of(vec![friendly, local])
}

/// Returns the AlgorithmIdentifier (with its salt and iterations) and the ciphertext.
fn pbe_encrypt(pw: &[u8], plaintext: &[u8], p: Params) -> Result<(Vec<u8>, Vec<u8>), Error> {
    let salt = random(p.salt_len)?;
    let mut key = Zeroizing::new([0u8; legacy::DES3_KEY_LEN]);
    let mut iv = Zeroizing::new([0u8; legacy::DES3_IV_LEN]);
    kdf::derive(kdf::ID_KEY, pw, &salt, p.iterations, key.as_mut_slice())?;
    kdf::derive(kdf::ID_IV, pw, &salt, p.iterations, iv.as_mut_slice())?;
    let ciphertext = legacy::des3_cbc_encrypt(key.as_slice(), iv.as_slice(), plaintext)?;
    let params = der::seq(&[&der::octets(&salt), &der::integer(p.iterations)]);
    Ok((
        der::seq(&[&der::oid(oid::PBE_SHA1_3DES), &params]),
        ciphertext,
    ))
}

fn random(len: usize) -> Result<Vec<u8>, Error> {
    let mut out = vec![0u8; len];
    aws_lc_rs::rand::fill(&mut out).map_err(|_| Error::Crypto)?;
    Ok(out)
}
