//! Every legacy primitive is named here and nowhere else: SHA-1, HMAC-SHA1 and 3-key
//! Triple DES in CBC mode with PKCS#7 padding. aws-lc-rs marks them `#[deprecated]` on
//! purpose, so this one file allows that warning.
#![allow(deprecated)]

use aws_lc_rs::cipher::{
    DES_EDE3_FOR_LEGACY_USE_ONLY, DecryptionContext, EncryptionContext, PaddedBlockDecryptingKey,
    PaddedBlockEncryptingKey, UnboundCipherKey,
};
use aws_lc_rs::iv::FixedLength;
use aws_lc_rs::{digest, hmac};
use zeroize::Zeroizing;

use crate::Error;

pub(crate) const SHA1_LEN: usize = digest::SHA1_OUTPUT_LEN;
pub(crate) const DES3_KEY_LEN: usize = aws_lc_rs::cipher::DES_EDE3_KEY_LEN;
pub(crate) const DES3_IV_LEN: usize = aws_lc_rs::cipher::DES_CBC_IV_LEN;
pub(crate) const DES3_BLOCK_LEN: usize = 8;

pub(crate) fn sha1(data: &[u8]) -> digest::Digest {
    digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, data)
}

pub(crate) fn hmac_sha1(key: &[u8], data: &[u8]) -> hmac::Tag {
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key);
    hmac::sign(&key, data)
}

/// Constant time comparison inside the library.
pub(crate) fn hmac_sha1_verify(key: &[u8], data: &[u8], tag: &[u8]) -> Result<(), Error> {
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key);
    hmac::verify(&key, data, tag).map_err(|_| Error::Mac)
}

/// Pads and encrypts. The buffer is sized first, so the padding does not move it and no
/// stale copy of the plaintext is left in a freed allocation.
pub(crate) fn des3_cbc_encrypt(key: &[u8], iv: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, Error> {
    let iv: &[u8; DES3_IV_LEN] = iv.try_into().map_err(|_| Error::Crypto)?;
    let key =
        UnboundCipherKey::new(&DES_EDE3_FOR_LEGACY_USE_ONLY, key).map_err(|_| Error::Crypto)?;
    let key = PaddedBlockEncryptingKey::cbc_pkcs7(key).map_err(|_| Error::Crypto)?;
    let mut buf = Zeroizing::new(Vec::with_capacity(plaintext.len() + DES3_BLOCK_LEN));
    buf.extend_from_slice(plaintext);
    let capacity = buf.capacity();
    key.less_safe_encrypt(&mut *buf, EncryptionContext::Iv64(FixedLength::from(iv)))
        .map_err(|_| Error::Crypto)?;
    if buf.capacity() != capacity {
        return Err(Error::Crypto);
    }
    Ok(buf.to_vec())
}

pub(crate) fn des3_cbc_decrypt(
    key: &[u8],
    iv: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let iv: &[u8; DES3_IV_LEN] = iv.try_into().map_err(|_| Error::Crypto)?;
    if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(DES3_BLOCK_LEN) {
        return Err(Error::Der("ciphertext is not whole blocks"));
    }
    let key =
        UnboundCipherKey::new(&DES_EDE3_FOR_LEGACY_USE_ONLY, key).map_err(|_| Error::Crypto)?;
    let key = PaddedBlockDecryptingKey::cbc_pkcs7(key).map_err(|_| Error::Crypto)?;
    let mut buf = Zeroizing::new(ciphertext.to_vec());
    let plain_len = key
        .decrypt(
            buf.as_mut_slice(),
            DecryptionContext::Iv64(FixedLength::from(iv)),
        )
        .map_err(|_| Error::Der("bad padding"))?
        .len();
    buf.truncate(plain_len);
    Ok(buf)
}
