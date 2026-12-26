//! The strict reader of a certificate that this crate made (contract C7 sections 4 and 14, `cert_read`).
//!
//! After the handshake the web process and the agent listener have a client certificate that the verifier
//! library already chained to their CA. They need three things from it: the serial, the common name and the
//! SHA-256 of the whole certificate (C7 7.1). [`read_client`] takes exactly those, in one form, and refuses a
//! certificate with any other shape: not version 3, a serial that is not minimal, a subject that is more than
//! one common name. [`inspect`] is the same reader with the rest of what the issuer needs: the validity, the
//! public key and the extensions.
//!
//! The reader walks the known shape of a certificate, so it has no recursion and takes no more time than the
//! input is long. It never checks a signature: the handshake did.

use aws_lc_rs::digest;

use crate::Error;
use crate::der::{
    BIT_STRING, BOOLEAN, GENERALIZED_TIME, OCTET_STRING, OID, PRINTABLE_STRING, Reader, SEQUENCE,
    SET, UTC_TIME, UTF8_STRING,
};
use crate::serial::Serial;

/// A certificate of this crate is under 1 KiB. Anything over 8 KiB is not one.
const MAX_CERT: usize = 8 * 1024;
const MAX_EXTENSIONS: usize = 16;
const MAX_NAME: usize = 253;
const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];

/// What the web process and the agent listener take from a client certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientCert {
    /// The serial, 16 bytes.
    pub serial: Serial,
    /// The common name: a person's name, or `node-<name>`. Printable ASCII, 1 to 253 characters. Its
    /// grammar is the caller's.
    pub common_name: String,
    /// The SHA-256 of the whole certificate, which Horizon compares with the one it recorded.
    pub digest: [u8; 32],
    /// When it was made, in seconds: its first valid second is five minutes before that.
    pub made: i64,
}

/// One extension of a certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Extension {
    /// The content bytes of the OBJECT IDENTIFIER.
    pub oid: Vec<u8>,
    /// Whether the extension is critical.
    pub critical: bool,
    /// The content of the OCTET STRING that holds the value.
    pub value: Vec<u8>,
}

/// A certificate read in full.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Inspected {
    /// The serial.
    pub serial: Serial,
    /// The common name, which is the whole subject.
    pub subject_cn: String,
    /// The subject, as the DER of the whole Name.
    pub subject: Vec<u8>,
    /// The issuer, as the DER of the whole Name.
    pub issuer: Vec<u8>,
    /// The public key, as the DER of the whole SubjectPublicKeyInfo.
    pub spki: Vec<u8>,
    /// Start of validity, in seconds since 1970.
    pub not_before: i64,
    /// End of validity, in seconds since 1970.
    pub not_after: i64,
    /// The extensions, in the order they are written.
    pub extensions: Vec<Extension>,
}

/// The SHA-256 of `data`.
#[must_use]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (slot, byte) in out
        .iter_mut()
        .zip(digest::digest(&digest::SHA256, data).as_ref())
    {
        *slot = *byte;
    }
    out
}

/// The serial, the common name and the digest of a client certificate.
///
/// # Errors
/// [`Error`] for every form this crate does not make.
pub fn read_client(der: &[u8]) -> Result<ClientCert, Error> {
    let seen = inspect(der)?;
    Ok(ClientCert {
        serial: seen.serial,
        common_name: seen.subject_cn,
        digest: sha256(der),
        made: seen.not_before.saturating_add(crate::authority::BEFORE),
    })
}

/// The extensions of a certificate.
///
/// # Errors
/// [`Error`] as for [`inspect`].
pub fn extensions(der: &[u8]) -> Result<Vec<Extension>, Error> {
    Ok(inspect(der)?.extensions)
}

/// Reads a certificate of this crate in full.
///
/// # Errors
/// [`Error`] for every form this crate does not make.
pub fn inspect(der: &[u8]) -> Result<Inspected, Error> {
    if der.len() > MAX_CERT {
        return Err(Error::TooLarge);
    }
    let mut top = Reader::new(der);
    let cert = top.expect(SEQUENCE)?;
    top.finish()?;
    let mut cert = Reader::new(cert);
    let tbs = cert.expect(SEQUENCE)?;
    cert.expect(SEQUENCE)?; // the signature algorithm
    cert.expect(BIT_STRING)?; // the signature
    cert.finish()?;

    let mut t = Reader::new(tbs);
    // [0] version: v3 only. Every certificate here has extensions.
    if Reader::new(t.expect(0xa0)?).expect(0x02)? != [2] {
        return Err(Error::Der("not a version 3 certificate"));
    }
    let serial = Serial::from_der_integer(t.expect(0x02)?)?;
    t.expect(SEQUENCE)?; // the signature algorithm
    let issuer = t.raw()?.to_vec();
    let mut validity = Reader::new(t.expect(SEQUENCE)?);
    let not_before = time(&mut validity)?;
    let not_after = time(&mut validity)?;
    validity.finish()?;
    if not_before >= not_after {
        return Err(Error::Der("validity ends before it starts"));
    }
    let subject = t.raw()?.to_vec();
    let subject_cn = common_name(&subject)?;
    let spki = t.raw()?.to_vec();
    let mut exts = Reader::new(Reader::new(t.expect(0xa3)?).expect(SEQUENCE)?);
    t.finish()?;
    let mut extensions = Vec::new();
    while !exts.is_empty() {
        if extensions.len() >= MAX_EXTENSIONS {
            return Err(Error::Der("too many extensions"));
        }
        extensions.push(extension(exts.expect(SEQUENCE)?)?);
    }
    Ok(Inspected {
        serial,
        subject_cn,
        subject,
        issuer,
        spki,
        not_before,
        not_after,
        extensions,
    })
}

fn extension(content: &[u8]) -> Result<Extension, Error> {
    let mut r = Reader::new(content);
    let oid = r.expect(OID)?.to_vec();
    // DER leaves `critical` out when it is false, and writes TRUE as 0xff.
    let critical = if r.peek() == Some(BOOLEAN) {
        match r.expect(BOOLEAN)? {
            [0xff] => true,
            _ => return Err(Error::Der("critical flag")),
        }
    } else {
        false
    };
    let value = r.expect(OCTET_STRING)?.to_vec();
    r.finish()?;
    Ok(Extension {
        oid,
        critical,
        value,
    })
}

/// The subject must be one RDN holding one attribute, the common name: that is all this crate makes.
fn common_name(name: &[u8]) -> Result<String, Error> {
    let mut outer = Reader::new(name);
    let mut rdns = Reader::new(outer.expect(SEQUENCE)?);
    outer.finish()?;
    let mut atvs = Reader::new(rdns.expect(SET)?);
    rdns.finish()?;
    let mut atv = Reader::new(atvs.expect(SEQUENCE)?);
    atvs.finish()?;
    if atv.expect(OID)? != OID_COMMON_NAME {
        return Err(Error::Der("the subject is not a common name"));
    }
    let (tag, value) = atv.any()?;
    atv.finish()?;
    if tag != UTF8_STRING && tag != PRINTABLE_STRING {
        return Err(Error::Der("common name type"));
    }
    if value.is_empty() || value.len() > MAX_NAME || !value.iter().all(|b| (0x20..0x7f).contains(b))
    {
        return Err(Error::Name(
            "the common name is not 1 to 253 printable characters",
        ));
    }
    Ok(String::from_utf8_lossy(value).into_owned())
}

/// A UTCTime or a GeneralizedTime in the one form RFC 5280 allows: UTC, seconds included, a `Z`.
fn time(r: &mut Reader<'_>) -> Result<i64, Error> {
    let (tag, text) = r.any()?;
    let (year, rest) = match (tag, text.len()) {
        (UTC_TIME, 13) => {
            let yy = number(text.get(..2))?;
            (if yy >= 50 { 1900 + yy } else { 2000 + yy }, text.get(2..))
        }
        (GENERALIZED_TIME, 15) => (number(text.get(..4))?, text.get(4..)),
        _ => return Err(Error::Der("time form")),
    };
    let rest = rest.ok_or(Error::Der("time form"))?;
    let (month, day) = (number(rest.get(0..2))?, number(rest.get(2..4))?);
    let (hour, minute, second) = (
        number(rest.get(4..6))?,
        number(rest.get(6..8))?,
        number(rest.get(8..10))?,
    );
    if rest.get(10..) != Some(b"Z")
        || !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return Err(Error::Der("time value"));
    }
    if day > days_in_month(year, month) {
        return Err(Error::Der("time value"));
    }
    Ok(days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second)
}

fn number(digits: Option<&[u8]>) -> Result<i64, Error> {
    let digits = digits.ok_or(Error::Der("time form"))?;
    digits.iter().try_fold(0i64, |acc, b| match b {
        b'0'..=b'9' => Ok(acc * 10 + i64::from(b - b'0')),
        _ => Err(Error::Der("time digits")),
    })
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        2 if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Days since 1970-01-01 of a civil date (Howard Hinnant's algorithm).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    #[test]
    fn dates_are_read_as_utc_seconds() {
        let utc = |text: &str| {
            time(&mut Reader::new(&crate::der::tlv(
                UTC_TIME,
                text.as_bytes(),
            )))
        };
        let gen_ = |text: &str| {
            time(&mut Reader::new(&crate::der::tlv(
                GENERALIZED_TIME,
                text.as_bytes(),
            )))
        };
        assert_eq!(utc("700101000000Z").unwrap(), 0);
        assert_eq!(utc("261218140500Z").unwrap(), 1_797_602_700);
        assert_eq!(gen_("20261218140500Z").unwrap(), 1_797_602_700);
        assert_eq!(gen_("20520101000000Z").unwrap(), 2_587_680_000);
        assert_eq!(utc("491231235959Z").unwrap(), 2_524_607_999);
        // leap years
        assert_eq!(gen_("20240229000000Z").unwrap(), 1_709_164_800);
        for bad in [
            "261318140500Z",
            "261232140500Z",
            "260230140500Z",
            "261218240500Z",
            "261218146000Z",
            "261218140560Z",
            "261218140500",
            "26121814050Z",
            "2612181405000Z",
        ] {
            assert!(utc(bad).is_err(), "{bad}");
        }
        assert!(gen_("21000229000000Z").is_err(), "2100 is not a leap year");
    }
}
