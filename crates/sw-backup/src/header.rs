//! The header of a backup and of a snapshot (C9 10.2): a C1 document of at most 512 bytes, then one empty
//! line. The header of a backup is readable without the passphrase, and every part of the body authenticates it.

use std::io::{self, Read};

use sw_text::{Document, Field, Fields, Refusal, Schema, Type, Value};

use crate::{Error, refused};

const MOST: usize = 512;

const BACKUP_FIELDS: [Field<'static>; 3] = [
    Field::required("release", Type::VERSION),
    Field::required("created", Type::TIME),
    Field::required("salt", Type::NAME),
];

const SNAPSHOT_FIELDS: [Field<'static>; 4] = [
    Field::required("release", Type::VERSION),
    Field::required("created", Type::TIME),
    Field::required("app_schema", Type::UINT),
    Field::required("view_schema", Type::UINT),
];

const BACKUP: Schema<'static> =
    Schema::new("starwalk-backup", 1, &BACKUP_FIELDS, &[]).with_max_bytes(MOST);
const SNAPSHOT: Schema<'static> =
    Schema::new("starwalk-snapshot", 1, &SNAPSHOT_FIELDS, &[]).with_max_bytes(MOST);

/// The header of a backup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BackupHeader {
    /// The version that made it, without a pre release part, which a `version` cannot hold.
    pub release: (u16, u16, u16),
    pub created: u64,
    /// The salt of the passphrase.
    pub salt: [u8; 16],
}

/// The header of a snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SnapshotHeader {
    pub release: (u16, u16, u16),
    pub created: u64,
    /// The version of `app.db` when it was taken.
    pub app_schema: u32,
    /// The version of `view.db` when it was taken.
    pub view_schema: u32,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Option<[u8; 16]> {
    if text.len() != 32 || !text.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    u128::from_str_radix(text, 16).ok().map(u128::to_be_bytes)
}

fn parse(bytes: &[u8], schema: &Schema<'_>) -> Result<Document, Error> {
    sw_text::parse(bytes, schema).map_err(|why| match why {
        Refusal::BadVersion => {
            refused("this file is of a kind or a version that this release does not know")
        }
        _ => refused("this file is not a StarWalk Horizon backup, or its header is damaged"),
    })
}

fn write(document: &Document, schema: &Schema<'_>) -> Result<Vec<u8>, Error> {
    sw_text::write(document, schema).map_err(|why| refused(format!("the header: {}", why.code())))
}

fn missing() -> Error {
    refused("the header lacks a value")
}

impl BackupHeader {
    /// Reads a header.
    ///
    /// # Errors
    /// [`Error::Refused`] for anything that is not a header of version 1.
    pub fn parse(bytes: &[u8]) -> Result<BackupHeader, Error> {
        let document = parse(bytes, &BACKUP)?;
        Ok(BackupHeader {
            release: document
                .get("release")
                .and_then(Value::as_version)
                .ok_or_else(missing)?,
            created: document.time("created").ok_or_else(missing)?,
            salt: document
                .string("salt")
                .and_then(unhex)
                .ok_or_else(|| refused("the salt of the header is not 32 hex characters"))?,
        })
    }

    /// The header in its one form.
    ///
    /// # Errors
    /// [`Error::Refused`] for a value that the format cannot hold.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        let mut document = Document::new();
        let (major, minor, patch) = self.release;
        document.set("release", Value::Version(major, minor, patch));
        document.set("created", Value::Time(self.created));
        document.set("salt", Value::Name(hex(&self.salt)));
        write(&document, &BACKUP)
    }
}

impl SnapshotHeader {
    /// Reads a header.
    ///
    /// # Errors
    /// [`Error::Refused`] for anything that is not a header of version 1.
    pub fn parse(bytes: &[u8]) -> Result<SnapshotHeader, Error> {
        let document = parse(bytes, &SNAPSHOT)?;
        Ok(SnapshotHeader {
            release: document
                .get("release")
                .and_then(Value::as_version)
                .ok_or_else(missing)?,
            created: document.time("created").ok_or_else(missing)?,
            app_schema: document.uint("app_schema").ok_or_else(missing)?,
            view_schema: document.uint("view_schema").ok_or_else(missing)?,
        })
    }

    /// The header in its one form.
    ///
    /// # Errors
    /// [`Error::Refused`] for a value that the format cannot hold.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        let mut document = Document::new();
        let (major, minor, patch) = self.release;
        document.set("release", Value::Version(major, minor, patch));
        document.set("created", Value::Time(self.created));
        document.set("app_schema", Value::Uint(self.app_schema));
        document.set("view_schema", Value::Uint(self.view_schema));
        write(&document, &SNAPSHOT)
    }
}

/// Reads the header of a file: up to the first empty line, at most 512 bytes. The empty line is taken too, and
/// is not part of what is returned.
///
/// # Errors
/// [`Error`] for a file with no header of that size.
pub fn read_header(input: &mut dyn Read) -> Result<Vec<u8>, Error> {
    let mut header = Vec::with_capacity(MOST);
    let mut byte = [0u8; 1];
    loop {
        input.read_exact(&mut byte).map_err(|why| {
            if why.kind() == io::ErrorKind::UnexpectedEof {
                refused("this file is not a StarWalk Horizon backup: it ends inside its header")
            } else {
                Error::from(why)
            }
        })?;
        if byte == *b"\n" && header.last() == Some(&b'\n') {
            return Ok(header);
        }
        if header.len() == MOST {
            return Err(refused(
                "this file is not a StarWalk Horizon backup: it has no header",
            ));
        }
        header.extend_from_slice(&byte);
    }
}

#[cfg(test)]
mod tests {
    use super::{BackupHeader, SnapshotHeader, read_header};

    #[test]
    fn a_header_reads_back_and_other_bytes_are_refused() {
        let backup = BackupHeader {
            release: (0, 1, 0),
            created: 1_797_603_000,
            salt: [7; 16],
        };
        let bytes = backup.to_bytes().unwrap();
        assert_eq!(
            String::from_utf8(bytes.clone()).unwrap(),
            "format = starwalk-backup\nversion = 1\nrelease = 0.1.0\ncreated = 1797603000\n\
             salt = 07070707070707070707070707070707\n"
        );
        assert_eq!(BackupHeader::parse(&bytes).unwrap(), backup);
        assert!(SnapshotHeader::parse(&bytes).is_err());

        let mut file = bytes.clone();
        file.extend_from_slice(b"\nbody");
        let mut input = file.as_slice();
        assert_eq!(read_header(&mut input).unwrap(), bytes);
        assert_eq!(input, b"body");
        assert!(read_header(&mut b"format = starwalk-backup\n".as_slice()).is_err());
        assert!(read_header(&mut [b'a'; 2000].as_slice()).is_err());

        let next = String::from_utf8(bytes)
            .unwrap()
            .replace("version = 1", "version = 2");
        let why = BackupHeader::parse(next.as_bytes())
            .unwrap_err()
            .to_string();
        assert!(why.contains("does not know"), "{why}");

        let snapshot = SnapshotHeader {
            release: (0, 1, 0),
            created: 1_797_603_000,
            app_schema: 4,
            view_schema: 1,
        };
        assert_eq!(
            SnapshotHeader::parse(&snapshot.to_bytes().unwrap()).unwrap(),
            snapshot
        );
    }
}
