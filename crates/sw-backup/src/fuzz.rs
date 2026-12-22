//! What the fuzz target calls.

use std::io::{Read as _, Write as _};

use crate::{
    BackupHeader, BodyWriter, Item, Kind, Opener, Sealer, SnapshotHeader, read_body, read_header,
};

fn header(data: &[u8]) -> Result<(), &'static str> {
    let mut input = data;
    let Ok(bytes) = read_header(&mut input) else {
        return Ok(());
    };
    if let Ok(read) = BackupHeader::parse(&bytes)
        && read.to_bytes().ok().as_deref() != Some(bytes.as_slice())
    {
        return Err("a backup header is not written as it was read");
    }
    if let Ok(read) = SnapshotHeader::parse(&bytes)
        && read.to_bytes().ok().as_deref() != Some(bytes.as_slice())
    {
        return Err("a snapshot header is not written as it was read");
    }
    Ok(())
}

fn entries(data: &[u8], kind: Kind) -> Option<Vec<(Item, Vec<u8>)>> {
    let mut found = Vec::new();
    read_body(&mut &*data, kind, &mut |item, _, from| {
        let mut bytes = Vec::new();
        from.read_to_end(&mut bytes)?;
        found.push((item.clone(), bytes));
        Ok(())
    })
    .ok()?;
    Some(found)
}

fn body(data: &[u8]) -> Result<(), &'static str> {
    for kind in [Kind::Backup, Kind::Snapshot] {
        let Some(found) = entries(data, kind) else {
            continue;
        };
        let mut writer = BodyWriter::new(Vec::new(), kind);
        for (item, bytes) in &found {
            if Item::parse(&item.name()).as_ref() != Some(item) {
                return Err("a name is not read as it is written");
            }
            writer
                .bytes(item, bytes)
                .map_err(|_| "an entry that was read cannot be written")?;
        }
        let written = writer
            .finish()
            .map_err(|_| "a body that was read cannot be written")?;
        if written != data || entries(&written, kind).as_ref() != Some(&found) {
            return Err("a body is not written as it was read");
        }
    }
    Ok(())
}

fn parts(data: &[u8]) -> Result<(), &'static str> {
    // A fixed key: the passphrase and its derivation are not what is fuzzed here.
    let key = [0u8; 32];
    if let Ok(mut opener) = Opener::new(data, b"header\n", &key) {
        let _ = opener.read_to_end(&mut Vec::new());
    }
    if data.is_empty() {
        return Ok(());
    }
    let mut sealer =
        Sealer::new(Vec::new(), b"header\n", &key).map_err(|_| "a sealer cannot start")?;
    sealer.write_all(data).map_err(|_| "a write failed")?;
    let file = sealer.finish().map_err(|_| "the last part failed")?;
    let mut input = file.get(b"header\n\n".len()..).ok_or("no parts")?;
    let mut back = Vec::new();
    Opener::new(&mut input, b"header\n", &key)
        .map_err(|_| "an opener cannot start")?
        .read_to_end(&mut back)
        .map_err(|_| "what was sealed does not open")?;
    if back == data {
        Ok(())
    } else {
        Err("what was sealed opens differently")
    }
}

/// `backup_parse`: arbitrary bytes into the header, body and part readers. What is read is written back and
/// reads the same.
///
/// # Errors
/// The invariant that did not hold.
pub fn backup_parse(data: &[u8]) -> Result<(), &'static str> {
    header(data)?;
    body(data)?;
    parts(data)
}
