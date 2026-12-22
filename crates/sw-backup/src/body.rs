//! The body of a file (C9 10.2): entries one after another, each a line `<name> <size>` and then `size` bytes.
//! The writer and the reader hold the same rules, so that what is written can be read.

use std::collections::HashSet;
use std::io::{self, Read, Write};

use sw_horizon::inbox;

use crate::{Error, Item, refused};

/// The most bytes of the entries of one file.
pub const MOST_BYTES: u64 = 8 * 1024 * 1024 * 1024;
/// The most entries of one file.
pub const MOST_ENTRIES: usize = 30_000;
/// The longest line of an entry. The longest name is an inbox file's, of under 80.
const MOST_LINE: usize = 128;

/// Which file a body is of. A snapshot holds no CA key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Backup,
    Snapshot,
}

/// What every body must hold.
fn required(kind: Kind) -> Vec<Item> {
    let mut items = vec![
        Item::Config,
        Item::AccessCa,
        Item::AgentCa,
        Item::Denylist,
        Item::IssuerState,
        Item::AppDb,
    ];
    if kind == Kind::Backup {
        items.extend([Item::AccessKey, Item::AgentKey]);
    }
    items
}

/// What has been counted of a body, on the way in or on the way out.
#[derive(Default)]
struct Counted {
    seen: HashSet<Item>,
    bytes: u64,
    inbox: u64,
}

impl Counted {
    fn take(&mut self, item: &Item, size: u64, kind: Kind) -> Result<(), Error> {
        let name = item.name();
        if kind == Kind::Snapshot && item.is_key() {
            return Err(refused(format!("a snapshot holds no {name}")));
        }
        if size > item.limit() {
            return Err(refused(format!("{name} is larger than a backup holds")));
        }
        if !self.seen.insert(item.clone()) {
            return Err(refused(format!("{name} is there twice")));
        }
        if self.seen.len() > MOST_ENTRIES {
            return Err(refused("there are more entries than a backup holds"));
        }
        self.bytes = self.bytes.saturating_add(size);
        if matches!(item, Item::Inbox(_)) {
            self.inbox = self.inbox.saturating_add(size);
        }
        if self.bytes > MOST_BYTES || self.inbox > inbox::MOST_BYTES {
            return Err(refused("it is larger than a backup can be"));
        }
        Ok(())
    }

    fn whole(&self, kind: Kind) -> Result<(), Error> {
        match required(kind).iter().find(|item| !self.seen.contains(item)) {
            Some(missing) => Err(refused(format!("{} is missing", missing.name()))),
            None => Ok(()),
        }
    }
}

/// Writes a body.
pub struct BodyWriter<W: Write> {
    out: W,
    kind: Kind,
    counted: Counted,
}

impl<W: Write> std::fmt::Debug for BodyWriter<W> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BodyWriter")
            .field("kind", &self.kind)
            .field("entries", &self.counted.seen.len())
            .finish_non_exhaustive()
    }
}

impl<W: Write> BodyWriter<W> {
    pub fn new(out: W, kind: Kind) -> BodyWriter<W> {
        BodyWriter {
            out,
            kind,
            counted: Counted::default(),
        }
    }

    fn line(&mut self, item: &Item, size: u64) -> Result<(), Error> {
        self.counted.take(item, size, self.kind)?;
        let line = format!("{} {size}\n", item.name());
        self.out.write_all(line.as_bytes())?;
        Ok(())
    }

    /// An entry from memory. Keys go this way, so that no copy is left in a buffer.
    ///
    /// # Errors
    /// [`Error`].
    pub fn bytes(&mut self, item: &Item, bytes: &[u8]) -> Result<(), Error> {
        self.line(item, u64::try_from(bytes.len()).unwrap_or(u64::MAX))?;
        self.out.write_all(bytes)?;
        Ok(())
    }

    /// An entry of exactly `size` bytes of `from`.
    ///
    /// # Errors
    /// [`Error`], also when `from` ends early.
    pub fn stream(&mut self, item: &Item, size: u64, from: &mut dyn Read) -> Result<(), Error> {
        self.line(item, size)?;
        let copied = io::copy(&mut from.take(size), &mut self.out)?;
        if copied == size {
            Ok(())
        } else {
            Err(refused(format!(
                "{} became shorter while it was read",
                item.name()
            )))
        }
    }

    /// Checks that everything a restore needs is written, and gives the writer back.
    ///
    /// # Errors
    /// [`Error::Refused`] when something is missing.
    pub fn finish(self) -> Result<W, Error> {
        self.counted.whole(self.kind)?;
        Ok(self.out)
    }

    /// How many bytes the entries hold.
    #[must_use]
    pub fn written(&self) -> u64 {
        self.counted.bytes
    }
}

/// The line of the next entry, or `None` at the end of the body.
fn line(input: &mut dyn Read) -> Result<Option<String>, Error> {
    let mut line = Vec::with_capacity(MOST_LINE);
    let mut byte = [0u8; 1];
    loop {
        if input.read(&mut byte)? == 0 {
            return if line.is_empty() {
                Ok(None)
            } else {
                Err(refused("the file is cut off"))
            };
        }
        if byte == *b"\n" {
            return String::from_utf8(line)
                .map(Some)
                .map_err(|_| refused("the name of an entry is not text"));
        }
        if line.len() == MOST_LINE {
            return Err(refused("the name of an entry is too long"));
        }
        line.extend_from_slice(&byte);
    }
}

fn entry(line: &str) -> Result<(Item, u64), Error> {
    let bad = || refused("an entry of the file is not one a backup holds");
    let (name, size) = line.split_once(' ').ok_or_else(bad)?;
    let digits = !size.is_empty() && size.bytes().all(|b| b.is_ascii_digit());
    if !digits || (size.len() > 1 && size.starts_with('0')) {
        return Err(bad());
    }
    Ok((
        Item::parse(name).ok_or_else(bad)?,
        size.parse().map_err(|_| bad())?,
    ))
}

/// What is given each entry: its name, its size and its bytes.
pub type Each<'a> = dyn FnMut(&Item, u64, &mut dyn Read) -> Result<(), Error> + 'a;

/// Reads a body to its end, giving each entry to `each` in the order of the file. `each` reads what it wants of
/// the entry, and the rest is read and thrown away. An entry that breaks a rule is not given.
///
/// # Errors
/// [`Error`], also the one that `each` gave.
pub fn read_body(input: &mut dyn Read, kind: Kind, each: &mut Each<'_>) -> Result<(), Error> {
    let mut counted = Counted::default();
    while let Some(line) = line(input)? {
        let (item, size) = entry(&line)?;
        counted.take(&item, size, kind)?;
        let mut part = (&mut *input).take(size);
        each(&item, size, &mut part)?;
        io::copy(&mut part, &mut io::sink())?;
        if part.limit() != 0 {
            return Err(refused("the file is cut off"));
        }
    }
    counted.whole(kind)
}

#[cfg(test)]
mod tests {

    use super::{BodyWriter, Kind, read_body};
    use crate::{Error, Item};

    fn body(kind: Kind) -> Vec<u8> {
        let mut writer = BodyWriter::new(Vec::new(), kind);
        for item in super::required(kind) {
            writer.bytes(&item, item.name().as_bytes()).unwrap();
        }
        writer
            .stream(
                &Item::Node("web-1".to_owned()),
                3,
                &mut b"abcdef".as_slice(),
            )
            .unwrap();
        writer.finish().unwrap()
    }

    fn read(bytes: &[u8], kind: Kind) -> Result<Vec<(Item, Vec<u8>)>, Error> {
        let mut found = Vec::new();
        read_body(&mut &*bytes, kind, &mut |item, _, from| {
            let mut bytes = Vec::new();
            from.read_to_end(&mut bytes)?;
            found.push((item.clone(), bytes));
            Ok(())
        })?;
        Ok(found)
    }

    #[test]
    fn a_body_reads_back_and_a_broken_one_is_refused() {
        for kind in [Kind::Backup, Kind::Snapshot] {
            let bytes = body(kind);
            let found = read(&bytes, kind).unwrap();
            assert_eq!(found.len(), super::required(kind).len() + 1);
            assert_eq!(found.last().unwrap().1, b"abc");
            let cut = bytes.get(..bytes.len() - 1).unwrap();
            assert!(read(cut, kind).unwrap_err().to_string().contains("cut off"));
        }
        // A snapshot holds no key, and a backup must.
        let why = read(&body(Kind::Backup), Kind::Snapshot).unwrap_err();
        assert!(why.to_string().contains("holds no key/access-ca"), "{why}");
        let why = read(&body(Kind::Snapshot), Kind::Backup).unwrap_err();
        assert!(
            why.to_string().contains("key/access-ca is missing"),
            "{why}"
        );
        for (bytes, said) in [
            ("web/app.db 0\nweb/app.db 0\n", "twice"),
            ("../../etc/passwd 0\n", "not one a backup holds"),
            ("config 4000\n", "larger"),
            ("config 01\nx", "not one a backup holds"),
            ("config -1\n", "not one a backup holds"),
            ("config\n", "not one a backup holds"),
            ("config 1", "cut off"),
        ] {
            let why = read(bytes.as_bytes(), Kind::Backup).unwrap_err();
            assert!(why.to_string().contains(said), "{bytes:?}: {why}");
        }
        // The writer holds the same rules.
        let mut writer = BodyWriter::new(Vec::new(), Kind::Snapshot);
        assert!(writer.bytes(&Item::AccessKey, b"k").is_err());
        assert!(writer.bytes(&Item::Config, &[0; 4096]).is_err());
        assert!(writer.finish().is_err());
    }
}
