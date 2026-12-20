//! The denylist of contract C7 section 10: `starwalk-denylist`.
//!
//! The certificates that Horizon no longer accepts, by serial. Only the issuer writes the file. The web
//! process reads it on every request and the agent listener after each handshake. Format
//! `starwalk-denylist`, version 1, at most 300 `[serial]` sections of five lines each, which keeps it
//! inside the 2048 lines of C1.
//!
//! This module holds the schema, the typed list and the rules that the bytes of one list decide: the
//! form of a serial, the kinds and the reasons, no serial twice, at most 300 entries. How an entry is added
//! and when an old one is dropped (the issuer's clock) are here as plain functions of a time that the caller
//! gives, so that they can be tested without a clock.

use sw_text::{Document, Field, Refusal, Schema, Section, SectionKind, Type, Value};

use crate::common::{is_serial, one_of, rule, text, time};

const TOP: [Field<'static>; 1] = [Field::required("updated", Type::TIME)];
const SERIAL: [Field<'static>; 4] = [
    Field::required("kind", Type::CODE),
    Field::required("who", Type::NAME),
    Field::required("time", Type::TIME),
    Field::required("reason", Type::CODE),
];

/// The most entries (C7 10). A list with one more is `too_large`.
pub const MAX_ENTRIES: usize = 300;

const SECTIONS: [SectionKind<'static>; 1] = [SectionKind::new("serial", MAX_ENTRIES, &SERIAL)];

/// The format of the denylist: `starwalk-denylist`, version 1, at most 300 entries.
pub const SCHEMA: Schema<'static> = Schema::new("starwalk-denylist", 1, &TOP, &SECTIONS);

/// Seconds after which a person's entry is dropped: the certificate has ended by then, because it lasts
/// 365 days and the issuer keeps no end dates (C7 10).
pub const PERSON_KEPT_SECONDS: u64 = 366 * 86_400;

/// Seconds after which a node's entry is dropped: a node certificate lasts 90 days.
pub const NODE_KEPT_SECONDS: u64 = 91 * 86_400;

/// What a serial belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryKind {
    /// A person's certificate.
    Person,
    /// A node's certificate.
    Node,
}

impl EntryKind {
    /// The word of the format.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            EntryKind::Person => "person",
            EntryKind::Node => "node",
        }
    }

    /// The kind of a word, or `None`.
    #[must_use]
    pub fn from_word(word: &str) -> Option<EntryKind> {
        match word {
            "person" => Some(EntryKind::Person),
            "node" => Some(EntryKind::Node),
            _ => None,
        }
    }

    /// How long an entry of this kind stays on the list.
    #[must_use]
    pub const fn kept_seconds(self) -> u64 {
        match self {
            EntryKind::Person => PERSON_KEPT_SECONDS,
            EntryKind::Node => NODE_KEPT_SECONDS,
        }
    }
}

/// Why a certificate was put on the list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    /// The person or node was revoked.
    Revoked,
    /// A new certificate took its place.
    Replaced,
    /// The package was lost.
    Lost,
    /// The person left.
    Left,
    /// Root made a new package with `swh recover`.
    Recovered,
}

impl Reason {
    /// Every reason.
    pub const ALL: [Reason; 5] = [
        Reason::Revoked,
        Reason::Replaced,
        Reason::Lost,
        Reason::Left,
        Reason::Recovered,
    ];

    /// The word of the format.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Reason::Revoked => "revoked",
            Reason::Replaced => "replaced",
            Reason::Lost => "lost",
            Reason::Left => "left",
            Reason::Recovered => "recovered",
        }
    }

    /// The reason of a word, or `None`.
    #[must_use]
    pub fn from_word(word: &str) -> Option<Reason> {
        Reason::ALL.into_iter().find(|r| r.as_str() == word)
    }
}

/// One serial that is not accepted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// 32 lowercase hex characters.
    pub serial: String,
    /// A person's certificate or a node's.
    pub kind: EntryKind,
    /// The person or the node.
    pub who: String,
    /// When it was added, by the issuer's clock.
    pub time: u64,
    /// Why.
    pub reason: Reason,
}

/// The denylist is full: 300 entries, and none is old enough to drop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Full;

/// The denylist.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Denylist {
    /// When the file was last written.
    pub updated: u64,
    /// The entries, in the order they were added.
    pub entries: Vec<Entry>,
}

impl Denylist {
    /// An empty list.
    #[must_use]
    pub fn new(updated: u64) -> Denylist {
        Denylist {
            updated,
            entries: Vec::new(),
        }
    }

    /// Reads a list: the format of C1 3 under [`SCHEMA`], then the rules of C7 10.
    ///
    /// # Errors
    /// `too_large` (more than 300 entries, or a limit of C1), `bad_version` and `bad_format` as
    /// `sw-text` gives them, and `bad_format` for a serial that is not 32 lowercase hex characters, a kind
    /// or a reason that the format does not have, and a serial that is there twice.
    pub fn parse(bytes: &[u8]) -> Result<Denylist, Refusal> {
        let doc = sw_text::parse(bytes, &SCHEMA)?;
        let entries = doc
            .sections("serial")
            .map(|s| {
                Ok(Entry {
                    serial: s.name().to_owned(),
                    kind: EntryKind::from_word(&text(s, "kind")?).ok_or(Refusal::BadFormat)?,
                    who: text(s, "who")?,
                    time: time(s, "time")?,
                    reason: Reason::from_word(&text(s, "reason")?).ok_or(Refusal::BadFormat)?,
                })
            })
            .collect::<Result<Vec<_>, Refusal>>()?;
        let list = Denylist {
            updated: time(&doc, "updated")?,
            entries,
        };
        list.check()?;
        Ok(list)
    }

    /// The rules that one list decides. The reader and the writer both run them.
    ///
    /// # Errors
    /// `too_large` over 300 entries, and `bad_format` for a serial of the wrong form or a serial twice.
    pub fn check(&self) -> Result<(), Refusal> {
        if self.entries.len() > MAX_ENTRIES {
            return Err(Refusal::TooLarge);
        }
        for (i, entry) in self.entries.iter().enumerate() {
            rule(is_serial(&entry.serial))?;
            rule(
                !self
                    .entries
                    .iter()
                    .take(i)
                    .any(|other| other.serial == entry.serial),
            )?;
            one_of(entry.kind.as_str(), &["person", "node"])?;
        }
        Ok(())
    }

    /// The document that holds this list, in the form of [`SCHEMA`].
    #[must_use]
    pub fn to_document(&self) -> Document {
        let mut doc = Document::new();
        doc.set("updated", Value::Time(self.updated));
        for entry in &self.entries {
            let mut section = Section::new("serial", &entry.serial);
            section.set("kind", Value::Code(entry.kind.as_str().to_owned()));
            section.set("who", Value::Name(entry.who.clone()));
            section.set("time", Value::Time(entry.time));
            section.set("reason", Value::Code(entry.reason.as_str().to_owned()));
            doc.add_section(section);
        }
        doc
    }

    /// Writes the list in its one canonical form.
    ///
    /// # Errors
    /// `bad_format` if a rule is broken, and `too_large` over a cap or a limit.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Refusal> {
        self.check()?;
        sw_text::write(&self.to_document(), &SCHEMA)
    }

    /// Whether the serial is on the list.
    #[must_use]
    pub fn contains(&self, serial: &str) -> bool {
        self.entries.iter().any(|e| e.serial == serial)
    }

    /// Drops the entries that are old enough: a person's after 366 days, a node's after 91, counted from the
    /// entry's `time`. An entry dated in the future (the issuer's clock stepped back) stays.
    pub fn drop_old(&mut self, now: u64) {
        self.entries
            .retain(|e| now.saturating_sub(e.time) <= e.kind.kept_seconds());
    }

    /// Adds an entry. A serial that is already there is left as it is, and that is not an error: a
    /// revocation that is asked for twice is one entry. When the list holds 300 entries, the old ones are
    /// dropped first, and if it is still full the entry is refused.
    ///
    /// # Errors
    /// [`Full`] when there is no room, and none can be made.
    pub fn add(&mut self, entry: Entry, now: u64) -> Result<(), Full> {
        if self.contains(&entry.serial) {
            return Ok(());
        }
        if self.entries.len() >= MAX_ENTRIES {
            self.drop_old(now);
        }
        if self.entries.len() >= MAX_ENTRIES {
            return Err(Full);
        }
        self.entries.push(entry);
        self.updated = now;
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    const NOW: u64 = 1_797_603_000;

    fn entry(n: usize, kind: EntryKind, time: u64) -> Entry {
        Entry {
            serial: format!("{n:032x}"),
            kind,
            who: if kind == EntryKind::Node {
                "app-2"
            } else {
                "admin-old"
            }
            .to_owned(),
            time,
            reason: Reason::Revoked,
        }
    }

    #[test]
    fn the_worked_example_of_c7_reads_and_writes_back() {
        let text = "format = starwalk-denylist\nversion = 1\nupdated = 1797603000\n\n\
                    [serial 3c7e9a1f5b2d48e0a6c1d9f4b7e2a053]\nkind = person\nwho = admin-old\ntime = 1797000000\nreason = revoked\n\n\
                    [serial 9d4b1e7a0c3f52b8e6a1d7c4f0b93a2e]\nkind = node\nwho = app-2\ntime = 1797500000\nreason = replaced\n";
        let list = Denylist::parse(text.as_bytes()).unwrap();
        assert_eq!(list.entries.len(), 2);
        assert!(list.contains("9d4b1e7a0c3f52b8e6a1d7c4f0b93a2e"));
        assert_eq!(list.to_bytes().unwrap(), text.as_bytes());
    }

    #[test]
    fn rules_the_bytes_decide() {
        let list = |body: &str| {
            Denylist::parse(
                format!("format = starwalk-denylist\nversion = 1\nupdated = 1\n{body}").as_bytes(),
            )
        };
        let one = "\n[serial 3c7e9a1f5b2d48e0a6c1d9f4b7e2a053]\nkind = person\nwho = a\ntime = 1\nreason = lost\n";
        assert!(list(one).is_ok());
        assert_eq!(
            list(&one.replace("3c7e9a1f5b2d48e0a6c1d9f4b7e2a053", "3c7e")),
            Err(Refusal::BadFormat),
            "a short serial"
        );
        assert_eq!(
            list(&one.replace(
                "3c7e9a1f5b2d48e0a6c1d9f4b7e2a053",
                "3C7E9A1F5B2D48E0A6C1D9F4B7E2A053"
            )),
            Err(Refusal::BadFormat),
            "capitals"
        );
        assert_eq!(
            list(&one.replace("person", "robot")),
            Err(Refusal::BadFormat),
            "a kind"
        );
        assert_eq!(
            list(&one.replace("lost", "stolen")),
            Err(Refusal::BadFormat),
            "a reason"
        );
        assert_eq!(
            list(&format!("{one}{one}")),
            Err(Refusal::BadFormat),
            "a serial twice"
        );
    }

    #[test]
    fn three_hundred_entries_are_the_most_and_old_ones_go_first() {
        let mut list = Denylist::new(NOW);
        for n in 0..300 {
            list.add(entry(n, EntryKind::Person, NOW - 10), NOW)
                .unwrap();
        }
        assert_eq!(list.entries.len(), 300);
        assert!(list.to_bytes().is_ok());
        // full, and nothing is old: refused, and the list is as it was
        assert_eq!(list.add(entry(300, EntryKind::Person, NOW), NOW), Err(Full));
        assert_eq!(list.entries.len(), 300);
        // a serial that is there is no new entry, even when full
        assert_eq!(list.add(entry(5, EntryKind::Person, NOW), NOW), Ok(()));
        // a node's entry that is 92 days old is old enough, a person's of 92 days is not
        list.entries[0] = entry(1000, EntryKind::Node, NOW - 92 * 86_400);
        list.entries[1] = entry(1001, EntryKind::Person, NOW - 92 * 86_400);
        assert_eq!(list.add(entry(300, EntryKind::Person, NOW), NOW), Ok(()));
        assert_eq!(list.entries.len(), 300);
        assert!(
            !list.contains(&format!("{:032x}", 1000)),
            "the old node entry was dropped"
        );
        assert!(
            list.contains(&format!("{:032x}", 1001)),
            "the person's entry stays for 366 days"
        );
        // a person's entry goes after 366 days
        list.entries[2] = entry(1002, EntryKind::Person, NOW - 367 * 86_400);
        list.drop_old(NOW);
        assert!(!list.contains(&format!("{:032x}", 1002)));
        // 301 entries are too large to read
        let mut too_many = list.clone();
        too_many.entries.push(entry(5000, EntryKind::Node, NOW));
        too_many.entries.push(entry(5001, EntryKind::Node, NOW));
        assert_eq!(too_many.to_bytes(), Err(Refusal::TooLarge));
    }

    #[test]
    fn a_date_in_the_future_is_not_old() {
        let mut list = Denylist::new(NOW);
        list.entries
            .push(entry(1, EntryKind::Node, NOW + 10 * 86_400));
        list.drop_old(NOW);
        assert_eq!(list.entries.len(), 1);
    }
}
