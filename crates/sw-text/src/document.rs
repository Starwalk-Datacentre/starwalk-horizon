//! A document in memory: typed values by key, and sections by kind and name.

use crate::types::Value;

/// Reads the keys of a document or of one section.
pub trait Fields {
    /// The keys and values that are set, in the order of the format. A key that repeats has one entry for each line.
    fn entries(&self) -> &[(String, Value)];

    /// The values of a key that repeats, in the order of its lines.
    fn all<'a>(&'a self, key: &'a str) -> impl Iterator<Item = &'a Value> + 'a {
        self.entries()
            .iter()
            .filter(move |(k, _)| k == key)
            .map(|(_, v)| v)
    }

    /// The value of a key, or `None` if the key is not set. Of a key that repeats it is the first.
    fn get(&self, key: &str) -> Option<&Value> {
        self.entries()
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v)
    }

    /// The text of a key whose type is plain ASCII, such as a `name`, a `code` or a `tag` ([`Value::as_str`]).
    fn string(&self, key: &str) -> Option<&str> {
        self.get(key)?.as_str()
    }

    /// The number of a `uint` key.
    fn uint(&self, key: &str) -> Option<u32> {
        self.get(key)?.as_uint()
    }

    /// The seconds of a `time` key.
    fn time(&self, key: &str) -> Option<u64> {
        self.get(key)?.as_time()
    }

    /// The truth of a `bool` key.
    fn boolean(&self, key: &str) -> Option<bool> {
        self.get(key)?.as_bool()
    }
}

/// Sets a key. An existing value is replaced. The format decides the order when it is written.
fn set_entry(entries: &mut Vec<(String, Value)>, key: &str, value: Value) {
    match entries.iter_mut().find(|(k, _)| k == key) {
        Some(slot) => slot.1 = value,
        None => entries.push((key.to_owned(), value)),
    }
}

/// A section: `[kind name]` and its keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Section {
    kind: String,
    name: String,
    entries: Vec<(String, Value)>,
}

impl Section {
    /// An empty section of this kind and name. Whether the kind and the name are valid is
    /// checked when the document is written.
    #[must_use]
    pub fn new(kind: &str, name: &str) -> Section {
        Section {
            kind: kind.to_owned(),
            name: name.to_owned(),
            entries: Vec::new(),
        }
    }

    /// The kind, such as `signer`.
    #[must_use]
    pub fn kind(&self) -> &str {
        &self.kind
    }

    /// The name, such as `admin-dev`.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Sets a key of the section. An existing value is replaced.
    pub fn set(&mut self, key: &str, value: Value) {
        set_entry(&mut self.entries, key, value);
    }

    /// Adds one line of a key that repeats. The writer puts sorted lines in order.
    pub fn add(&mut self, key: &str, value: Value) {
        self.push_entry(key, value);
    }

    /// Adds an entry the reader has already checked. Crate only.
    pub(crate) fn push_entry(&mut self, key: &str, value: Value) {
        self.entries.push((key.to_owned(), value));
    }
}

impl Fields for Section {
    fn entries(&self) -> &[(String, Value)] {
        &self.entries
    }
}

/// A document: the keys after `format` and `version`, then the sections.
///
/// `format` and `version` are not held here. They belong to the `Schema`, and a document is read
/// or written only under one schema.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Document {
    entries: Vec<(String, Value)>,
    sections: Vec<Section>,
}

impl Document {
    /// An empty document.
    #[must_use]
    pub fn new() -> Document {
        Document::default()
    }

    /// Sets a top level key. An existing value is replaced.
    pub fn set(&mut self, key: &str, value: Value) {
        set_entry(&mut self.entries, key, value);
    }

    /// Adds one line of a top level key that repeats. The writer puts sorted lines in order.
    pub fn add(&mut self, key: &str, value: Value) {
        self.push_entry(key, value);
    }

    /// Adds a section. A section of the same kind and name that is already there is replaced.
    pub fn add_section(&mut self, section: Section) {
        match self
            .sections
            .iter_mut()
            .find(|s| s.kind == section.kind && s.name == section.name)
        {
            Some(slot) => *slot = section,
            None => self.sections.push(section),
        }
    }

    /// The section of this kind and name.
    #[must_use]
    pub fn section(&self, kind: &str, name: &str) -> Option<&Section> {
        self.sections
            .iter()
            .find(|s| s.kind == kind && s.name == name)
    }

    /// The section of this kind and name, to change it.
    pub fn section_mut(&mut self, kind: &str, name: &str) -> Option<&mut Section> {
        self.sections
            .iter_mut()
            .find(|s| s.kind == kind && s.name == name)
    }

    /// The sections of one kind, in the order they are held (sorted by name after a read).
    pub fn sections<'a>(&'a self, kind: &'a str) -> impl Iterator<Item = &'a Section> + 'a {
        self.sections.iter().filter(move |s| s.kind == kind)
    }

    /// Every section, in the order they are held.
    #[must_use]
    pub fn all_sections(&self) -> &[Section] {
        &self.sections
    }

    /// Adds a section the reader has already checked. Crate only.
    pub(crate) fn push_section(&mut self, section: Section) {
        self.sections.push(section);
    }

    /// Adds a top level entry the reader has already checked. Crate only.
    pub(crate) fn push_entry(&mut self, key: &str, value: Value) {
        self.entries.push((key.to_owned(), value));
    }
}

impl Fields for Document {
    fn entries(&self) -> &[(String, Value)] {
        &self.entries
    }
}

#[cfg(test)]
mod tests {
    use super::{Document, Fields, Section};
    use crate::types::Value;

    #[test]
    fn set_replaces_and_get_finds() {
        let mut doc = Document::new();
        doc.set("a", Value::Uint(1));
        doc.set("b", Value::Bool(true));
        doc.set("a", Value::Uint(2));
        assert_eq!(doc.uint("a"), Some(2));
        assert_eq!(doc.boolean("b"), Some(true));
        assert_eq!(doc.get("c"), None);
        assert_eq!(doc.entries().len(), 2);
    }

    #[test]
    fn sections_are_found_by_kind_and_name() {
        let mut doc = Document::new();
        for (kind, name) in [("signer", "b"), ("signer", "a"), ("app", "a")] {
            let mut section = Section::new(kind, name);
            section.set("apps", Value::All);
            doc.add_section(section);
        }
        let mut again = Section::new("signer", "b");
        again.set("actions", Value::All);
        again.set("apps", Value::All);
        doc.add_section(again);
        assert_eq!(doc.all_sections().len(), 3);
        let names: Vec<&str> = doc.sections("signer").map(Section::name).collect();
        assert_eq!(names, ["b", "a"]);
        assert_eq!(
            doc.section("signer", "b").map(|s| s.entries().len()),
            Some(2)
        );
        assert_eq!(doc.section("signer", "c"), None);
        if let Some(section) = doc.section_mut("signer", "a") {
            section.set("actions", Value::All);
        }
        assert_eq!(
            doc.section("signer", "a").map(|s| s.entries().len()),
            Some(2)
        );
    }
}
