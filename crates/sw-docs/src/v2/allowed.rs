//! `starwalk-allowed`: the publishers whose images a person allowed before (contracts C2 7 and C8 3.1). `sw` keeps it on
//! the person's computer, to warn of one that it does not know yet.

use std::collections::BTreeSet;

use sw_text::{Document, Field, Fields as _, Order, Refusal, Schema, Source, Type, Value};

use crate::common::rule;

/// The most publishers in it. Two of its lines are the head.
pub const MAX_PUBLISHERS: usize = 1022;

/// The format of the list.
pub const ALLOWED_SCHEMA: Schema<'static> = Schema::new(
    "starwalk-allowed",
    1,
    &[Field::required("publisher", Type::SOURCE).repeated(Order::Sorted, MAX_PUBLISHERS)],
    &[],
)
.with_max_bytes(65_536)
.with_max_lines(1024);

/// `starwalk-allowed`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Allowed {
    /// Each is a registry and the first part of a path, such as `ghcr.io/example`.
    pub publishers: BTreeSet<String>,
}

/// The publisher of an image: its registry and the first part of its path. The official images of Docker Hub have none
/// (C2 3.8).
#[must_use]
pub fn publisher(image: &Source) -> Option<String> {
    let first = image.path.split('/').next().unwrap_or(&image.path);
    (!official(image)).then(|| format!("{}/{first}", image.registry))
}

/// Whether it is one of the official images of Docker Hub. No other image is ever called that (C2 7).
#[must_use]
pub fn official(image: &Source) -> bool {
    image.registry == "docker.io" && image.path.starts_with("library/")
}

fn one_part(value: &Value) -> Option<String> {
    let source = value.as_source()?;
    (!source.path.contains('/')).then(|| source.to_string())
}

impl Allowed {
    /// Reads the list.
    ///
    /// # Errors
    /// `too_large`, `bad_version` and `bad_format`.
    pub fn parse(bytes: &[u8]) -> Result<Allowed, Refusal> {
        let doc = sw_text::parse(bytes, &ALLOWED_SCHEMA)?;
        let publishers: Option<BTreeSet<String>> = doc.all("publisher").map(one_part).collect();
        Ok(Allowed {
            publishers: publishers.ok_or(Refusal::BadFormat)?,
        })
    }

    /// Writes the list.
    ///
    /// # Errors
    /// `bad_format` for a list without a publisher, or with a text that is not one.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Refusal> {
        let mut doc = Document::new();
        for publisher in &self.publishers {
            let value = Type::SOURCE.parse(publisher)?;
            rule(one_part(&value).as_deref() == Some(publisher))?;
            doc.add("publisher", value);
        }
        sw_text::write(&doc, &ALLOWED_SCHEMA)
    }
}
