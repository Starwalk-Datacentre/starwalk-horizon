//! What root's part asks the lookup, what the lookup answers (C10 5.1.1), and what a server remembers of it (C10 6.1):
//! `starwalk-lookup`, `starwalk-found` and `starwalk-versions`, version 1 of each.

use sw_text::{
    Cell, Document, Field, Fields, InnerPort, Order, Refusal, Scalar, Schema, Source, Type, Value,
};

use super::{Add, Row, all_differ, only_yes, part_text, rows, word, words};
use crate::common::{boolean, in_range, one_text, opt_digest, put_opt, rule, time, words_of};

/// The most names of versions in one answer.
pub const MAX_TAGS: usize = 20_000;

/// The most ports and the most folders that an answer names.
pub const MAX_WISHES: usize = 64;

/// The most lines of what a server saw of one source.
pub const MAX_SEEN: usize = 256;

/// The longest wait that a registry can ask for, in seconds.
pub const MAX_RETRY: u32 = 86_400;

words! {
    /// How a question to a registry ended.
    Outcome {
        /// The registry said something that this reader does not accept.
        BadAnswer = "bad_answer",
        /// It has no such image or version, or it does not show it to somebody without a password.
        NotFound = "not_found",
        /// It answered.
        Ok = "ok",
        /// There were too many questions.
        RegistryLimit = "registry_limit",
        /// The answer is longer than the limits allow.
        TooLarge = "too_large",
        /// Nothing answered, or it has an address that is not asked.
        Unreachable = "unreachable",
    }
}

words! {
    /// The three questions.
    Kind {
        /// What an image says about itself.
        About = "about",
        /// Which content a tag has.
        Digest = "digest",
        /// Which tags there are.
        Tags = "tags",
    }
}

/// What is asked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ask {
    /// The ports and folders that this content wants.
    About([u8; 32]),
    /// Which content this tag has.
    Digest(String),
    /// Which tags there are. With the version that runs today, the list may start there.
    Tags(Option<String>),
}

impl Ask {
    /// Which of the three it is.
    #[must_use]
    pub const fn kind(&self) -> Kind {
        match self {
            Ask::About(_) => Kind::About,
            Ask::Digest(_) => Kind::Digest,
            Ask::Tags(_) => Kind::Tags,
        }
    }
}

/// A question to the lookup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lookup {
    /// What is asked.
    pub ask: Ask,
    /// The registry and the path in it, of the mirror where there is one.
    pub source: Source,
    /// The policy's own registry has a private address, so such an address may be asked.
    pub private: bool,
}

const LOOKUP_FIELDS: [Field<'static>; 5] = [
    Field::required("ask", Type::NAME),
    Field::required("source", Type::SOURCE),
    Field::optional("private", Type::BOOL),
    Field::optional("tag", Type::TAG),
    Field::optional("digest", Type::DIGEST),
];

/// The format of a question.
pub const LOOKUP_SCHEMA: Schema<'static> =
    Schema::new("starwalk-lookup", 1, &LOOKUP_FIELDS, &[]).with_max_bytes(1024);

impl Lookup {
    /// Reads a question.
    ///
    /// # Errors
    /// `too_large`, `bad_version` and `bad_format`.
    pub fn parse(bytes: &[u8]) -> Result<Lookup, Refusal> {
        let doc = sw_text::parse(bytes, &LOOKUP_SCHEMA)?;
        let tag = doc.string("tag").map(str::to_owned);
        let ask = match (word(&doc, "ask")?, tag, opt_digest(&doc, "digest")) {
            (Kind::About, None, Some(digest)) => Ask::About(digest),
            (Kind::Digest, Some(tag), None) => Ask::Digest(tag),
            (Kind::Tags, running, None) => Ask::Tags(running),
            _ => return Err(Refusal::BadFormat),
        };
        Ok(Lookup {
            ask,
            source: source(&doc)?,
            private: only_yes(&doc, "private")?,
        })
    }

    /// Writes the question in its one canonical form.
    ///
    /// # Errors
    /// `bad_format` for a value that its type does not allow.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Refusal> {
        let mut doc = Document::new();
        doc.set("ask", Value::Name(self.ask.kind().as_str().to_owned()));
        doc.set("source", Value::Source(self.source.clone()));
        put_opt(
            &mut doc,
            "private",
            self.private.then_some(Value::Bool(true)),
        );
        match &self.ask {
            Ask::About(digest) => doc.set("digest", Value::Digest(*digest)),
            Ask::Digest(tag) => doc.set("tag", Value::Tag(tag.clone())),
            Ask::Tags(running) => put_opt(&mut doc, "tag", running.clone().map(Value::Tag)),
        }
        sw_text::write(&doc, &LOOKUP_SCHEMA)
    }
}

/// What an image says about itself. All of it is what its publisher claims.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct About {
    /// The ports that it declares, by number, the one of TCP first.
    pub ports: Vec<InnerPort>,
    /// The folders that it declares, by their bytes.
    pub folders: Vec<String>,
    /// When it was made.
    pub made: Option<u64>,
    /// What there is to fetch, all layers together.
    pub size_mb: Option<u32>,
    /// The user that it runs as, when it names one.
    pub user: Option<String>,
    /// Whether it has a check of its own.
    pub health: bool,
    /// Where its source code is.
    pub link: Option<String>,
}

/// What a registry said, when it answered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Said {
    /// What the image says about itself.
    About(Box<About>),
    /// The content of the tag.
    Digest([u8; 32]),
    /// The tags, by their bytes.
    Tags {
        /// How many names were no tag.
        left_out: u32,
        /// The tags.
        tags: Vec<String>,
    },
}

impl Said {
    /// Which question it answers.
    #[must_use]
    pub const fn kind(&self) -> Kind {
        match self {
            Said::About(_) => Kind::About,
            Said::Digest(_) => Kind::Digest,
            Said::Tags { .. } => Kind::Tags,
        }
    }
}

/// Why there is no answer. `ok` is never in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Miss {
    /// How it ended.
    pub outcome: Outcome,
    /// After how many seconds the registry wants to be asked again. Only with `registry_limit`.
    pub retry: Option<u32>,
}

/// The answer of the lookup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found {
    /// Which question it answers.
    pub ask: Kind,
    /// What the registry said, or why not.
    pub result: Result<Said, Miss>,
}

const FOUND_FIELDS: [Field<'static>; 13] = [
    Field::required("ask", Type::NAME),
    Field::required("result", Type::CODE),
    Field::optional("retry", Type::UINT),
    Field::optional("digest", Type::DIGEST),
    Field::optional("left_out", Type::UINT),
    Field::optional("tag", Type::TAG).repeated(Order::Sorted, MAX_TAGS),
    Field::optional("port", Type::INNER_PORT).repeated(Order::Given, MAX_WISHES),
    Field::optional("folder", Type::INSIDE).repeated(Order::Sorted, MAX_WISHES),
    Field::optional("made", Type::TIME),
    Field::optional("size_mb", Type::UINT),
    Field::optional("user", Type::WHO),
    Field::optional("health", Type::BOOL),
    Field::optional("link", Type::LINK),
];

/// The keys of [`About`], beside `health`, which always stands there.
const ABOUT: [&str; 6] = ["port", "folder", "made", "size_mb", "user", "link"];

/// The format of an answer.
pub const FOUND_SCHEMA: Schema<'static> =
    Schema::new("starwalk-found", 1, &FOUND_FIELDS, &[]).with_max_lines(20_480);

impl About {
    fn from_keys(doc: &Document) -> Result<About, Refusal> {
        Ok(About {
            ports: each(doc, "port", Value::as_inner_port)?,
            folders: doc.all("folder").map(words_of).collect::<Result<_, _>>()?,
            made: doc.time("made"),
            size_mb: doc.uint("size_mb"),
            user: one_text(doc, "user")?,
            health: boolean(doc, "health")?,
            link: one_text(doc, "link")?,
        })
    }

    fn put(&self, doc: &mut Document) {
        for port in &self.ports {
            doc.line("port", Value::InnerPort(*port));
        }
        for folder in &self.folders {
            doc.line("folder", Value::Inside(folder.clone()));
        }
        put_opt(doc, "made", self.made.map(Value::Time));
        put_opt(doc, "size_mb", self.size_mb.map(Value::Uint));
        put_opt(doc, "user", self.user.clone().map(Value::Who));
        doc.set("health", Value::Bool(self.health));
        put_opt(doc, "link", self.link.clone().map(Value::Link));
    }
}

impl Found {
    /// Reads an answer.
    ///
    /// # Errors
    /// `too_large`, `bad_version` and `bad_format`.
    pub fn parse(bytes: &[u8]) -> Result<Found, Refusal> {
        let doc = sw_text::parse(bytes, &FOUND_SCHEMA)?;
        let ask = word(&doc, "ask")?;
        let outcome = word(&doc, "result")?;
        let retry = doc.uint("retry");
        let digest = opt_digest(&doc, "digest");
        let left_out = doc.uint("left_out");
        let tags = each(&doc, "tag", |v| v.as_str().map(str::to_owned))?;
        // What stands there beside `ask`, `result` and `retry` belongs to one question, and to an answer.
        let about = ABOUT.iter().any(|key| doc.all(key).next().is_some());
        let of_tags = left_out.is_some() || !tags.is_empty();
        let good = outcome == Outcome::Ok;
        rule(digest.is_some() == (good && ask == Kind::Digest))?;
        rule(!of_tags || (good && ask == Kind::Tags))?;
        rule(!about || (good && ask == Kind::About))?;
        rule(doc.get("health").is_some() == (good && ask == Kind::About))?;
        // Nothing left out is a key that is not there.
        rule(left_out != Some(0))?;
        let result = match (good, ask, digest) {
            (false, ..) => Err(Miss { outcome, retry }),
            (true, ..) if retry.is_some() => return Err(Refusal::BadFormat),
            (true, Kind::Digest, Some(digest)) => Ok(Said::Digest(digest)),
            (true, Kind::Tags, None) => Ok(Said::Tags {
                left_out: left_out.unwrap_or(0),
                tags,
            }),
            (true, Kind::About, None) => Ok(Said::About(Box::new(About::from_keys(&doc)?))),
            _ => return Err(Refusal::BadFormat),
        };
        let found = Found { ask, result };
        found.check()?;
        Ok(found)
    }

    fn check(&self) -> Result<(), Refusal> {
        match &self.result {
            Err(miss) => {
                rule(miss.outcome != Outcome::Ok)?;
                rule(miss.retry.is_none() || miss.outcome == Outcome::RegistryLimit)?;
                miss.retry.map_or(Ok(()), |n| in_range(n, 1, MAX_RETRY))
            }
            Ok(said) => {
                rule(said.kind() == self.ask)?;
                match said {
                    // By number, the one of TCP first, and each once.
                    Said::About(about) => rule(about.ports.is_sorted_by(|a, b| a < b)),
                    _ => Ok(()),
                }
            }
        }
    }

    /// Writes the answer in its one canonical form.
    ///
    /// # Errors
    /// `too_large` for more than an answer holds, and `bad_format` for a value that its type does not allow or that is
    /// not in its place.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Refusal> {
        self.check()?;
        let mut doc = Document::new();
        doc.set("ask", Value::Name(self.ask.as_str().to_owned()));
        let outcome = self
            .result
            .as_ref()
            .map_or_else(|m| m.outcome, |_| Outcome::Ok);
        doc.set("result", Value::Code(outcome.as_str().to_owned()));
        match &self.result {
            Err(miss) => put_opt(&mut doc, "retry", miss.retry.map(Value::Uint)),
            Ok(Said::Digest(digest)) => doc.set("digest", Value::Digest(*digest)),
            Ok(Said::Tags { left_out, tags }) => {
                put_opt(
                    &mut doc,
                    "left_out",
                    (*left_out > 0).then_some(Value::Uint(*left_out)),
                );
                for tag in tags {
                    doc.line("tag", Value::Tag(tag.clone()));
                }
            }
            Ok(Said::About(about)) => about.put(&mut doc),
        }
        sw_text::write(&doc, &FOUND_SCHEMA)
    }
}

/// A tag and its content, and when this server first saw the two together: `<tag> <digest> <time>`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Sighting {
    /// The tag.
    pub tag: String,
    /// The content.
    pub digest: [u8; 32],
    /// By this server's own clock.
    pub first: u64,
}

impl Row for Sighting {
    fn read(parts: &[Value]) -> Option<Sighting> {
        Some(Sighting {
            tag: part_text(parts.first())?,
            digest: *parts.get(1)?.as_digest()?,
            first: parts.get(2)?.as_time()?,
        })
    }

    fn parts(&self) -> Vec<Value> {
        vec![
            Value::Tag(self.tag.clone()),
            Value::Digest(self.digest),
            Value::Time(self.first),
        ]
    }
}

/// What this server saw of one source.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Versions {
    /// The registry and the path in it, as people approved it.
    pub source: Source,
    /// When it last looked.
    pub looked: u64,
    /// How the last look ended.
    pub code: Outcome,
    /// What it saw, by the bytes of the lines.
    pub seen: Vec<Sighting>,
}

const SEEN: Type = Type::Row(&[
    Cell::Is(Scalar::Tag),
    Cell::Is(Scalar::Digest),
    Cell::Is(Scalar::Time),
]);

const VERSIONS_FIELDS: [Field<'static>; 4] = [
    Field::required("source", Type::SOURCE),
    Field::required("looked", Type::TIME),
    Field::required("code", Type::CODE),
    Field::optional("seen", SEEN).repeated(Order::Sorted, MAX_SEEN),
];

/// The format of what a server saw.
pub const VERSIONS_SCHEMA: Schema<'static> =
    Schema::new("starwalk-versions", 1, &VERSIONS_FIELDS, &[])
        .with_max_bytes(131_072)
        .with_max_lines(512);

impl Versions {
    /// Reads what a server saw.
    ///
    /// # Errors
    /// `too_large`, `bad_version` and `bad_format`.
    pub fn parse(bytes: &[u8]) -> Result<Versions, Refusal> {
        let doc = sw_text::parse(bytes, &VERSIONS_SCHEMA)?;
        let versions = Versions {
            source: source(&doc)?,
            looked: time(&doc, "looked")?,
            code: word(&doc, "code")?,
            seen: rows(&doc, "seen")?,
        };
        versions.check()?;
        Ok(versions)
    }

    fn check(&self) -> Result<(), Refusal> {
        // There is one first time for a tag with its content.
        rule(all_differ(self.seen.iter().map(|s| (&s.tag, s.digest))))
    }

    /// Writes it in its one canonical form.
    ///
    /// # Errors
    /// `too_large` for more than [`MAX_SEEN`] lines, and `bad_format` for lines that are not in order.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Refusal> {
        self.check()?;
        let mut doc = Document::new();
        doc.set("source", Value::Source(self.source.clone()));
        doc.set("looked", Value::Time(self.looked));
        doc.set("code", Value::Code(self.code.as_str().to_owned()));
        doc.put_rows("seen", &self.seen);
        sw_text::write(&doc, &VERSIONS_SCHEMA)
    }
}

/// Every line of a key that repeats. A value of another type than the schema says is our fault, and never left out.
fn each<T>(doc: &Document, key: &str, of: impl Fn(&Value) -> Option<T>) -> Result<Vec<T>, Refusal> {
    doc.all(key)
        .map(|value| of(value).ok_or(Refusal::Internal))
        .collect()
}

fn source(doc: &Document) -> Result<Source, Refusal> {
    doc.get("source")
        .and_then(Value::as_source)
        .cloned()
        .ok_or(Refusal::Internal)
}

#[cfg(test)]
mod tests {
    use super::super::Word;
    use super::{About, FOUND_SCHEMA, Found, Kind, MAX_TAGS, Miss, Outcome, Said};
    use sw_text::{InnerPort, Refusal};

    fn tags(count: usize, long: usize) -> Found {
        Found {
            ask: Kind::Tags,
            result: Ok(Said::Tags {
                left_out: 0,
                tags: (0..count).map(|n| format!("{n:0long$}")).collect(),
            }),
        }
    }

    #[test]
    fn the_words_stand_in_their_order() {
        let sorted = |all: Vec<&str>| all.is_sorted_by(|a, b| a < b);
        assert!(sorted(Outcome::ALL.iter().map(|w| w.word()).collect()));
        assert!(sorted(Kind::ALL.iter().map(|w| w.word()).collect()));
    }

    #[test]
    fn an_answer_holds_so_many_tags_and_no_more() {
        let full = tags(MAX_TAGS, 5).to_bytes().unwrap();
        assert_eq!(Found::parse(&full), Ok(tags(MAX_TAGS, 5)));
        assert_eq!(tags(MAX_TAGS + 1, 5).to_bytes(), Err(Refusal::TooLarge));
        // Long names reach the limit in bytes first.
        const { assert!(FOUND_SCHEMA.max_bytes < MAX_TAGS * 100) };
        assert_eq!(tags(MAX_TAGS, 100).to_bytes(), Err(Refusal::TooLarge));
    }

    #[test]
    fn what_an_image_says_is_read_again() {
        let mut about = About {
            ports: vec![InnerPort {
                port: 53,
                udp: true,
            }],
            folders: vec!["/data".to_owned()],
            made: Some(1_798_900_000),
            size_mb: Some(109),
            user: Some("postgres:70".to_owned()),
            health: true,
            link: Some("https://github.com/docker-library/postgres".to_owned()),
        };
        let found = |about: &About| Found {
            ask: Kind::About,
            result: Ok(Said::About(Box::new(about.clone()))),
        };
        for about in [&about, &About::default()] {
            let bytes = found(about).to_bytes().unwrap();
            assert_eq!(Found::parse(&bytes), Ok(found(about)));
        }
        // A sentence has no place in it.
        about.user = Some("call us now".to_owned());
        assert!(found(&about).to_bytes().is_err());
    }

    #[test]
    fn nothing_that_does_not_fit_is_written() {
        let wrong = |ask, result| Found { ask, result }.to_bytes().is_err();
        let miss = |outcome, retry| Err(Miss { outcome, retry });
        assert!(wrong(Kind::Tags, Ok(Said::Digest([1; 32]))));
        assert!(wrong(Kind::Tags, miss(Outcome::Ok, None)));
        assert!(wrong(Kind::Tags, miss(Outcome::Unreachable, Some(5))));
        assert!(wrong(Kind::Tags, miss(Outcome::RegistryLimit, Some(0))));
        assert!(!wrong(Kind::Tags, miss(Outcome::RegistryLimit, Some(1))));
    }
}
