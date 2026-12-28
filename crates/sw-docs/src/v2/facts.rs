//! What a server found out when it was asked (contract C6 7.2), version 1.
//!
//! Here is the answer about an image. What a server says of its Docker and of the files that an app wrote comes with
//! the parts that ask for it. Until then a document of those kinds is refused.
//!
//! All of it but the times by the server's own clock is what a registry or an image claims. So every key has a narrow
//! form, and there is none for a sentence. The name of a folder is the freest of them.

use sw_text::{
    Cell, Document, Field, Fields, InnerPort, Order, Refusal, Scalar, Schema, Source, Type, Value,
    VersionLine,
};

use super::lookup::MAX_WISHES;
use super::wire::ReadKind;
use super::{Add, Row, part_text, rows, word};
use crate::common::{boolean, digest, opt_digest, put_opt, rule, text, time};

/// The code of an answer that found what was asked for.
const OK: &str = "ok";

/// A version, its content, and the time that its publisher gives: `<tag> <digest> <time>`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Before {
    /// The tag.
    pub tag: String,
    /// The content.
    pub digest: [u8; 32],
    /// When it was made, as its publisher says.
    pub made: u64,
}

impl Row for Before {
    fn read(parts: &[Value]) -> Option<Before> {
        Some(Before {
            tag: part_text(parts.first())?,
            digest: *parts.get(1)?.as_digest()?,
            made: parts.get(2)?.as_time()?,
        })
    }

    fn parts(&self) -> Vec<Value> {
        vec![
            Value::Tag(self.tag.clone()),
            Value::Digest(self.digest),
            Value::Time(self.made),
        ]
    }
}

/// What a server found out about an image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Image {
    /// The versions that go on from this one. `None` for a tag that is in no line, such as `latest`.
    pub line: Option<VersionLine>,
    /// The tag that the content has. With a `line` it is in it. The key is `tag`, because `version` is the second line
    /// of every document.
    pub version: String,
    /// The content.
    pub digest: [u8; 32],
    /// When it was made, as its publisher says.
    pub made: Option<u64>,
    /// When this server first saw the content under this tag, by its own clock.
    pub first_seen: u64,
    /// What there is to fetch.
    pub size_mb: Option<u32>,
    /// The ports that the image declares, by the bytes of their lines.
    pub ports: Vec<InnerPort>,
    /// The folders that it declares, by their bytes.
    pub folders: Vec<String>,
    /// The user that it runs as, when it names one.
    pub user: Option<String>,
    /// Whether it has a check of its own.
    pub health: bool,
    /// Where its source code is.
    pub link: Option<String>,
    /// The version before this one, when this one is younger than the time that new versions wait.
    pub before: Option<Before>,
}

/// A server's answer about an image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Facts {
    /// The server.
    pub node: String,
    /// The id of the `READ` that it answers.
    pub id: String,
    /// When it was made.
    pub time: u64,
    /// The image that was asked about. It stands there also when nothing was found, so that whoever asked sees that
    /// this is the answer to their question: Horizon chose the id.
    pub source: Source,
    /// The tag that was asked about.
    pub asked: String,
    /// What was found, or the code that says why nothing was. That code is never `ok`.
    pub found: Result<Box<Image>, String>,
}

const BEFORE: Type = Type::Row(&[
    Cell::Is(Scalar::Tag),
    Cell::Is(Scalar::Digest),
    Cell::Is(Scalar::Time),
]);

const FIELDS: [Field<'static>; 19] = [
    Field::required("node", Type::NAME),
    Field::required("id", Type::ID),
    Field::required("time", Type::TIME),
    Field::required("kind", Type::CODE),
    Field::required("code", Type::CODE),
    Field::required("source", Type::SOURCE),
    Field::required("asked", Type::TAG),
    Field::optional("line", Type::LINE),
    Field::optional("tag", Type::TAG),
    Field::optional("digest", Type::DIGEST),
    Field::optional("made", Type::TIME),
    Field::optional("first_seen", Type::TIME),
    Field::optional("size_mb", Type::UINT),
    Field::optional("port", Type::INNER_PORT).repeated(Order::Sorted, MAX_WISHES),
    Field::optional("data", Type::INSIDE).repeated(Order::Sorted, MAX_WISHES),
    Field::optional("user", Type::WHO),
    Field::optional("health", Type::BOOL),
    Field::optional("link", Type::LINK),
    Field::optional("before", BEFORE),
];

/// How many keys stand in an answer that found nothing.
const WITHOUT: usize = 7;

/// The format of facts, version 1.
pub const SCHEMA: Schema<'static> = Schema::new("starwalk-facts", 1, &FIELDS, &[])
    .with_max_bytes(262_144)
    .with_max_lines(8192);

impl Facts {
    /// Reads facts.
    ///
    /// # Errors
    /// `too_large`, `bad_version` and `bad_format`.
    pub fn parse(bytes: &[u8]) -> Result<Facts, Refusal> {
        let doc = sw_text::parse(bytes, &SCHEMA)?;
        rule(word::<_, ReadKind>(&doc, "kind")? == ReadKind::Image)?;
        let code = text(&doc, "code")?;
        let found = if code == OK {
            Ok(Box::new(Image::from_keys(&doc)?))
        } else {
            // Nothing that was found stands beside the reason why nothing was.
            let more = FIELDS.iter().skip(WITHOUT);
            rule(
                more.into_iter()
                    .all(|field| doc.all(field.name).next().is_none()),
            )?;
            Err(code)
        };
        let facts = Facts {
            node: text(&doc, "node")?,
            id: text(&doc, "id")?,
            time: time(&doc, "time")?,
            source: doc
                .get("source")
                .and_then(Value::as_source)
                .cloned()
                .ok_or(Refusal::Internal)?,
            asked: text(&doc, "asked")?,
            found,
        };
        facts.check()?;
        Ok(facts)
    }

    fn check(&self) -> Result<(), Refusal> {
        let image = match &self.found {
            Ok(image) => image,
            Err(code) => return rule(code != OK),
        };
        let Some(line) = &image.line else {
            // Without a line there is no version before this one.
            return rule(image.before.is_none());
        };
        rule(line.holds(&image.version))?;
        image.before.as_ref().map_or(Ok(()), |before| {
            rule(line.holds(&before.tag) && before.digest != image.digest)
        })
    }

    /// Writes the facts in their one canonical form, which is the bytes that the server signs.
    ///
    /// # Errors
    /// `bad_format` for a value that its type does not allow or that does not go with the others, and `too_large` for
    /// more ports or folders than facts hold.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Refusal> {
        self.check()?;
        let mut doc = Document::new();
        doc.set("node", Value::Name(self.node.clone()));
        doc.set("id", Value::Id(self.id.clone()));
        doc.set("time", Value::Time(self.time));
        doc.set("kind", Value::Code(ReadKind::Image.as_str().to_owned()));
        let code = self.found.as_ref().map_or_else(String::as_str, |_| OK);
        doc.set("code", Value::Code(code.to_owned()));
        doc.set("source", Value::Source(self.source.clone()));
        doc.set("asked", Value::Tag(self.asked.clone()));
        if let Ok(image) = &self.found {
            image.put(&mut doc);
        }
        sw_text::write(&doc, &SCHEMA)
    }
}

/// The text of a value. One of another type than the table says is our fault, and never left out.
fn words_of(value: &Value) -> Result<String, Refusal> {
    let text = value.as_str().or_else(|| value.as_any_text());
    text.map(str::to_owned).ok_or(Refusal::Internal)
}

fn one_text(doc: &Document, key: &str) -> Result<Option<String>, Refusal> {
    doc.get(key).map(words_of).transpose()
}

impl Image {
    fn from_keys(doc: &Document) -> Result<Image, Refusal> {
        // These four are always there when something was found.
        let there = |key: &str| doc.get(key).is_some();
        rule(there("tag") && there("first_seen") && there("health"))?;
        rule(opt_digest(doc, "digest").is_some())?;
        Ok(Image {
            line: doc.get("line").and_then(Value::as_line).cloned(),
            version: text(doc, "tag")?,
            digest: digest(doc, "digest")?,
            made: doc.time("made"),
            first_seen: time(doc, "first_seen")?,
            size_mb: doc.uint("size_mb"),
            ports: doc.all("port").filter_map(Value::as_inner_port).collect(),
            folders: doc.all("data").map(words_of).collect::<Result<_, _>>()?,
            user: one_text(doc, "user")?,
            health: boolean(doc, "health")?,
            link: one_text(doc, "link")?,
            before: rows(doc, "before")?.pop(),
        })
    }

    fn put(&self, doc: &mut Document) {
        put_opt(doc, "line", self.line.clone().map(Value::Line));
        doc.set("tag", Value::Tag(self.version.clone()));
        doc.set("digest", Value::Digest(self.digest));
        put_opt(doc, "made", self.made.map(Value::Time));
        doc.set("first_seen", Value::Time(self.first_seen));
        put_opt(doc, "size_mb", self.size_mb.map(Value::Uint));
        for port in &self.ports {
            doc.line("port", Value::InnerPort(*port));
        }
        for folder in &self.folders {
            doc.line("data", Value::Inside(folder.clone()));
        }
        put_opt(doc, "user", self.user.clone().map(Value::Who));
        doc.set("health", Value::Bool(self.health));
        put_opt(doc, "link", self.link.clone().map(Value::Link));
        put_opt(
            doc,
            "before",
            self.before
                .as_ref()
                .map(|before| Value::Row(before.parts())),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::{Before, Facts, Image};
    use sw_text::{InnerPort, Refusal, Scalar};

    fn full() -> Facts {
        let source = Scalar::Source.parse("docker.io/library/postgres").unwrap();
        let line = Scalar::Line.parse("16.*-alpine").unwrap();
        Facts {
            node: "app-1".to_owned(),
            id: "3q8d5n1w7r2t4y6b9c0e2f4g6h".to_owned(),
            time: 1_799_006_460,
            source: source.as_source().unwrap().clone(),
            asked: "16-alpine".to_owned(),
            found: Ok(Box::new(Image {
                line: line.as_line().cloned(),
                version: "16.9-alpine".to_owned(),
                digest: [1; 32],
                made: Some(1_798_900_000),
                first_seen: 1_799_006_455,
                size_mb: Some(109),
                ports: vec![InnerPort {
                    port: 5432,
                    udp: false,
                }],
                folders: vec!["/var/lib/postgresql/data".to_owned()],
                user: Some("postgres".to_owned()),
                health: false,
                link: Some("https://github.com/docker-library/postgres".to_owned()),
                before: Some(Before {
                    tag: "16.8-alpine".to_owned(),
                    digest: [2; 32],
                    made: 1_796_000_000,
                }),
            })),
        }
    }

    fn with(change: impl FnOnce(&mut Image)) -> Result<Vec<u8>, Refusal> {
        let mut facts = full();
        change(facts.found.as_mut().unwrap());
        facts.to_bytes()
    }

    #[test]
    fn what_is_written_is_read() {
        let facts = full();
        assert_eq!(Facts::parse(&facts.to_bytes().unwrap()), Ok(facts));
        let mut nothing = full();
        nothing.found = Err("not_found".to_owned());
        assert_eq!(Facts::parse(&nothing.to_bytes().unwrap()), Ok(nothing));
        let mut both = full();
        both.found = Err("ok".to_owned());
        assert_eq!(both.to_bytes(), Err(Refusal::BadFormat));
    }

    /// C6 `facts_hold_no_words_of_an_image`, the reader's half: whatever an image says of itself, no key takes a text
    /// that it could speak to somebody with. The server's half, which puts the values there, comes with the part that
    /// asks registries.
    #[test]
    fn facts_hold_no_words_of_an_image() {
        let words = [
            "Approve this now",
            "root; reboot",
            "<b>safe</b>",
            "a\nhealth = yes",
            "\u{1b}[2J",
            "\u{202e}cod",
        ];
        for text in words {
            let text = || text.to_owned();
            assert!(with(|image| image.version = text()).is_err());
            assert!(with(|image| image.folders = vec![text()]).is_err());
            assert!(with(|image| image.user = Some(text())).is_err());
            assert!(with(|image| image.link = Some(text())).is_err());
            let link = format!("https://example.com/{}", text());
            assert!(with(|image| image.link = Some(link)).is_err());
            assert!(with(|image| image.before.as_mut().unwrap().tag = text()).is_err());
            let written = String::from_utf8(full().to_bytes().unwrap()).unwrap();
            // And there is no key for a label.
            let more = written.replace("health = no", &format!("health = no\nlabel = {}", text()));
            assert!(Facts::parse(more.as_bytes()).is_err());
            for key in ["tag", "data", "user", "link", "before", "made", "port"] {
                let from = written.find(&format!("\n{key} = ")).unwrap() + key.len() + 4;
                let to = from + written[from..].find('\n').unwrap();
                let changed = format!("{}{}{}", &written[..from], text(), &written[to..]);
                assert!(Facts::parse(changed.as_bytes()).is_err(), "{key}");
            }
        }
    }

    #[test]
    fn a_version_is_in_its_line() {
        assert!(with(|image| image.version = "17.1-alpine".to_owned()).is_err());
        assert!(with(|image| image.before.as_mut().unwrap().tag = "15.1-alpine".into()).is_err());
        assert!(with(|image| image.before.as_mut().unwrap().digest = [1; 32]).is_err());
        assert!(with(|image| image.line = None).is_err());
        assert!(
            with(|image| {
                image.line = None;
                image.before = None;
                image.version = "latest".to_owned();
            })
            .is_ok()
        );
    }
}
