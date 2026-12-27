//! The text format of contract C1 (docs/contracts/conventions.md), version 1.
//!
//! A strict reader and writer. Every input has one canonical form, and anything else is refused.
//!
//! # The format
//!
//! A document is ASCII lines of `key = value`, then sections `[kind name]` that follow an empty
//! line. The first two lines are `format` and `version`. The keys of a format come in a fixed
//! order, so a format is data: a [`Schema`] lists its keys with their types, its section kinds
//! and its own limits. A key may repeat, in an order that its [`Field`] names. [`parse`] reads a
//! document under a schema and refuses anything that is not in the one canonical form.
//! [`write`](fn@write) gives that form.
//!
//! # What is here
//!
//! * [`Refusal`]: the codes of C1 section 7. A refusal never holds text from the sender.
//! * [`Type`], [`Scalar`] and [`Value`]: every type of C1 3.4, each checked on its own by
//!   [`Type::parse`], and held in typed form. [`Cell`] is one part of a value that is a row.
//! * [`VersionLine`]: which versions an app may take, and which of two is the higher one (C1 3.4.2).
//! * [`Schema`], [`Field`], [`Repeat`], [`Order`] and [`SectionKind`]: a format as data.
//! * [`Document`], [`Section`] and [`Fields`]: a document in memory, with typed reading.
//! * [`parse`], [`write`](fn@write), [`read_limited`] and [`read_document`]: the reader and the writer.
//! * [`base64`]: the canonical base64 that the `pubkey` and `keyfp` types use, and [`fuzz`]: the entry
//!   points of the fuzz targets `text_parse`, `string` and `line`.
//! * The limits of C1 3.6 as constants.
//!
//! # Example
//!
//! ```
//! use sw_text::{parse, write, Field, Fields, Schema, Type};
//!
//! const FIELDS: [Field<'static>; 2] =
//!     [Field::required("node", Type::NAME), Field::optional("port", Type::PORT)];
//! let schema = Schema::new("starwalk-example", 1, &FIELDS, &[]);
//!
//! let bytes = b"format = starwalk-example\nversion = 1\nnode = web-1\nport = 8080\n";
//! let doc = parse(bytes, &schema)?;
//! assert_eq!(doc.string("node"), Some("web-1"));
//! assert_eq!(write(&doc, &schema)?, bytes);
//!
//! // One space too many, and the document is refused. Nothing is repaired.
//! let spaced = b"format = starwalk-example\nversion = 1\nnode = web-1 \n";
//! assert!(parse(spaced, &schema).is_err());
//! # Ok::<(), sw_text::Refusal>(())
//! ```

pub mod base64;
mod document;
pub mod fuzz;
mod limits;
mod parse;
mod pubkey;
mod refusal;
mod rules;
mod schema;
mod string;
mod types;
mod version_line;
mod write;

pub use document::{Document, Fields, Section};
pub use limits::{
    HIGHEST_DOCUMENT_LINES, HIGHEST_LINE_BYTES, MAX_DOCUMENT_BYTES, MAX_DOCUMENT_LINES,
    MAX_LINE_BYTES, MAX_LIST_ITEMS, MAX_SIGNATURE_FILE_BYTES, MAX_SIGNATURES, MAX_STRING_CHARS,
    MAX_VALUE_CHARS,
};
pub use parse::{parse, read_document, read_limited, refused_at};
pub use pubkey::{KeyKind, Point, PublicKey};
pub use refusal::Refusal;
pub use schema::{Field, Order, Repeat, Schema, SectionKind};
pub use types::{Cell, Health, Image, InnerPort, Scalar, Source, Subnet, Type, Value};
pub use version_line::VersionLine;
pub use write::write;
