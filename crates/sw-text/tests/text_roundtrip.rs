#![cfg(test)]
//! `text_roundtrip` (C1 section 10): whatever the parser accepts, the writer reproduces byte for
//! byte.
//!
//! Two kinds of input, both from a small seeded generator that is written here and uses only
//! `std`:
//!
//! 1. Documents built from typed values, under a rich fixed format and under random formats. They
//!    are written, read back, compared, and written again.
//! 2. Mutations of those documents: a flipped byte, a deleted line, a swapped pair, a duplicated
//!    line. Most are refused. Every one that is accepted must be written back byte for byte.

use std::collections::BTreeSet;
use std::io::Write;
use std::net::{Ipv4Addr, SocketAddrV4};

use sw_text::{
    Cell, Document, Field, Fields, Health, Image, InnerPort, Order, PublicKey, Refusal, Repeat,
    Scalar, Schema, Section, SectionKind, Source, Subnet, Type, Value, VersionLine, parse, write,
};

/// splitmix64: a few lines, good enough to drive a test, and the same on every machine.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// A number from 0 to `n` minus one.
    fn below(&mut self, n: usize) -> usize {
        let n = u64::try_from(n.max(1)).unwrap_or(1);
        usize::try_from(self.next() % n).unwrap_or(0)
    }

    /// A number from `low` to `high`, both included.
    fn range(&mut self, low: usize, high: usize) -> usize {
        low + self.below(high - low + 1)
    }

    fn chance(&mut self, one_in: usize) -> bool {
        self.below(one_in) == 0
    }

    fn byte(&mut self) -> u8 {
        u8::try_from(self.next() & 0xff).unwrap_or(0)
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        let at = self.below(items.len());
        items.get(at).unwrap()
    }

    fn pick_char(&mut self, set: &str) -> char {
        char::from(*self.pick(set.as_bytes()))
    }

    fn string(&mut self, len: usize, set: &str) -> String {
        (0..len).map(|_| self.pick_char(set)).collect()
    }
}

const LOWER: &str = "abcdefghijklmnopqrstuvwxyz";
const NAME_FIRST: &str = "abcdefghijklmnopqrstuvwxyz0123456789";
const NAME_REST: &str = "abcdefghijklmnopqrstuvwxyz0123456789-";
const CROCKFORD: &str = "0123456789abcdefghjkmnpqrstvwxyz";
const PATH_CHARS: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._~/-";
const SEGMENT_REST: &str = "abcdefghijklmnopqrstuvwxyz0123456789._-";
const LETTERS: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
const OPEN: &str = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-";

/// Rows of the shapes that the contracts use: a time at the end, a choice, a dash, and a path with spaces.
const ROWS: [&[Cell]; 4] = [
    &[Cell::Is(Scalar::Name), Cell::Is(Scalar::Time)],
    &[
        Cell::Is(Scalar::Name),
        Cell::Either(Scalar::Registry, Scalar::Source),
        Cell::OrDash(Scalar::Digest),
        Cell::OrDash(Scalar::Tag),
    ],
    &[Cell::Is(Scalar::Code), Cell::Is(Scalar::Inside)],
    &[
        Cell::Is(Scalar::Alias),
        Cell::Is(Scalar::InnerPort),
        Cell::Is(Scalar::Folder),
    ],
];

fn gen_name(r: &mut Rng) -> String {
    let len = if r.chance(4) {
        r.range(1, 40)
    } else {
        r.range(1, 12)
    };
    let mut s = r.string(1, NAME_FIRST);
    s.push_str(&r.string(len - 1, NAME_REST));
    s
}

fn gen_uint(r: &mut Rng) -> u32 {
    match r.below(6) {
        0 => *r.pick(&[0, 1, 9, 10, 99, 100, u32::MAX, u32::MAX - 1]),
        1 => u32::try_from(r.below(1000)).unwrap_or(0),
        _ => u32::try_from(r.next() & 0xffff_ffff).unwrap_or(0),
    }
}

fn gen_dns(r: &mut Rng) -> String {
    let labels = r.range(1, 4);
    let mut parts: Vec<String> = Vec::new();
    for i in 0..labels {
        let len = r.range(1, 20);
        let mut label = if i + 1 == labels {
            r.string(1, LOWER)
        } else {
            r.string(1, NAME_FIRST)
        };
        if len > 2 {
            label.push_str(&r.string(len - 2, NAME_REST));
        }
        if len > 1 {
            label.push_str(&r.string(1, NAME_FIRST));
        }
        parts.push(label);
    }
    parts.join(".")
}

fn gen_registry(r: &mut Rng) -> String {
    let mut s = gen_dns(r);
    if r.chance(2) {
        s.push_str(&format!(":{}", r.range(1, 65535)));
    }
    s
}

fn gen_digest(r: &mut Rng) -> [u8; 32] {
    let mut d = [0u8; 32];
    d.iter_mut().for_each(|b| *b = r.byte());
    d
}

fn gen_text(r: &mut Rng) -> String {
    let len = if r.chance(4) {
        r.range(1, 200)
    } else {
        r.range(1, 30)
    };
    let printable: String = (0x20u8..=0x7e).map(char::from).collect();
    let mut s = r.string(len, &printable);
    if s.starts_with(' ') {
        s.replace_range(..1, "a");
    }
    if s.ends_with(' ') {
        s.replace_range(s.len() - 1.., "z");
    }
    s
}

/// Any text: plain characters most of the time, and now and then one that needs an escape.
fn gen_any_text(r: &mut Rng) -> String {
    let len = r.range(0, 25);
    let mut out = String::new();
    while out.chars().count() < len {
        out.push(match r.below(8) {
            0 => *r.pick(&['\\', '\n', '\t', ' ', '\r', '"', '{', '\u{7f}', '\u{1}']),
            1 => match char::from_u32(u32::try_from(r.below(0x11_0000)).unwrap_or(0)) {
                Some('\0') | None => '\u{e9}',
                Some(c) => c,
            },
            _ => char::from(u8::try_from(r.range(0x20, 0x7e)).unwrap_or(b'a')),
        });
    }
    out
}

/// A path of one to four parts, each any text without a slash. `banned` is what else it cannot hold.
fn gen_path(r: &mut Rng, banned: &[char]) -> String {
    let parts: Vec<String> = (0..r.range(1, 4))
        .map(|_| {
            let mut part = gen_any_text(r);
            part.retain(|c| c != '/' && !banned.contains(&c));
            if matches!(part.as_str(), "" | "." | ".." | "proc" | "sys" | "dev") {
                part.push('x');
            }
            part
        })
        .collect();
    format!("/{}", parts.join("/"))
}

/// A line with at most eight stars: a star or some plain text, then a separator, and so on.
fn gen_line(r: &mut Rng) -> VersionLine {
    let parts: Vec<String> = (0..r.range(1, 5))
        .map(|_| match r.below(4) {
            0 => {
                let len = r.range(1, 6);
                r.string(len, LETTERS)
            }
            1 => r.range(0, 2026).to_string(),
            2 => "v*".to_owned(),
            _ => "*".to_owned(),
        })
        .collect();
    VersionLine::parse(&parts.join(if r.chance(3) { "-" } else { "." })).unwrap()
}

/// One character of `first`, and up to `more` of the open set.
fn gen_open(r: &mut Rng, first: &str, more: usize) -> String {
    let len = if r.chance(8) {
        more
    } else {
        r.range(0, more.min(12))
    };
    let mut s = r.string(1, first);
    s.push_str(&r.string(len, OPEN));
    s
}

fn gen_source(r: &mut Rng) -> Source {
    let segments = r.range(1, 3);
    let path: Vec<String> = (0..segments)
        .map(|_| {
            let len = r.range(1, 30);
            let mut seg = r.string(1, NAME_FIRST);
            if len > 2 {
                seg.push_str(&r.string(len - 2, SEGMENT_REST));
            }
            if len > 1 {
                seg.push_str(&r.string(1, NAME_FIRST));
            }
            // One separator, two `_`, or any number of `-`: another run of them is refused.
            let mut run = String::new();
            seg.retain(|c| {
                if !matches!(c, '.' | '_' | '-') {
                    run.clear();
                    return true;
                }
                run.push(c);
                let keep =
                    matches!(run.as_str(), "." | "_" | "__") || run.chars().all(|c| c == '-');
                if !keep {
                    run.pop();
                }
                keep
            });
            seg
        })
        .collect();
    Source {
        registry: gen_registry(r),
        path: path.join("/"),
    }
}

fn gen_address(r: &mut Rng) -> Ipv4Addr {
    let bits = u32::try_from(r.next() & u64::from(u32::MAX)).unwrap_or(0);
    Ipv4Addr::from(bits)
}

fn gen_scalar(r: &mut Rng, scalar: Scalar) -> Value {
    match scalar {
        Scalar::Name => Value::Name(gen_name(r)),
        Scalar::Id => {
            let mut s = r.string(1, "01234567");
            s.push_str(&r.string(25, CROCKFORD));
            Value::Id(s)
        }
        Scalar::Digest => Value::Digest(gen_digest(r)),
        Scalar::Uint => Value::Uint(gen_uint(r)),
        Scalar::Time => Value::Time(if r.chance(5) {
            *r.pick(&[1, 9, 10, 99_999_999_999])
        } else {
            r.next() % 99_999_999_999 + 1
        }),
        Scalar::Bool => Value::Bool(r.chance(2)),
        Scalar::Port => Value::Port(u16::try_from(r.range(1, 65535)).unwrap_or(1)),
        Scalar::Text => Value::Text(gen_text(r)),
        Scalar::Registry => Value::Registry(gen_registry(r)),
        Scalar::Image => {
            let Source { registry, path } = gen_source(r);
            Value::Image(Image {
                registry,
                path,
                digest: gen_digest(r),
            })
        }
        Scalar::Source => Value::Source(gen_source(r)),
        Scalar::String => Value::String(gen_any_text(r)),
        Scalar::Tag => Value::Tag(gen_open(r, &format!("{LETTERS}0123456789_"), 127)),
        Scalar::Line => Value::Line(gen_line(r)),
        Scalar::Dockerid => Value::Dockerid(gen_digest(r)),
        Scalar::Alias => Value::Alias(gen_open(r, &format!("{LETTERS}0123456789"), 62)),
        Scalar::Setting => Value::Setting(gen_open(r, &format!("{LETTERS}_"), 127)),
        Scalar::Inside => Value::Inside(gen_path(r, &[':', ','])),
        Scalar::Folder => Value::Folder(gen_path(r, &[])),
        Scalar::Who => {
            let one = |r: &mut Rng| {
                if r.chance(2) {
                    return gen_uint(r).to_string();
                }
                let mut name = gen_open(r, &format!("{LETTERS}0123456789_"), 31);
                // Digits alone are a number, and that has a form of its own.
                if name.bytes().all(|c| c.is_ascii_digit()) {
                    name.replace_range(..1, "u");
                }
                name
            };
            let user = one(r);
            Value::Who(if r.chance(2) {
                format!("{user}:{}", one(r))
            } else {
                user
            })
        }
        Scalar::Link => {
            let len = r.range(0, 40);
            let (host, path) = (gen_dns(r), r.string(len, PATH_CHARS));
            Value::Link(format!("https://{host}/{path}"))
        }
        Scalar::Moment => Value::Moment(
            r.next() % 99_999_999_999 + 1,
            u16::try_from(r.range(0, 999)).unwrap_or(0),
        ),
        Scalar::Device => Value::Device(format!("/dev{}", gen_path(r, &[]))),
        Scalar::InnerPort => Value::InnerPort(InnerPort {
            port: u16::try_from(r.range(1, 65535)).unwrap_or(1),
            udp: r.chance(2),
        }),
        Scalar::Label => {
            let len = r.range(1, 128);
            Value::Label(r.string(len, &format!("{LETTERS}0123456789._/[]-")))
        }
        Scalar::Workdir if r.chance(4) => Value::Inside("/".to_owned()),
        Scalar::Workdir => Value::Inside(gen_path(r, &[':', ','])),
        Scalar::Route => {
            let len = r.range(0, 199);
            Value::Route(format!("/{}", r.string(len, PATH_CHARS)))
        }
        Scalar::Signal => {
            let len = r.range(1, 10);
            Value::Signal(format!(
                "SIG{}",
                r.string(len, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
            ))
        }
        Scalar::Subnet => Value::Subnet(Subnet {
            address: gen_address(r),
            bits: u8::try_from(r.range(1, 32)).unwrap_or(1),
        }),
        Scalar::Endpoint => Value::Endpoint(SocketAddrV4::new(
            gen_address(r),
            u16::try_from(r.range(1, 65535)).unwrap_or(1),
        )),
        Scalar::Keyfp => Value::Keyfp(gen_digest(r)),
        Scalar::Code => {
            let len = r.range(1, 32);
            let mut s = r.string(1, LOWER);
            s.push_str(&r.string(len - 1, "abcdefghijklmnopqrstuvwxyz_"));
            Value::Code(s)
        }
        Scalar::Version => {
            let part = |r: &mut Rng| u16::try_from(r.range(0, 9999)).unwrap_or(0);
            Value::Version(part(r), part(r), part(r))
        }
        Scalar::Host => {
            if r.chance(2) {
                Value::Host(format!(
                    "{}.{}.{}.{}",
                    r.range(0, 255),
                    r.range(0, 255),
                    r.range(0, 255),
                    r.range(0, 255)
                ))
            } else {
                Value::Host(gen_dns(r))
            }
        }
        Scalar::Pubkey => {
            let key = gen_digest(r);
            let key = if r.chance(2) {
                PublicKey::software(key)
            } else {
                let app_len = r.range(1, 40);
                let printable: String = (0x20u8..=0x7e).map(char::from).collect();
                PublicKey::hardware(key, &r.string(app_len, &printable))
            };
            Value::Pubkey(key.unwrap())
        }
        Scalar::Health => {
            if r.chance(3) {
                Value::Health(Health::Tcp)
            } else {
                let len = r.range(0, 127);
                Value::Health(Health::Http(format!("/{}", r.string(len, PATH_CHARS))))
            }
        }
    }
}

/// The items of a list: one to a few, sorted by their text with no repeats, inside 1024 characters.
fn gen_list(r: &mut Rng, scalar: Scalar) -> Vec<Value> {
    let wanted = if r.chance(8) {
        r.range(1, 64)
    } else {
        r.range(1, 5)
    };
    let mut items: Vec<(String, Value)> = Vec::new();
    for _ in 0..wanted {
        // An item cannot hold a comma or a space: they would split it.
        let value = match scalar {
            Scalar::Text => {
                let len = r.range(1, 30);
                let set: String = (0x21u8..=0x7e)
                    .filter(|b| *b != b',')
                    .map(char::from)
                    .collect();
                Value::Text(r.string(len, &set))
            }
            Scalar::String => Value::String(gen_any_text(r).replace([' ', ','], "\u{e9}")),
            Scalar::Inside | Scalar::Workdir => Value::Inside(gen_path(r, &[' ', ',', ':'])),
            Scalar::Folder => Value::Folder(gen_path(r, &[' ', ','])),
            Scalar::Device => Value::Device(format!("/dev{}", gen_path(r, &[' ', ',']))),
            _ => gen_scalar(r, scalar),
        };
        items.push((value.to_string(), value));
    }
    items.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    items.dedup_by(|a, b| a.0 == b.0);
    while items.len() > 1 && items.iter().map(|i| i.0.len() + 1).sum::<usize>() > 1024 {
        items.pop();
    }
    items.into_iter().map(|i| i.1).collect()
}

fn gen_cell(r: &mut Rng, cell: Cell) -> Value {
    match cell {
        Cell::Is(scalar) => gen_scalar(r, scalar),
        Cell::OrDash(_) if r.chance(3) => Value::Dash,
        Cell::OrDash(scalar) => gen_scalar(r, scalar),
        Cell::Either(a, b) => {
            let scalar = if r.chance(2) { a } else { b };
            gen_scalar(r, scalar)
        }
        Cell::Tight(Scalar::Device) => Value::Device(format!("/dev{}", gen_path(r, &[' ']))),
        Cell::Tight(_) => Value::Inside(gen_path(r, &[' ', ':', ','])),
        Cell::Word("-") => Value::Dash,
        Cell::Word(word) => Value::Code(word.to_owned()),
        Cell::Named(name) => gen_value(r, Type::Named(name)),
    }
}

fn gen_value(r: &mut Rng, ty: Type) -> Value {
    match ty {
        Type::Scalar(s) => gen_scalar(r, s),
        Type::List(s) => Value::List(gen_list(r, s)),
        Type::Star(_) if r.chance(4) => Value::All,
        Type::Star(s) => Value::List(gen_list(r, s)),
        Type::Set(_) if r.chance(4) => Value::Set(Vec::new()),
        Type::Set(s) => {
            let mut items = gen_list(r, s);
            // `none` is the word for no item at all, so no item is called that.
            items.retain(|item| item.to_string() != "none");
            Value::Set(items)
        }
        Type::Named(name) => {
            let name = gen_scalar(r, name).to_string();
            Value::Named(name, gen_any_text(r))
        }
        Type::Row(cells) => Value::Row(cells.iter().map(|cell| gen_cell(r, *cell)).collect()),
        Type::Forms(forms) => {
            let cells = *r.pick(forms);
            Value::Row(cells.iter().map(|cell| gen_cell(r, *cell)).collect())
        }
        Type::Choice(words) => {
            let (word, cells) = *r.pick(words);
            let mut parts = vec![Value::Name(word.to_owned())];
            parts.extend(cells.iter().map(|cell| gen_cell(r, *cell)));
            Value::Row(parts)
        }
    }
}

/// A word alone, a word with one part, and a word with a path that something stands after.
const CHOICE: Type = Type::Choice(&[
    ("alone", &[]),
    ("port", &[Cell::Is(Scalar::Port)]),
    (
        "two",
        &[Cell::Tight(Scalar::Device), Cell::Is(Scalar::Device)],
    ),
]);

/// Each word has a path as its last part, which decides the order.
const PLACES: Type = Type::Choice(&[
    ("one", &[Cell::Is(Scalar::Name), Cell::Is(Scalar::Inside)]),
    ("other", &[Cell::Is(Scalar::Uint), Cell::Is(Scalar::Folder)]),
]);

/// Forms that words tell apart. What a person types can hold the words, spaces and equals signs too.
const FORMS: Type = Type::Forms(&[
    &[
        Cell::Word("set"),
        Cell::Word("-"),
        Cell::OrDash(Scalar::Uint),
    ],
    &[
        Cell::Word("set"),
        Cell::Word("web"),
        Cell::Is(Scalar::Name),
        Cell::Named(Scalar::Setting),
    ],
    &[Cell::Word("drop"), Cell::Is(Scalar::Text)],
]);

/// The values of one key, in the order in which they stand.
fn gen_values(r: &mut Rng, field: &Field<'_>) -> Vec<Value> {
    let Some(repeat) = field.repeat else {
        return vec![gen_value(r, field.ty)];
    };
    let count = r.range(1, repeat.max.min(5));
    let mut values: Vec<Value> = (0..count).map(|_| gen_value(r, field.ty)).collect();
    if repeat.order != Order::Given {
        values.sort_by_key(|value| place(value, repeat.order));
        values.dedup_by_key(|value| place(value, repeat.order));
    }
    values
}

/// What decides the place of a value among the lines of its key.
fn place(value: &Value, order: Order) -> Vec<u8> {
    let text = match (value, order) {
        (Value::Named(name, _), Order::SortedBy(0)) => name.clone(),
        (Value::Row(parts), Order::SortedBy(part)) => parts[part].to_string(),
        _ => value.to_string(),
    };
    text.into_bytes()
}

/// Owned parts of a random format, so that a `Schema` can borrow them.
struct Parts {
    format: String,
    version: u32,
    names: Vec<String>,
    types: Vec<(Type, bool, Option<Repeat>)>,
    kinds: Vec<KindParts>,
}

/// Owned parts of one kind of section.
struct KindParts {
    kind: String,
    max: usize,
    names: Vec<String>,
    types: Vec<(Type, bool, Option<Repeat>)>,
}

fn gen_type(r: &mut Rng) -> Type {
    let scalar = *r.pick(&Scalar::ALL);
    // A key has a space in it, and a list has none, so a key cannot be listed.
    if scalar == Scalar::Pubkey {
        return Type::Scalar(scalar);
    }
    match r.below(14) {
        0..=6 => Type::Scalar(scalar),
        7..=8 => Type::List(scalar),
        // `*` means everything in a star, so it is not a star of a type that has `*` as a value.
        9 if scalar.parse("*").is_err() => Type::Star(scalar),
        9 => Type::List(scalar),
        10 => Type::Set(scalar),
        11 => Type::Named(Scalar::Setting),
        _ => Type::Row(r.pick(&ROWS)),
    }
}

/// What a key of a random format is: its type, whether it is optional, and in one of three whether it repeats.
fn gen_field(r: &mut Rng) -> (Type, bool, Option<Repeat>) {
    let ty = gen_type(r);
    let part = match ty {
        Type::Named(_) => Some(0),
        Type::Row(cells) => Some(r.below(cells.len())),
        _ => None,
    };
    let order = match (r.below(3), part) {
        (0, Some(part)) => Order::SortedBy(part),
        (1, _) => Order::Given,
        _ => Order::Sorted,
    };
    let max = r.range(1, 6);
    let repeat = r.chance(3).then_some(Repeat { order, max });
    (ty, r.chance(2), repeat)
}

fn gen_parts(r: &mut Rng, n: usize) -> Parts {
    let key = |r: &mut Rng, i: usize| {
        let len = r.range(1, 8);
        format!("{}{i}", r.string(len, LOWER))
    };
    let fields = r.range(0, 10);
    let kinds = r.range(0, 3);
    Parts {
        format: format!("starwalk-gen{n}"),
        version: u32::try_from(r.range(1, 3)).unwrap_or(1),
        names: (0..fields).map(|i| key(r, i)).collect(),
        types: (0..fields).map(|_| gen_field(r)).collect(),
        kinds: (0..kinds)
            .map(|k| {
                let count = r.range(0, 5);
                KindParts {
                    kind: kind_name(r, k),
                    max: r.range(1, 4),
                    names: (0..count).map(|i| key(r, i)).collect(),
                    types: (0..count).map(|_| gen_field(r)).collect(),
                }
            })
            .collect(),
    }
}

fn fields_of<'a>(names: &'a [String], types: &[(Type, bool, Option<Repeat>)]) -> Vec<Field<'a>> {
    names
        .iter()
        .zip(types)
        .map(|(name, (ty, optional, repeat))| {
            let field = if *optional {
                Field::optional(name, *ty)
            } else {
                Field::required(name, *ty)
            };
            match repeat {
                Some(Repeat { order, max }) => field.repeated(*order, *max),
                None => field,
            }
        })
        .collect()
}

/// A document under a format, built in canonical order: the keys in the order of the format and
/// the sections by kind and then by name.
fn gen_document(r: &mut Rng, schema: &Schema<'_>) -> Document {
    let mut doc = Document::new();
    for field in schema.fields {
        if !field.optional || r.chance(2) {
            for value in gen_values(r, field) {
                doc.add(field.name, value);
            }
        }
    }
    for kind in schema.sections {
        let count = r.range(0, kind.max.min(4));
        let names: BTreeSet<String> = (0..count).map(|_| gen_name(r)).collect();
        for name in names {
            let mut section = Section::new(kind.kind, &name);
            for field in kind.fields {
                if !field.optional || r.chance(2) {
                    for value in gen_values(r, field) {
                        section.add(field.name, value);
                    }
                }
            }
            doc.add_section(section);
        }
    }
    doc
}

/// The lines of one place, set in the opposite order, except those of a key whose order is given: that order is
/// part of the content.
fn reversed_entries(entries: &[(String, Value)], fields: &[Field<'_>]) -> Vec<(String, Value)> {
    let given = |key: &str| {
        let repeat = fields.iter().find(|f| f.name == key).and_then(|f| f.repeat);
        repeat.is_some_and(|repeat| repeat.order == Order::Given)
    };
    let mut kept = entries.iter().filter(|(key, _)| given(key));
    let mut out: Vec<(String, Value)> = Vec::new();
    for entry in entries.iter().rev() {
        out.push(if given(&entry.0) {
            kept.next().unwrap().clone()
        } else {
            entry.clone()
        });
    }
    out
}

/// The same content, set in the opposite order. The writer must give the same bytes.
fn reversed(doc: &Document, schema: &Schema<'_>) -> Document {
    let mut out = Document::new();
    for (key, value) in reversed_entries(doc.entries(), schema.fields) {
        out.add(&key, value);
    }
    for section in doc.all_sections().iter().rev() {
        let kind = schema.sections.iter().find(|k| k.kind == section.kind());
        let mut copy = Section::new(section.kind(), section.name());
        for (key, value) in reversed_entries(section.entries(), kind.unwrap().fields) {
            copy.add(&key, value);
        }
        out.add_section(copy);
    }
    out
}

/// One to three small changes to the bytes of a document.
fn mutate(r: &mut Rng, bytes: &[u8]) -> Vec<u8> {
    let mut out = bytes.to_vec();
    for _ in 0..r.range(1, 3) {
        if out.is_empty() {
            out.push(r.byte());
            continue;
        }
        let at = r.below(out.len());
        let printable = || 0x20u8..=0x7e;
        match r.below(11) {
            0 => out[at] = r.byte(),
            1 => out[at] = r.range(0x20, 0x7e).try_into().unwrap_or(b'a'),
            2 => {
                out.remove(at);
            }
            3 => out.insert(at, r.byte()),
            4 => out.insert(at, r.range(0x20, 0x7e).try_into().unwrap_or(b'a')),
            5..=7 => {
                // A change that stays in the same class of character, so that many mutants are
                // still good documents.
                let old = out[at];
                out[at] = if old.is_ascii_lowercase() {
                    b'a' + u8::try_from(r.below(26)).unwrap_or(0)
                } else if old.is_ascii_digit() {
                    b'0' + u8::try_from(r.below(10)).unwrap_or(0)
                } else {
                    let new = r.range(0x20, 0x7e).try_into().unwrap_or(b'a');
                    if printable().contains(&old) { new } else { old }
                };
            }
            _ => {
                let lines: Vec<&[u8]> = out.split_inclusive(|b| *b == b'\n').collect();
                let i = r.below(lines.len());
                let mut next: Vec<u8> = Vec::new();
                for (j, line) in lines.iter().enumerate() {
                    match (r.below(3), j == i) {
                        (0, true) => {}
                        (1, true) => {
                            next.extend_from_slice(line);
                            next.extend_from_slice(line);
                        }
                        (_, true) if j + 1 < lines.len() => {
                            next.extend_from_slice(lines[j + 1]);
                            next.extend_from_slice(line);
                        }
                        (_, _) if j == i + 1 && j < lines.len() => {}
                        _ => next.extend_from_slice(line),
                    }
                }
                out = next;
            }
        }
    }
    if r.chance(40) {
        out.truncate(r.below(out.len() + 1));
    }
    out
}

/// Says which value of a document does not survive its type, in a few words.
fn first_bad_value(doc: &Document, schema: &Schema<'_>) -> String {
    for field in schema.fields {
        for value in doc.all(field.name) {
            let text = value.to_string();
            if field.ty.parse(&text).as_ref() != Ok(value) {
                let shown: String = text.chars().take(100).collect();
                return format!("key {} of type {}: {shown:?}", field.name, field.ty);
            }
        }
    }
    "no top level key; a section or the structure".to_owned()
}

#[derive(Default)]
struct Tally {
    documents: usize,
    accepted: usize,
    refused: usize,
}

/// Runs `job` for each seed, on four threads. Each seed gives the same documents on every machine.
fn for_each_seed<F: Fn(u64, &mut Tally) + Sync>(
    seeds: std::ops::RangeInclusive<u64>,
    job: F,
) -> Tally {
    std::thread::scope(|scope| {
        let threads: Vec<_> = (0..4)
            .map(|part| {
                let (seeds, job) = (seeds.clone(), &job);
                scope.spawn(move || {
                    let mut tally = Tally::default();
                    for seed in seeds.filter(|seed| seed % 4 == part) {
                        job(seed, &mut tally);
                    }
                    tally
                })
            })
            .collect();
        let mut sum = Tally::default();
        for thread in threads {
            let part = thread
                .join()
                .unwrap_or_else(|cause| std::panic::resume_unwind(cause));
            sum.documents += part.documents;
            sum.accepted += part.accepted;
            sum.refused += part.refused;
        }
        sum
    })
}

fn check_format(r: &mut Rng, schema: &Schema<'_>, documents: usize, mutants: usize, t: &mut Tally) {
    assert_eq!(schema.check(), Ok(()));
    for _ in 0..documents {
        let doc = gen_document(r, schema);
        let bytes = write(&doc, schema)
            .unwrap_or_else(|e| panic!("write refused ({e}): {}", first_bad_value(&doc, schema)));
        t.documents += 1;

        let back = parse(&bytes, schema).unwrap_or_else(|e| {
            panic!(
                "parse refused what write gave: {e}\n{}",
                String::from_utf8_lossy(&bytes)
            )
        });
        assert_eq!(back, doc, "{}", String::from_utf8_lossy(&bytes));
        assert_eq!(write(&back, schema), Ok(bytes.clone()));
        assert_eq!(
            write(&reversed(&doc, schema), schema),
            Ok(bytes.clone()),
            "order of setting"
        );

        for _ in 0..mutants {
            let mutant = mutate(r, &bytes);
            match parse(&mutant, schema) {
                Ok(accepted) => {
                    t.accepted += 1;
                    assert_eq!(
                        write(&accepted, schema).as_deref(),
                        Ok(mutant.as_slice()),
                        "accepted but not canonical:\n{}",
                        String::from_utf8_lossy(&mutant)
                    );
                }
                Err(code) => {
                    t.refused += 1;
                    assert!(
                        matches!(
                            code,
                            Refusal::TooLarge | Refusal::BadFormat | Refusal::BadVersion
                        ),
                        "{code}"
                    );
                }
            }
        }
    }
}

#[test]
fn text_roundtrip() {
    // A rich fixed format: every type, a list and a star of several, optional keys, and two kinds
    // of section.
    let names: Vec<String> = Scalar::ALL
        .iter()
        .map(|s| format!("t_{}", s.token()))
        .collect();
    let mut fields: Vec<Field<'_>> = Scalar::ALL
        .iter()
        .zip(&names)
        .map(|(s, n)| {
            if *s == Scalar::Name {
                Field::required(n, Type::Scalar(*s))
            } else {
                Field::optional(n, Type::Scalar(*s))
            }
        })
        .collect();
    let list_names: Vec<String> = Scalar::ALL
        .iter()
        .map(|s| format!("l_{}", s.token()))
        .collect();
    let star_names: Vec<String> = Scalar::ALL
        .iter()
        .map(|s| format!("s_{}", s.token()))
        .collect();
    fields.extend(
        Scalar::ALL
            .iter()
            .zip(&list_names)
            .filter(|(s, _)| **s != Scalar::Pubkey)
            .map(|(s, n)| Field::optional(n, Type::List(*s))),
    );
    fields.extend(
        Scalar::ALL
            .iter()
            .zip(&star_names)
            .filter(|(s, _)| **s != Scalar::Pubkey && s.parse("*").is_err())
            .map(|(s, n)| Field::optional(n, Type::Star(*s))),
    );
    let set_names: Vec<String> = Scalar::ALL
        .iter()
        .map(|s| format!("n_{}", s.token()))
        .collect();
    fields.extend(
        Scalar::ALL
            .iter()
            .zip(&set_names)
            .filter(|(s, _)| **s != Scalar::Pubkey)
            .map(|(s, n)| Field::optional(n, Type::Set(*s))),
    );
    let row_names: Vec<String> = (0..ROWS.len()).map(|i| format!("row_{i}")).collect();
    for (row, name) in ROWS.iter().zip(&row_names) {
        let last = row.len() - 1;
        fields.push(Field::optional(name, Type::Row(row)).repeated(Order::SortedBy(last), 5));
    }
    fields.extend([
        Field::optional("named", Type::Named(Scalar::Setting)).repeated(Order::SortedBy(0), 5),
        Field::optional("labels", Type::Named(Scalar::Label)).repeated(Order::SortedBy(0), 5),
        Field::optional("forms", FORMS).repeated(Order::Given, 5),
        Field::optional("choice", CHOICE).repeated(Order::Sorted, 5),
        Field::optional("places", PLACES).repeated(Order::SortedBy(2), 5),
        Field::optional("words", Type::STRING).repeated(Order::Given, 5),
        Field::optional("tags", Type::TAG).repeated(Order::Sorted, 5),
    ]);
    let item = [
        Field::required("first", Type::NAME),
        Field::optional("second", Type::UINT),
        Field::optional("keys", Type::List(Scalar::Registry)),
    ];
    let kinds = [
        SectionKind::new("item", 4, &item),
        SectionKind::new("note", 3, &[]),
        SectionKind::new("tail", 2, &item),
    ];
    let rich = Schema::new("starwalk-rich", 1, &fields, &kinds);
    let one = for_each_seed(1..=40, |seed, tally| {
        check_format(&mut Rng(seed), &rich, 10, 40, tally);
    });

    // Random formats.
    let many = for_each_seed(1..=250, |seed, tally| {
        let mut r = Rng(0x5eed_0000 + seed);
        let parts = gen_parts(&mut r, usize::try_from(seed).unwrap_or(0));
        let top = fields_of(&parts.names, &parts.types);
        let section_fields: Vec<Vec<Field<'_>>> = parts
            .kinds
            .iter()
            .map(|k| fields_of(&k.names, &k.types))
            .collect();
        let kinds: Vec<SectionKind<'_>> = parts
            .kinds
            .iter()
            .zip(&section_fields)
            .map(|(k, f)| SectionKind::new(&k.kind, k.max, f))
            .collect();
        let schema = Schema::new(&parts.format, parts.version, &top, &kinds);
        check_format(&mut r, &schema, 4, 25, tally);
    });
    let tally = Tally {
        documents: one.documents + many.documents,
        accepted: one.accepted + many.accepted,
        refused: one.refused + many.refused,
    };

    let _ = writeln!(
        std::io::stderr(),
        "text_roundtrip: {} documents, {} mutants accepted, {} mutants refused",
        tally.documents,
        tally.accepted,
        tally.refused
    );

    // Both outcomes must have happened many times, or the property would prove little.
    assert!(tally.documents >= 1400, "{} documents", tally.documents);
    assert!(
        tally.accepted >= 1500,
        "{} mutants accepted",
        tally.accepted
    );
    assert!(tally.refused >= 10_000, "{} mutants refused", tally.refused);
}

#[test]
fn the_writer_orders_what_the_caller_sets_in_any_order() {
    let item = [
        Field::required("first", Type::NAME),
        Field::optional("second", Type::UINT),
    ];
    let top = [
        Field::required("b", Type::UINT),
        Field::optional("a", Type::BOOL),
    ];
    let kinds = [
        SectionKind::new("zeta", 3, &item),
        SectionKind::new("alpha", 3, &item),
    ];
    let schema = Schema::new("starwalk-order", 1, &top, &kinds);

    let mut doc = Document::new();
    doc.set("a", Value::Bool(false));
    doc.set("b", Value::Uint(7));
    for (kind, name) in [("alpha", "y"), ("zeta", "x"), ("alpha", "x"), ("zeta", "b")] {
        let mut s = Section::new(kind, name);
        s.set("second", Value::Uint(2));
        s.set("first", Value::Name("n".to_owned()));
        doc.add_section(s);
    }
    let expected = "format = starwalk-order\nversion = 1\nb = 7\na = no\n\n[zeta b]\nfirst = n\nsecond = 2\n\n[zeta x]\nfirst = n\nsecond = 2\n\n[alpha x]\nfirst = n\nsecond = 2\n\n[alpha y]\nfirst = n\nsecond = 2\n";
    assert_eq!(write(&doc, &schema), Ok(expected.as_bytes().to_vec()));
    assert_eq!(
        parse(expected.as_bytes(), &schema).map(|d| d.all_sections().len()),
        Ok(4)
    );

    // What the writer must refuse, so that it never gives out a second form.
    let mut missing = Document::new();
    missing.set("a", Value::Bool(true));
    assert_eq!(write(&missing, &schema), Err(Refusal::BadFormat));
    let mut unknown = doc.clone();
    unknown.set("c", Value::Uint(1));
    assert_eq!(write(&unknown, &schema), Err(Refusal::BadFormat));
    let mut wrong_type = doc.clone();
    wrong_type.set("b", Value::Bool(true));
    assert_eq!(write(&wrong_type, &schema), Err(Refusal::BadFormat));
    let mut bad_value = doc.clone();
    bad_value.set("b", Value::Port(0));
    assert_eq!(write(&bad_value, &schema), Err(Refusal::BadFormat));
    let mut bad_name = doc.clone();
    bad_name.add_section(Section::new("alpha", "Bad Name"));
    assert_eq!(write(&bad_name, &schema), Err(Refusal::BadFormat));
    let mut other_kind = doc.clone();
    other_kind.add_section(Section::new("beta", "x"));
    assert_eq!(write(&other_kind, &schema), Err(Refusal::BadFormat));
    let mut section_key = doc.clone();
    if let Some(s) = section_key.section_mut("alpha", "x") {
        s.set("third", Value::Uint(1));
    }
    assert_eq!(write(&section_key, &schema), Err(Refusal::BadFormat));
    let mut section_missing = doc.clone();
    section_missing.add_section(Section::new("alpha", "z"));
    assert_eq!(write(&section_missing, &schema), Err(Refusal::BadFormat));
}

fn kind_name(r: &mut Rng, k: usize) -> String {
    let len = r.range(1, 6);
    format!("{}{k}", r.string(len, LOWER))
}
