//! `cargo xtask icons <folder>`: makes the list of logos that Horizon shows for apps, from an unpacked release of
//! Simple Icons (https://github.com/simple-icons/simple-icons). It downloads nothing and runs nothing of it.
//!
//! The collection is CC0 1.0, and a part of its logos names a licence of its own. Only those come in that ask for
//! nothing more than to be named, and, in files of their own, those that ask that a changed logo keeps its licence. A logo that is too long for a small picture stays out as well.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use crate::out::{say, warn};

const ICONS: &str = "crates/sw-ui/assets/icons";

/// The licences that a logo may have. A logo without an entry has the licence of the collection.
const ALLOWED: [&str; 7] = [
    "CC0-1.0",
    "Unlicense",
    "Apache-2.0",
    "CC-BY-2.5",
    "CC-BY-3.0",
    "CC-BY-4.0",
    "",
];
/// A changed logo keeps one of these licences, so these logos have files of their own.
const SHARE_ALIKE: [&str; 4] = [
    "CC-BY-SA-2.0",
    "CC-BY-SA-2.5",
    "CC-BY-SA-3.0",
    "CC-BY-SA-4.0",
];
/// The longest path of a logo, in bytes. It is drawn 17 pixels wide, on every row of a list.
const LONGEST: usize = 12_000;

pub(crate) fn run(args: &[String]) -> u8 {
    let [from] = args else {
        warn("usage: cargo xtask icons <folder with an unpacked release of simple-icons>");
        return 64;
    };
    match make(Path::new(from)) {
        Ok(said) => {
            say(&said);
            0
        }
        Err(why) => {
            warn(&format!("icons: {why}"));
            1
        }
    }
}

struct Logo {
    slug: String,
    title: String,
    colour: String,
    path: String,
}

fn read(path: &Path) -> Result<String, String> {
    fs::read_to_string(path).map_err(|why| format!("{}: {why}", path.display()))
}

/// A file of logos beside the list of those that name a licence of their own.
#[derive(Default)]
struct Shelf {
    logos: Vec<Logo>,
    credits: Vec<String>,
}

impl Shelf {
    /// Writes both files, the second one with `about` before the names, and says how many logos there are.
    fn write(mut self, folder: &str, about: &str) -> Result<usize, String> {
        self.logos.sort_by(|a, b| a.slug.cmp(&b.slug));
        let mut lines = String::new();
        for logo in &self.logos {
            let _ = writeln!(
                lines,
                "{}\t{}\t{}\t{}",
                logo.slug, logo.title, logo.colour, logo.path
            );
        }
        self.credits.sort_by_key(|line| line.to_lowercase());
        let credits = format!("{about}\n{}", self.credits.concat());
        for (name, text) in [("logos.txt", lines), ("CREDITS.txt", credits)] {
            let path = format!("{ICONS}/{folder}{name}");
            fs::write(&path, text).map_err(|why| format!("{path}: {why}"))?;
        }
        Ok(self.logos.len())
    }
}

fn make(from: &Path) -> Result<String, String> {
    let package = json(&read(&from.join("package.json"))?)?;
    let version = package.text("version").ok_or("no version")?.to_owned();
    let list = json(&read(&from.join("data/simple-icons.json"))?)?;
    let Json::List(list) = list else {
        return Err("the data is no list".to_owned());
    };
    let (mut free, mut alike) = (Shelf::default(), Shelf::default());
    let (mut unfree, mut long) = (0, 0);
    let mut names = BTreeSet::new();
    for entry in &list {
        let title = entry.text("title").ok_or("a logo without a title")?;
        let slug = entry.text("slug").ok_or("a logo without a name")?;
        if slug.is_empty()
            || !slug
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        {
            return Err(format!("{slug}: not a name"));
        }
        if !names.insert(slug) {
            return Err(format!("{slug}: two logos have this name"));
        }
        if title.chars().any(char::is_control) {
            return Err(format!("{slug}: its title has control characters"));
        }
        let licence = entry.get("license").and_then(|l| l.text("type"));
        let shelf = match licence.unwrap_or_default() {
            name if ALLOWED.contains(&name) => &mut free,
            name if SHARE_ALIKE.contains(&name) => &mut alike,
            _ => {
                unfree += 1;
                continue;
            }
        };
        let path = path_of(&read(&from.join(format!("icons/{slug}.svg")))?)
            .ok_or_else(|| format!("{slug}: not the one path that a logo has"))?;
        if path.len() > LONGEST {
            long += 1;
            continue;
        }
        if let Some(licence) = licence.filter(|l| !["CC0-1.0", "Unlicense"].contains(l)) {
            let source = entry.text("source").ok_or("a logo without a source")?;
            shelf
                .credits
                .push(format!("{title}, {licence}\n  {source}\n"));
        }
        shelf.logos.push(Logo {
            slug: slug.to_owned(),
            title: title.to_owned(),
            colour: readable(entry.text("hex").ok_or("a logo without a colour")?)
                .ok_or_else(|| format!("{slug}: not a colour"))?,
            path,
        });
    }
    let free = free.write(
        "",
        &format!(
            "The logos of apps in the pages of StarWalk Horizon come from Simple Icons {version},\n\
             https://github.com/simple-icons/simple-icons, a collection under CC0 1.0. The marks belong to their owners, and\n\
             showing one says nothing about a connection with them. Colours that cannot be read on a dark ground were made\n\
             lighter, and black became white. Nothing else was changed.\n\n\
             The licences below: https://www.apache.org/licenses/LICENSE-2.0 and https://creativecommons.org/licenses/by/\n\
             followed by the version, such as 4.0. Logos under share alike licences are in share-alike/, with their own list.\n\n\
             These logos name a licence of their own:\n"
        ),
    )?;
    let alike = alike.write(
        "share-alike/",
        &format!(
            "The logos in this folder are not under the licence of StarWalk Horizon. Each one stays under the Creative Commons\n\
             Attribution ShareAlike licence that is named with it, also as it was changed here. They come from\n\
             Simple Icons {version}, https://github.com/simple-icons/simple-icons, which gives the source below. Colours that\n\
             cannot be read on a dark ground were made lighter, and black became white. Nothing else was changed. The marks\n\
             belong to their owners, and showing one says nothing about a connection with them.\n\n\
             The licences: https://creativecommons.org/licenses/by-sa/ followed by the version, such as 4.0.\n"
        ),
    )?;
    Ok(format!(
        "{free} logos of Simple Icons {version} and {alike} under share alike licences. Left out: {unfree} for their \
         licence, {long} for their length."
    ))
}

/// The path of a logo, when the file is one path and nothing else.
fn path_of(svg: &str) -> Option<String> {
    let rest = svg.trim().strip_prefix(
        r#"<svg role="img" viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg"><title>"#,
    )?;
    let (_, rest) = rest.split_once(r#"</title><path d=""#)?;
    let path = rest.strip_suffix(r#""/></svg>"#)?;
    let plain = |b: u8| b"MmLlHhVvCcSsQqTtAaZz0123456789eE ,.+-".contains(&b);
    (!path.is_empty() && path.bytes().all(plain)).then(|| path.to_owned())
}

/// The luminance of the tile that a logo stands on, `#161619`, from its linear values.
fn light([r, g, b]: [f64; 3]) -> f64 {
    0.2126 * r + 0.7152 * g + 0.0722 * b
}

fn linear(byte: u8) -> f64 {
    let v = f64::from(byte) / 255.0;
    if v <= 0.04045 {
        v / 12.92
    } else {
        ((v + 0.055) / 1.055).powf(2.4)
    }
}

fn byte(linear: f64) -> u8 {
    let v = linear.clamp(0.0, 1.0);
    let v = if v <= 0.003_130_8 {
        v * 12.92
    } else {
        1.055 * v.powf(1.0 / 2.4) - 0.055
    };
    // Between 0 and 255 by the line above.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let byte = (v * 255.0).round() as u8;
    byte
}

/// To Oklab, where the lightness can change and the hue stays (https://bottosson.github.io/posts/oklab/).
fn to_lab([r, g, b]: [f64; 3]) -> [f64; 3] {
    let l = (0.412_221_470_8 * r + 0.536_332_536_3 * g + 0.051_445_992_9 * b).cbrt();
    let m = (0.211_903_498_2 * r + 0.680_699_545_1 * g + 0.107_396_956_6 * b).cbrt();
    let s = (0.088_302_461_9 * r + 0.281_718_837_6 * g + 0.629_978_700_5 * b).cbrt();
    [
        0.210_454_255_3 * l + 0.793_617_785 * m - 0.004_072_046_8 * s,
        1.977_998_495_1 * l - 2.428_592_205 * m + 0.450_593_709_9 * s,
        0.025_904_037_1 * l + 0.782_771_766_2 * m - 0.808_675_766 * s,
    ]
}

fn from_lab([lightness, a, b]: [f64; 3]) -> [f64; 3] {
    let l = (lightness + 0.396_337_777_4 * a + 0.215_803_757_3 * b).powi(3);
    let m = (lightness - 0.105_561_345_8 * a - 0.063_854_172_8 * b).powi(3);
    let s = (lightness - 0.089_484_177_5 * a - 1.291_485_548 * b).powi(3);
    [
        4.076_741_662_1 * l - 3.307_711_591_3 * m + 0.230_969_929_2 * s,
        -1.268_438_004_6 * l + 2.609_757_401_1 * m - 0.341_319_396_5 * s,
        -0.004_196_086_3 * l - 0.703_418_614_7 * m + 1.707_614_701 * s,
    ]
}

/// The colour of a logo on the dark tile: as it is when it can be read there, else lighter with the same hue.
/// Empty for black, white and the greys, which take the colour of the text. `None` when it is no colour.
fn readable(hex: &str) -> Option<String> {
    if hex.len() != 6 || !hex.is_ascii() {
        return None;
    }
    let part = |at: usize| u8::from_str_radix(hex.get(at..at + 2)?, 16).ok();
    let ground = light([linear(0x16), linear(0x16), linear(0x19)]);
    let mut colour = [linear(part(0)?), linear(part(2)?), linear(part(4)?)];
    let [mut lightness, a, b] = to_lab(colour);
    if a.hypot(b) < 0.035 {
        return Some(String::new());
    }
    while (light(colour) + 0.05) / (ground + 0.05) < 4.6 && lightness < 0.92 {
        lightness += 0.01;
        // Less strong, until a screen can show it.
        for step in 0..25 {
            let keep = 1.0 - 0.04 * f64::from(step);
            colour = from_lab([lightness, a * keep, b * keep]);
            if colour.iter().all(|v| (-0.002..=1.002).contains(v)) {
                break;
            }
        }
    }
    let [r, g, b] = colour.map(byte);
    Some(format!("#{r:02x}{g:02x}{b:02x}"))
}

/// As much of JSON as the list of logos needs.
enum Json {
    Text(String),
    List(Vec<Json>),
    Map(Vec<(String, Json)>),
    /// A number, `true`, `false` or `null`. Nothing here asks for one.
    Other,
}

impl Json {
    fn get(&self, name: &str) -> Option<&Json> {
        match self {
            Json::Map(entries) => entries.iter().find(|(key, _)| key == name).map(|(_, v)| v),
            _ => None,
        }
    }

    fn text(&self, name: &str) -> Option<&str> {
        match self.get(name) {
            Some(Json::Text(text)) => Some(text),
            _ => None,
        }
    }
}

fn json(text: &str) -> Result<Json, String> {
    let mut at = Reader { text, at: 0 };
    let value = at.value(0)?;
    at.space();
    if at.at == text.len() {
        Ok(value)
    } else {
        Err(at.wrong())
    }
}

struct Reader<'a> {
    text: &'a str,
    at: usize,
}

impl Reader<'_> {
    fn wrong(&self) -> String {
        format!("no JSON at byte {}", self.at)
    }

    fn peek(&self) -> Option<u8> {
        self.text.as_bytes().get(self.at).copied()
    }

    fn space(&mut self) {
        while self.peek().is_some_and(|b| b.is_ascii_whitespace()) {
            self.at += 1;
        }
    }

    /// Whether `byte` comes next. Then it is taken.
    fn takes(&mut self, byte: u8) -> bool {
        self.space();
        let there = self.peek() == Some(byte);
        self.at += usize::from(there);
        there
    }

    fn value(&mut self, depth: u8) -> Result<Json, String> {
        if depth > 20 {
            return Err(self.wrong());
        }
        self.space();
        match self.peek() {
            Some(b'"') => self.string().map(Json::Text),
            Some(b'[') => {
                self.at += 1;
                let mut list = Vec::new();
                if self.takes(b']') {
                    return Ok(Json::List(list));
                }
                loop {
                    list.push(self.value(depth + 1)?);
                    if self.takes(b']') {
                        return Ok(Json::List(list));
                    }
                    if !self.takes(b',') {
                        return Err(self.wrong());
                    }
                }
            }
            Some(b'{') => {
                self.at += 1;
                let mut map = Vec::new();
                if self.takes(b'}') {
                    return Ok(Json::Map(map));
                }
                loop {
                    self.space();
                    let key = self.string()?;
                    if !self.takes(b':') {
                        return Err(self.wrong());
                    }
                    map.push((key, self.value(depth + 1)?));
                    if self.takes(b'}') {
                        return Ok(Json::Map(map));
                    }
                    if !self.takes(b',') {
                        return Err(self.wrong());
                    }
                }
            }
            Some(b) if b == b'-' || b.is_ascii_alphanumeric() => {
                while self
                    .peek()
                    .is_some_and(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b))
                {
                    self.at += 1;
                }
                Ok(Json::Other)
            }
            _ => Err(self.wrong()),
        }
    }

    fn string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err(self.wrong());
        }
        self.at += 1;
        let mut out = String::new();
        loop {
            let rest = self.text.get(self.at..).ok_or_else(|| self.wrong())?;
            let mut chars = rest.chars();
            let next = chars.next().ok_or_else(|| self.wrong())?;
            self.at += next.len_utf8();
            match next {
                '"' => return Ok(out),
                '\\' => {
                    let escape = chars.next().ok_or_else(|| self.wrong())?;
                    self.at += escape.len_utf8();
                    out.push(match escape {
                        '"' | '\\' | '/' => escape,
                        'n' => '\n',
                        't' => '\t',
                        'r' => '\r',
                        'u' => {
                            let hex = self.text.get(self.at..self.at + 4);
                            self.at += 4;
                            hex.and_then(|h| u32::from_str_radix(h, 16).ok())
                                .and_then(char::from_u32)
                                .ok_or_else(|| self.wrong())?
                        }
                        _ => return Err(self.wrong()),
                    });
                }
                _ => out.push(next),
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::{json, path_of, readable};

    #[test]
    fn a_logo_is_one_path_and_nothing_else() {
        let file = |title: &str, path: &str| {
            format!(
                r#"<svg role="img" viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg"><title>{title}</title><path d="{path}"/></svg>"#
            )
        };
        assert_eq!(path_of(&file("One", "M1 2h3z")).unwrap(), "M1 2h3z");
        for path in ["", "M1 2\" onload=\"x", "url(#a)", "M1\t2", "M1\n2"] {
            assert_eq!(path_of(&file("One", path)), None, "{path}");
        }
        assert_eq!(path_of("<svg><script/></svg>"), None);
    }

    #[test]
    fn a_dark_colour_becomes_lighter_and_a_grey_one_the_text() {
        assert_eq!(readable("4169E1").unwrap(), "#517cf6");
        assert_eq!(readable("00A4DC").unwrap(), "#00a4dc");
        for grey in ["000000", "FFFFFF", "262261"] {
            assert_eq!(readable(grey).unwrap().is_empty(), grey != "262261");
        }
        assert!(readable("12345").is_none() && readable("GGGGGG").is_none());
    }

    #[test]
    fn json_is_read_or_refused() {
        let read = json(r#" [{"a": "x\u0041\"", "b": {"c": [1, true, null]}}, []] "#).unwrap();
        let super::Json::List(list) = read else {
            unreachable!()
        };
        assert_eq!(list[0].text("a"), Some("xA\""));
        assert!(list[0].get("b").and_then(|b| b.get("c")).is_some());
        for wrong in ["", "[", "[1,]", "{\"a\" 1}", "\"a", "[] []", "\"\\u12\""] {
            assert!(json(wrong).is_err(), "{wrong}");
        }
        assert!(json(&"[".repeat(50)).is_err());
    }
}
