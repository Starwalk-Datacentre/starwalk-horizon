//! Packs the logos and the symbols of `assets/icons/` for the program: for each a list with the name and what else is
//! known of it and where its path is, and all paths in one file. It reads nothing else and runs nothing.

use std::fmt::Write as _;
use std::path::Path;
use std::{env, fs, io};

#[path = "src/strokes.rs"]
mod strokes;

const LOGOS: [&str; 2] = [
    "assets/icons/logos.txt",
    "assets/icons/share-alike/logos.txt",
];
const SYMBOLS: [&str; 1] = ["assets/icons/symbols.txt"];

fn wrong(line: &str) -> io::Error {
    let start: String = line.chars().take(60).collect();
    io::Error::other(format!("not an icon: {start}"))
}

fn main() -> io::Result<()> {
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rerun-if-changed=src/strokes.rs");
    pack(&LOGOS, "logos")?;
    pack(&SYMBOLS, "symbols")
}

fn pack(lists: &[&str], name: &str) -> io::Result<()> {
    let mut text = String::new();
    for list in lists {
        println!("cargo::rerun-if-changed={list}");
        text.push_str(&fs::read_to_string(list)?);
    }
    let mut lines: Vec<&str> = text.lines().collect();
    lines.sort_unstable();
    let (mut list, mut paths) = (String::new(), Vec::new());
    for line in lines {
        let (about, path) = line.rsplit_once('\t').ok_or_else(|| wrong(line))?;
        let packed = strokes::pack(path).ok_or_else(|| wrong(line))?;
        if strokes::unpack(&packed) != path {
            return Err(wrong(line));
        }
        writeln!(list, "{about}\t{}\t{}", paths.len(), packed.len()).map_err(io::Error::other)?;
        paths.extend(packed);
    }
    let out = env::var_os("OUT_DIR").ok_or_else(|| io::Error::other("no OUT_DIR"))?;
    fs::write(Path::new(&out).join(format!("{name}.txt")), list)?;
    fs::write(Path::new(&out).join(format!("{name}.bin")), paths)
}
