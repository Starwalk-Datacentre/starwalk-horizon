//! Packs the logos of `assets/icons/` for the program: a list with name, title and colour of each and where its path
//! is, and all paths in one file. It reads nothing else and runs nothing.

use std::fmt::Write as _;
use std::path::Path;
use std::{env, fs, io};

#[path = "src/strokes.rs"]
mod strokes;

const LISTS: [&str; 2] = [
    "assets/icons/logos.txt",
    "assets/icons/share-alike/logos.txt",
];

fn wrong(line: &str) -> io::Error {
    let start: String = line.chars().take(60).collect();
    io::Error::other(format!("not a logo: {start}"))
}

fn main() -> io::Result<()> {
    println!("cargo::rerun-if-changed=build.rs");
    println!("cargo::rerun-if-changed=src/strokes.rs");
    let mut text = String::new();
    for list in LISTS {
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
    fs::write(Path::new(&out).join("logos.txt"), list)?;
    fs::write(Path::new(&out).join("logos.bin"), paths)
}
