//! The writing rules for the docs (CLAUDE.md): no dash used as punctuation, and never the word
//! "compliant". This replaces tests/rust/docs-style.py and gives the same answers.
//!
//! Code blocks and inline code are not prose and are skipped. A list marker at the start of a line
//! is not a dash either. The archive and the reference notes are not checked.

use crate::out::{after, before, say};
use std::fs;
use std::path::Path;

pub(crate) fn run() -> u8 {
    let files = doc_files();
    let mut bad = 0usize;
    for file in &files {
        match fs::read(file)
            .ok()
            .and_then(|bytes| String::from_utf8(bytes).ok())
        {
            Some(text) => {
                for line in problems(file, &text, file != "CLAUDE.md") {
                    say(&line);
                    bad += 1;
                }
            }
            None => {
                say(&format!("cannot read as UTF-8 text: {file}"));
                bad += 1;
            }
        }
    }
    say(&format!(
        "docs style: {bad} problems in {} files",
        files.len()
    ));
    u8::from(bad > 0)
}

/// The Markdown files that are checked, sorted: docs/**/*.md, README.md and CLAUDE.md.
fn doc_files() -> Vec<String> {
    let mut files = Vec::new();
    walk(Path::new("docs"), &mut files);
    files.push("README.md".to_string());
    files.push("CLAUDE.md".to_string());
    files.retain(|f| !f.contains("/archive/") && !f.contains("/reference/"));
    files.sort();
    files.dedup();
    files
}

/// Collects `*.md` below `dir`. Hidden entries and symbolic links are skipped.
fn walk(dir: &Path, out: &mut Vec<String>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if name.starts_with('.') {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.is_dir() {
            walk(&path, out);
        } else if meta.is_file()
            && name.ends_with(".md")
            && let Some(p) = path.to_str()
        {
            out.push(p.replace('\\', "/"));
        }
    }
}

/// The problems in one file, as the lines the script printed.
fn problems(file: &str, text: &str, check_compliant: bool) -> Vec<String> {
    let prose = strip_inline_code(&strip_fences(text));
    let mut found = Vec::new();
    for line in prose.split('\n') {
        let line = strip_list_marker(line);
        if has_dash(line) {
            let shown: String = line.chars().take(90).collect();
            found.push(format!("dash in prose: {file}: {shown}"));
        }
    }
    if check_compliant && has_word(&prose, "compliant") {
        found.push(format!("the word compliant: {file}"));
    }
    found
}

/// Removes fenced code blocks. An opening fence with no closing one is left in the text.
fn strip_fences(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find("```") {
        let tail = after(rest, i + 3);
        match tail.find("```") {
            Some(j) => {
                out.push_str(before(rest, i));
                rest = after(tail, j + 3);
            }
            None => break,
        }
    }
    out.push_str(rest);
    out
}

/// Removes inline code, from one backtick to the next, also across lines.
fn strip_inline_code(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find('`') {
        let tail = after(rest, i + 1);
        match tail.find('`') {
            Some(j) => {
                out.push_str(before(rest, i));
                rest = after(tail, j + 1);
            }
            None => break,
        }
    }
    out.push_str(rest);
    out
}

/// Drops a leading `- ` or `1. ` (after any indentation).
fn strip_list_marker(line: &str) -> &str {
    let trimmed = line.trim_start();
    if let Some(rest) = trimmed.strip_prefix("- ") {
        return rest;
    }
    let digits = trimmed.bytes().take_while(u8::is_ascii_digit).count();
    if digits > 0
        && let Some(rest) = after(trimmed, digits).strip_prefix(". ")
    {
        return rest;
    }
    line
}

/// An en dash, an em dash, or one or two hyphens between spaces.
fn has_dash(line: &str) -> bool {
    line.contains('\u{2013}')
        || line.contains('\u{2014}')
        || line.contains(" - ")
        || line.contains(" -- ")
}

fn is_word_char(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// `word` (lower case) as a whole word, in any letter case.
fn has_word(text: &str, word: &str) -> bool {
    let lower = text.to_lowercase();
    let mut from = 0usize;
    while let Some(rel) = after(&lower, from).find(word) {
        let start = from + rel;
        let end = start + word.len();
        let left_ok = before(&lower, start)
            .chars()
            .next_back()
            .is_none_or(|c| !is_word_char(c));
        let right_ok = after(&lower, end)
            .chars()
            .next()
            .is_none_or(|c| !is_word_char(c));
        if left_ok && right_ok {
            return true;
        }
        from = start + 1;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::{has_dash, has_word, problems, strip_fences, strip_inline_code, strip_list_marker};

    #[test]
    fn dashes_are_found() {
        assert!(has_dash("a - b"));
        assert!(has_dash("a -- b"));
        assert!(has_dash("a \u{2014} b"));
        assert!(has_dash("a \u{2013} b"));
        assert!(!has_dash("a-b"));
        assert!(!has_dash("a --- b"));
        assert!(!has_dash("a -b"));
        assert!(!has_dash("1 to 8"));
    }

    #[test]
    fn code_is_not_prose() {
        assert_eq!(strip_fences("a\n```\nx - y\n```\nb"), "a\n\nb");
        assert_eq!(strip_fences("a\n```\nnever closed"), "a\n```\nnever closed");
        assert_eq!(strip_inline_code("a `x - y` b"), "a  b");
        assert_eq!(strip_inline_code("a ` b"), "a ` b");
        assert!(problems("f.md", "```\na - b\n```\n`c - d`\n", true).is_empty());
    }

    #[test]
    fn list_markers_are_not_dashes() {
        assert_eq!(strip_list_marker("- item"), "item");
        assert_eq!(strip_list_marker("  3. item"), "item");
        assert_eq!(strip_list_marker("-- item"), "-- item");
        assert!(problems("f.md", "- item\n2. item\n", true).is_empty());
        assert_eq!(problems("f.md", "- item - more\n", true).len(), 1);
    }

    #[test]
    fn the_word_compliant() {
        assert!(has_word("this is Compliant.", "compliant"));
        assert!(!has_word("noncompliant", "compliant"));
        assert!(!has_word("compliantly", "compliant"));
        assert!(!has_word("a_compliant", "compliant"));
        assert_eq!(problems("f.md", "We are compliant.\n", true).len(), 1);
        assert!(problems("CLAUDE.md", "Never write compliant.\n", false).is_empty());
    }

    #[test]
    fn long_lines_are_cut_in_the_message() {
        let line = format!("x - {}", "y".repeat(200));
        let found = problems("f.md", &line, true);
        assert_eq!(found.len(), 1);
        assert!(found[0].chars().count() < 130);
    }
}
