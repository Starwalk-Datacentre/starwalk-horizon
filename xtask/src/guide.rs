//! The guide in `docs/guide/` stays true (docs/docs-plan.md section 10). It checks, as text:
//!
//! * the index names every page, once, and names no page that is not there;
//! * every relative link of the guide, the README and the files beside it leads to a file, and to a heading
//!   when it names one, by GitHub's rule for anchors;
//! * a page holds no raw HTML, and the line before each command says where to run it, in bold;
//! * every command and option of `sw` and `swh`, every server rule, every setting of Horizon and every refusal
//!   code in the source has its entry, and the guide explains no refusal code that the source does not have;
//! * the version in a command is the version in `Cargo.toml`.

use crate::out::{after, before, say, warn};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Component, Path, PathBuf};

const GUIDE: &str = "docs/guide";

/// The pages outside the guide whose links are checked too: people start from them.
const BESIDE: [&str; 5] = [
    "README.md",
    "CONTRIBUTING.md",
    "SECURITY.md",
    "docs/getting-started.md",
    "docs/verifying-releases.md",
];

/// Codes that a receipt or an answer has and that no person can meet as a reason for a refused change.
const NOT_REASONS: [&str; 3] = ["ok", "journal_reset", "policy_changed"];

/// Commands and options of `sw` that no full release has yet. The guide describes the newest full release, and gets them
/// with the next. An alpha or a beta has its own part on the page of changes.
const NOT_OUT_YET: [&str; 20] = [
    "--before",
    "--container",
    "--delete-data",
    "--environment",
    "--failed",
    "--find",
    "--memory",
    "--only-server",
    "--page",
    "--port",
    "--ssh",
    "app add",
    "app remove",
    "lock",
    "node update",
    "open",
    "restart",
    "start",
    "stop",
    "unlock",
];

/// The codes that the next release brings: those of a click (C2 9.3) and of an update (C6). The guide is about the
/// release that people have. This list goes with the next one, and the page explains them then.
const NOT_IN_USE_YET: [&str; 23] = [
    "address_taken",
    "base_changed",
    "busy",
    "cannot_lend",
    "click_denied",
    "copies_full",
    "copy_gone",
    "device_missing",
    "loan_failed",
    "locked",
    "no_filter",
    "no_port",
    "no_space",
    "no_value",
    "not_in_list",
    "nothing_ready",
    "nothing_to_do",
    "nothing_to_undo",
    "rate",
    "registry_limit",
    "source_changed",
    "source_gone",
    "unknown_app",
];

pub(crate) fn run() -> u8 {
    match problems() {
        Ok((pages, found)) => {
            for line in &found {
                say(line);
            }
            say(&format!("guide: {} problems in {pages} pages", found.len()));
            u8::from(!found.is_empty())
        }
        Err(why) => {
            warn(&why);
            2
        }
    }
}

fn read(path: &str) -> Result<String, String> {
    fs::read_to_string(path).map_err(|e| format!("cannot read {path}: {e}"))
}

fn problems() -> Result<(usize, Vec<String>), String> {
    let mut pages: Vec<String> = fs::read_dir(GUIDE)
        .map_err(|e| format!("cannot read {GUIDE}: {e}"))?
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|name| name.ends_with(".md"))
        .collect();
    pages.sort();
    let mut found = Vec::new();

    let index = read(&format!("{GUIDE}/README.md"))?;
    found.extend(index_problems(&index, &pages));

    let version = version_of(&read("Cargo.toml")?).ok_or("Cargo.toml has no version")?;
    let mut texts: Vec<(String, String)> = Vec::new();
    for page in &pages {
        let path = format!("{GUIDE}/{page}");
        let text = read(&path)?;
        found.extend(form_problems(&path, &text));
        texts.push((path, text));
    }
    for path in BESIDE {
        texts.push((path.to_owned(), read(path)?));
    }
    let changes = read(&format!("{GUIDE}/changes.md"))?;
    let full = described(&changes, &version).ok_or("changes.md names no full release")?;
    for (path, text) in &texts {
        // The page of changes also has the commands of the alpha or the beta itself.
        let own = path.ends_with("/changes.md").then_some(version.as_str());
        found.extend(version_problems(path, text, full, own));
        for link in links(text) {
            if let Some(why) = link_problem(path, &link) {
                found.push(format!("{path}: {link}: {why}"));
            }
        }
    }

    found.extend(entries()?);
    Ok((pages.len(), found))
}

// ---- the source against the guide -----------------------------------------------------------

fn entries() -> Result<Vec<String>, String> {
    let page = |name: &str| read(&format!("{GUIDE}/{name}"));
    let mut found = Vec::new();
    let mut need = |page_name: &str, text: &str, what: &str, words: &BTreeSet<String>| {
        for word in words {
            if !has_code(text, word) {
                found.push(format!("{GUIDE}/{page_name}: no entry for {what} {word}"));
            }
        }
    };
    let mut sw = usage_of(&read("crates/sw-cli/src/main.rs")?);
    for word in NOT_OUT_YET {
        sw.remove(word);
    }
    need("sw.md", &page("sw.md")?, "the command or option", &sw);
    let swh = usage_of(&read("crates/swh/src/main.rs")?);
    need("swh.md", &page("swh.md")?, "the command or option", &swh);
    let rules = fields_of(&read("crates/sw-docs/src/policy.rs")?);
    need(
        "server-rules.md",
        &page("server-rules.md")?,
        "the rule",
        &rules,
    );
    let settings = fields_of(&read("crates/sw-docs/src/config.rs")?);
    need(
        "files-and-ports.md",
        &page("files-and-ports.md")?,
        "the setting",
        &settings,
    );

    let mut codes = arrows_of(&read("crates/sw-policy/src/code.rs")?);
    for page in ["events", "requests"] {
        codes.extend(explained_by(&read(&format!(
            "crates/starwalk-horizon-web/src/views/{page}.rs"
        ))?));
    }
    for code in NOT_REASONS.into_iter().chain(NOT_IN_USE_YET) {
        codes.remove(code);
    }
    let refusals = page("refusals.md")?;
    need("refusals.md", &refusals, "the code", &codes);
    for code in first_cells(&refusals) {
        if !codes.contains(&code) {
            found.push(format!(
                "{GUIDE}/refusals.md: explains {code}, which the source does not have"
            ));
        }
    }
    Ok(found)
}

/// True if a code span of the text holds the word, on its own.
fn has_code(text: &str, word: &str) -> bool {
    let part = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '-';
    let mut fenced = false;
    text.lines().any(|line| {
        if line.trim_start().starts_with("```") {
            fenced = !fenced;
            return false;
        }
        !fenced
            && line.split('`').skip(1).step_by(2).any(|span| {
                span.match_indices(word).any(|(at, _)| {
                    !before(span, at).ends_with(part)
                        && !after(span, at + word.len()).starts_with(part)
                })
            })
    })
}

/// The commands and options that a `USAGE` text names: `node add`, `approve`, `--lines`.
fn usage_of(source: &str) -> BTreeSet<String> {
    let mut words = BTreeSet::new();
    let Some(at) = source.find("const USAGE: &str = \"") else {
        return words;
    };
    let text = after(source, at + 21);
    let text = before(text, text.find("\";").unwrap_or(text.len()));
    for line in text.lines().skip(1) {
        let Some(line) = line.strip_prefix("  ") else {
            // The commands that units run, in one sentence.
            continue;
        };
        for piece in line.split(|c: char| c.is_whitespace() || "[]|:".contains(c)) {
            if piece.len() > 2 && piece.starts_with("--") {
                words.insert(piece.to_owned());
            }
        }
        if !line.starts_with(' ') {
            // Lowercase words up to the first gap, placeholder or option.
            let name: Vec<&str> = before(line, line.find("  ").unwrap_or(line.len()))
                .split(' ')
                .take_while(|w| !w.is_empty() && w.bytes().all(|b| b.is_ascii_lowercase()))
                .collect();
            if !name.is_empty() {
                words.insert(name.join(" "));
            }
        }
    }
    words
}

/// The key names of `Field::required("...")` and `Field::optional("...")`.
fn fields_of(source: &str) -> BTreeSet<String> {
    ["Field::required(\"", "Field::optional(\""]
        .iter()
        .flat_map(|open| {
            source.match_indices(open).filter_map(|(at, _)| {
                let rest = after(source, at + open.len());
                rest.find('"').map(|end| before(rest, end).to_owned())
            })
        })
        .collect()
}

/// The words on the right of `=> "word",`.
fn arrows_of(source: &str) -> BTreeSet<String> {
    source
        .lines()
        .filter_map(|line| line.trim().split_once("=> \""))
        .filter_map(|(_, rest)| rest.strip_suffix("\","))
        .filter(|word| is_code(word))
        .map(str::to_owned)
        .collect()
}

/// The codes that the panel's `why` explains: the words on the left of its arrows.
fn explained_by(source: &str) -> BTreeSet<String> {
    let Some(at) = source.find("fn why(") else {
        return BTreeSet::new();
    };
    let body = after(source, at);
    let body = before(body, body.find("\n}").unwrap_or(body.len()));
    body.lines()
        .filter_map(|line| line.split_once("=>"))
        .flat_map(|(left, _)| left.split('"').skip(1).step_by(2))
        .filter(|word| is_code(word))
        .map(str::to_owned)
        .collect()
}

fn is_code(word: &str) -> bool {
    !word.is_empty() && word.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
}

/// The codes in the first cell of each table row.
fn first_cells(text: &str) -> BTreeSet<String> {
    text.lines()
        .filter_map(|line| line.strip_prefix("| `"))
        .flat_map(|line| {
            before(line, line.find('|').unwrap_or(line.len()))
                .split('`')
                .step_by(2)
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .filter(|word| is_code(word))
        .collect()
}

// ---- the form of a page ---------------------------------------------------------------------

fn index_problems(index: &str, pages: &[String]) -> Vec<String> {
    let listed: Vec<String> = index
        .lines()
        .filter(|line| line.starts_with("- ["))
        .filter_map(|line| links(line).into_iter().next())
        .collect();
    let mut found = Vec::new();
    for page in pages.iter().filter(|p| *p != "README.md") {
        match listed.iter().filter(|l| *l == page).count() {
            1 => {}
            0 => found.push(format!("{GUIDE}/README.md: does not list {page}")),
            _ => found.push(format!("{GUIDE}/README.md: lists {page} more than once")),
        }
    }
    found
}

/// The rules of one page: one H1 on the first line, no raw HTML, a language on each block, and a place in bold
/// before each command.
fn form_problems(path: &str, text: &str) -> Vec<String> {
    let mut found = Vec::new();
    if !text.starts_with("# ") {
        found.push(format!("{path}: does not start with its title"));
    }
    let mut fenced = false;
    let mut paragraph = String::new();
    let mut last = String::new();
    for (n, raw) in text.lines().enumerate() {
        let line = raw.trim();
        let at = n + 1;
        if let Some(language) = line.strip_prefix("```") {
            if !fenced {
                if !paragraph.is_empty() {
                    last = std::mem::take(&mut paragraph);
                }
                match language {
                    "sh" => {
                        let lead = last.trim_start_matches(|c: char| {
                            c.is_ascii_digit() || c == '.' || c == ' '
                        });
                        if !lead.contains("**On ") {
                            found.push(format!(
                                "{path}:{at}: the command does not say where to run it"
                            ));
                        }
                    }
                    "text" | "ini" => {}
                    other => found.push(format!("{path}:{at}: a block of the language {other:?}")),
                }
            }
            fenced = !fenced;
            continue;
        }
        if fenced {
            continue;
        }
        if line.is_empty() {
            if !paragraph.is_empty() {
                last = std::mem::take(&mut paragraph);
            }
        } else {
            paragraph.push_str(line);
            paragraph.push(' ');
        }
        if at > 1 && line.starts_with("# ") {
            found.push(format!("{path}:{at}: a second title"));
        }
        let prose: String = line.split('`').step_by(2).collect();
        let html = prose.match_indices('<').any(|(i, _)| {
            after(&prose, i + 1)
                .starts_with(|c: char| c.is_ascii_alphabetic() || c == '/' || c == '!')
        });
        if html {
            found.push(format!("{path}:{at}: raw HTML"));
        }
    }
    if fenced {
        found.push(format!("{path}: a block that is not closed"));
    }
    found
}

/// The version of the workspace that programs are released under.
fn version_of(manifest: &str) -> Option<String> {
    let line = manifest.lines().find(|l| l.starts_with("version = \""))?;
    line.split('"').nth(1).map(str::to_owned)
}

/// The release that the guide is about: the one in `Cargo.toml`, and for an alpha, a beta or a candidate the newest
/// full release on the page of changes, because that is what the usual address installs.
fn described<'a>(changes: &'a str, version: &'a str) -> Option<&'a str> {
    if !version.contains('-') {
        return Some(version);
    }
    changes
        .lines()
        .filter_map(|line| line.strip_prefix("## ")?.split_once(','))
        .map(|(release, _)| release)
        .find(|release| !release.contains('-'))
}

/// A release named in a command of these pages must be `version`, or `own` where there is one. The page about
/// upgrades names an old release in its text, and texts are not looked at.
fn version_problems(path: &str, text: &str, version: &str, own: Option<&str>) -> Vec<String> {
    let mut fenced = false;
    let mut found = Vec::new();
    for (n, line) in text.lines().enumerate() {
        if line.trim_start().starts_with("```") {
            fenced = !fenced;
            continue;
        }
        if !fenced {
            continue;
        }
        for (at, _) in line.match_indices("0.") {
            if before(line, at).ends_with(|c: char| c.is_ascii_digit() || c == '.') {
                continue;
            }
            let word: String = after(line, at)
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || ".-".contains(*c))
                .collect();
            let numbers = word.split('-').next().unwrap_or("");
            let is_version = numbers.split('.').count() == 3 && !before(line, at).ends_with(':');
            let word = word.trim_end_matches('.');
            let known = word == version || Some(word) == own || word.starts_with("0.0.0");
            if is_version && !known {
                found.push(format!(
                    "{path}:{}: names {word}, and this is {version}",
                    n + 1
                ));
            }
        }
    }
    found
}

// ---- links ----------------------------------------------------------------------------------

/// The targets of the Markdown links and images of a text, outside code.
fn links(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut fenced = false;
    for line in text.lines() {
        if line.trim_start().starts_with("```") {
            fenced = !fenced;
            continue;
        }
        if fenced {
            continue;
        }
        // A code span may be the text of a link, so only its content is taken out.
        let mut plain = String::new();
        for (i, piece) in line.split('`').enumerate() {
            if i % 2 == 0 {
                plain.push_str(piece);
            }
        }
        for (at, _) in plain.match_indices("](") {
            let rest = after(&plain, at + 2);
            if let Some(end) = rest.find(')') {
                found.push(before(rest, end).to_owned());
            }
        }
    }
    found
}

/// Why a link leads nowhere, or `None`. Links to other sites are not opened.
fn link_problem(from: &str, link: &str) -> Option<String> {
    if link.contains("://") || link.starts_with("mailto:") {
        return None;
    }
    let (file, anchor) = link.split_once('#').unwrap_or((link, ""));
    let target = if file.is_empty() {
        PathBuf::from(from)
    } else {
        let folder = Path::new(from).parent().unwrap_or(Path::new(""));
        match flat(&folder.join(file)) {
            Some(path) => path,
            None => return Some("leaves the repository".to_owned()),
        }
    };
    if !target.exists() {
        return Some("there is no such file".to_owned());
    }
    if anchor.is_empty() || target.extension().is_none_or(|e| e != "md") {
        return None;
    }
    let text = fs::read_to_string(&target).ok()?;
    (!anchors(&text).contains(anchor)).then(|| "there is no such heading".to_owned())
}

/// A path without `.` and `..`, or `None` if it goes above the repository.
fn flat(path: &Path) -> Option<PathBuf> {
    let mut out = PathBuf::new();
    for part in path.components() {
        match part {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    return None;
                }
            }
            other => out.push(other),
        }
    }
    Some(out)
}

/// The anchors of the headings, as GitHub makes them: lowercase, punctuation taken out, spaces to hyphens, and a
/// number behind the second heading of the same name.
fn anchors(text: &str) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    let mut fenced = false;
    for line in text.lines() {
        if line.trim_start().starts_with("```") {
            fenced = !fenced;
            continue;
        }
        let title = line.trim_start_matches('#');
        if fenced || title.len() == line.len() || !title.starts_with(' ') {
            continue;
        }
        let slug: String = title
            .trim()
            .to_lowercase()
            .chars()
            .filter(|c| c.is_alphanumeric() || matches!(c, ' ' | '-' | '_'))
            .map(|c| if c == ' ' { '-' } else { c })
            .collect();
        let mut name = slug.clone();
        let mut n = 0;
        while !found.insert(name.clone()) {
            n += 1;
            name = format!("{slug}-{n}");
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(words: &[&str]) -> BTreeSet<String> {
        words.iter().map(|w| (*w).to_owned()).collect()
    }

    #[test]
    fn anchors_are_the_ones_of_github() {
        let text = "# One\n## 4. Install `sw`\n## A proposal stays on \"Sent to\"\n```\n# no\n```\n## One\n## From 0.1.0-rc.1\n";
        assert_eq!(
            anchors(text),
            set(&[
                "one",
                "4-install-sw",
                "a-proposal-stays-on-sent-to",
                "one-1",
                "from-010-rc1"
            ])
        );
    }

    #[test]
    fn links_outside_code_are_found() {
        let text = "[a](b.md#c) `[x](y)` [`sw`](sw.md)\n```sh\n[n](o)\n```\n![p](images/q.png)";
        assert_eq!(links(text), ["b.md#c", "sw.md", "images/q.png"]);
        assert!(link_problem("docs/guide/a.md", "../../../x.md").is_some());
        assert!(link_problem("docs/guide/a.md", "nothing-here.md").is_some());
        assert_eq!(link_problem("docs/guide/a.md", "https://example.com"), None);
    }

    #[test]
    fn a_command_says_where_it_runs() {
        let good = "# T\n\n**On the server**, do it:\n\n```sh\nls\n```\n\n1. **On your computer**:\n\n   ```sh\n   ls\n   ```\n";
        assert!(
            form_problems("p", good).is_empty(),
            "{:?}",
            form_problems("p", good)
        );
        assert_eq!(
            form_problems("p", "# T\n\nDo it:\n\n```sh\nls\n```\n").len(),
            1
        );
        assert_eq!(form_problems("p", "# T\n\n```\nx\n```\n").len(), 1);
        assert_eq!(form_problems("p", "# T\n\na <b>c</b> and `<v>`\n").len(), 1);
        assert_eq!(form_problems("p", "# T\n\n```text\nx\n").len(), 1);
    }

    #[test]
    fn a_usage_text_gives_its_commands_and_options() {
        let source = "const USAGE: &str = \"usage: sw <command>\n  login [--horizon HOST[:PORT]]   sign in\n  node add U@H --name N   x\n           [--replace]\n  version\nRun by units: golive\";\n";
        assert_eq!(
            usage_of(source),
            set(&[
                "--horizon",
                "--name",
                "--replace",
                "login",
                "node add",
                "version"
            ])
        );
    }

    #[test]
    fn codes_and_fields_are_read_from_the_source() {
        assert_eq!(
            arrows_of("  Code::A => \"too_large\",\n  x => \"Not one\",\n"),
            set(&["too_large"])
        );
        let why = "fn why(code: &str) -> &str {\n    match code {\n        \"a_b\" | \"c\" => {\n            \"Words => here\"\n        }\n        _ => \"\",\n    }\n}\n\"d\" => 1";
        assert_eq!(explained_by(why), set(&["a_b", "c"]));
        assert_eq!(
            fields_of("Field::required(\"org\", T), Field::optional(\"node\", T)"),
            set(&["org", "node"])
        );
        assert_eq!(
            first_cells("| `a_b`, `c` | x |\n| Code | y |\n"),
            set(&["a_b", "c"])
        );
    }

    #[test]
    fn a_word_counts_only_on_its_own_in_a_code_span() {
        assert!(has_code("say `sw node add X`", "node add"));
        assert!(!has_code("say node add", "node add"));
        assert!(!has_code("`signers`", "signer"));
        assert!(!has_code("```text\n`login`\n```", "login"));
    }

    #[test]
    fn an_old_version_in_a_command_is_found() {
        let text =
            "0.1.0-rc.1\n```sh\nget 0.1.0-rc.1\nget 0.1.0-rc.2\nssh 127.0.0.1 10.0.0.5\n```\n";
        assert_eq!(version_problems("p", text, "0.1.0-rc.2", None).len(), 1);
        assert_eq!(
            version_problems("p", text, "0.1.0-rc.2", Some("0.1.0-rc.1")).len(),
            0
        );
        assert_eq!(
            version_problems("p", text, "0.1.0", Some("0.1.0-rc.2")).len(),
            1
        );
    }

    #[test]
    fn the_guide_is_about_the_newest_full_release() {
        let changes =
            "# What changed\n\n## 0.2.0-beta.1, today\n\n## 0.1.2, before\n\n## 0.1.1, long ago\n";
        assert_eq!(described(changes, "0.2.0-beta.1"), Some("0.1.2"));
        assert_eq!(described(changes, "0.2.0"), Some("0.2.0"));
        assert_eq!(described("## 0.2.0-beta.1, today\n", "0.2.0-beta.1"), None);
    }
}
