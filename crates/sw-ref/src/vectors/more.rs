//! More cases than the ones on disk: each is a stored case that is changed in a few places, with
//! the verdict of this reader. They come from a seed, as one line of text for each case, and the
//! product reads them with `sw-check lines`. So the two readers meet on inputs that nobody chose,
//! and neither has to know the other's code.
//!
//! A line is the name of the group, and then each file of the case as `<ending>:<hex>`, with one
//! space between them.

use super::evaluate::evaluate;
use super::mutations::mutate_once;
use super::{Case, Set};
use crate::prim::hex;
use crate::rng::Rng;

/// A file that may be changed: its case, its ending and its bytes.
type Base<'a> = (&'a Case, &'a str, &'a [u8]);

/// The largest file that gets changed. A larger one is a case about a size, and slow.
const MOST: usize = 8192;

/// The files that may be changed. The others say how a case is read, such as the verb of a call.
fn may_change(ending: &str, bytes: &[u8]) -> bool {
    matches!(ending, "in" | "sig" | "msg" | "sig1") && bytes.len() <= MOST
}

/// A piece of `from`, of up to 24 bytes, or one whole line of it.
fn piece<'a>(rng: &mut Rng, from: &'a [u8]) -> &'a [u8] {
    if rng.below(3) == 0 {
        let lines: Vec<&[u8]> = from.split_inclusive(|c| *c == b'\n').collect();
        return lines.get(rng.below(lines.len())).copied().unwrap_or(&[]);
    }
    let start = rng.below(from.len());
    let end = from.len().min(start.saturating_add(rng.between(1, 24)));
    from.get(start..end).unwrap_or(&[])
}

/// A change of whole lines, which is often still a good document: one is dropped, one is there
/// twice, or one gets the value that the same key has in the other case.
fn change_lines(rng: &mut Rng, base: &[u8], other: &[u8]) -> Vec<u8> {
    let mut lines: Vec<&[u8]> = base.split_inclusive(|c| *c == b'\n').collect();
    let at = rng.below(lines.len());
    let Some(line) = lines.get(at).copied() else {
        return base.to_vec();
    };
    match rng.below(6) {
        0 => {
            lines.remove(at);
        }
        1 => lines.insert(at, line),
        _ => {
            let key = |line: &[u8]| line.iter().position(|c| *c == b' ').unwrap_or(line.len());
            let same: Vec<&[u8]> = other
                .split_inclusive(|c| *c == b'\n')
                .filter(|l| l.get(..key(l)) == line.get(..key(line)))
                .collect();
            if let (Some(slot), Some(l)) = (lines.get_mut(at), same.get(rng.below(same.len()))) {
                *slot = l;
            }
        }
    }
    lines.concat()
}

/// One change: a line, a byte as in the stored cases, or a piece of a case of the same group that
/// is put in, in the place of nothing or of a few bytes.
fn change(rng: &mut Rng, base: &[u8], other: &[u8]) -> Vec<u8> {
    match rng.below(4) {
        0 | 1 => return change_lines(rng, base, other),
        2 => return mutate_once(rng, base),
        _ => {}
    }
    let start = rng.below(base.len().saturating_add(1));
    let gone = if rng.below(2) == 0 { 0 } else { rng.below(24) };
    let end = base.len().min(start.saturating_add(gone));
    let mut out = base.get(..start).unwrap_or(&[]).to_vec();
    out.extend_from_slice(piece(rng, other));
    out.extend_from_slice(base.get(end..).unwrap_or(&[]));
    out
}

fn line(group: &str, case: &Case, ending: &str, changed: Vec<u8>) -> String {
    let mut files = case.files.clone();
    files.remove("verdict");
    files.insert(ending.to_string(), changed);
    let verdict = format!("{}\n", evaluate(group, &files));
    files.insert("verdict".to_string(), verdict.into_bytes());
    let mut out = group.to_string();
    for (ending, bytes) in &files {
        out.push_str(&format!(" {ending}:{}", hex(bytes)));
    }
    out
}

/// `count` lines from `seed`, each given to `take`. Every group gets about as many. Three in four
/// start from a case that is accepted, when the group has one.
pub fn lines(set: &Set, seed: u64, count: usize, mut take: impl FnMut(&str)) {
    let mut groups = Vec::new();
    for name in set.counts().keys() {
        let mut bases: Vec<Base<'_>> = Vec::new();
        for case in set.cases.iter().filter(|case| case.group == *name) {
            for (ending, bytes) in &case.files {
                if may_change(ending, bytes) {
                    bases.push((case, ending.as_str(), bytes.as_slice()));
                }
            }
        }
        if !bases.is_empty() {
            let good = |(case, _, _): &&Base<'_>| {
                let verdict = case.files.get("verdict");
                verdict.is_some_and(|v| v.starts_with(b"accept"))
            };
            let good: Vec<_> = bases.iter().filter(good).copied().collect();
            groups.push((*name, bases, good));
        }
    }
    let mut rng = Rng::new(seed);
    for n in 0..count {
        let Some((group, bases, good)) = groups.get(n % groups.len().max(1)) else {
            return;
        };
        let from = if good.is_empty() || rng.below(4) == 0 {
            bases
        } else {
            good
        };
        let (at, beside) = (rng.below(from.len()), rng.below(bases.len()));
        let (Some((case, ending, base)), Some((_, _, other))) = (from.get(at), bases.get(beside))
        else {
            return;
        };
        let mut changed = base.to_vec();
        for _ in 0..rng.between(1, 2) {
            changed = change(&mut rng, &changed, other);
        }
        take(&line(group, case, ending, changed));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_seed_gives_the_same_lines_and_each_says_its_verdict() {
        let mut set = Set::default();
        let good = b"1.*\n1.2\n1.3\n".to_vec();
        set.add("line-order", "a", vec![("in", good)], "accept second");
        let make = |seed| {
            let mut out = Vec::new();
            lines(&set, seed, 40, |line| out.push(line.to_string()));
            out
        };
        assert_eq!(make(1), make(1));
        assert_ne!(make(1), make(2));
        assert_eq!(make(1).len(), 40);
        for line in make(1) {
            assert!(line.starts_with("line-order in:"), "{line}");
            assert!(line.contains(" verdict:"), "{line}");
        }
    }

    #[test]
    fn a_set_with_nothing_to_change_gives_no_line() {
        let mut count = 0;
        lines(&Set::default(), 1, 10, |_| count += 1);
        assert_eq!(count, 0);
    }
}
