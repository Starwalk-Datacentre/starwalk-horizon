//! Which versions an app may take: the type `line` of C1 section 3.4.2.
//!
//! A line is a tag with stars. Each star stands for one run of 1 to 18 digits, and it has no digit and no other star
//! beside it. So there is one way to lay a tag over a line, and it is found from left to right without trying.

use std::cmp::Ordering;
use std::fmt;

use crate::rules;

/// The most stars in one line.
const MAX_STARS: usize = 8;

/// The most digits that a star stands for. Such a number fits in 64 bits.
const MAX_DIGITS: usize = 18;

/// A version line, such as `16.*-alpine`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct VersionLine(String);

impl VersionLine {
    /// Reads a line, or gives `None` when the text is not one.
    #[must_use]
    pub fn parse(text: &str) -> Option<VersionLine> {
        // A star stands where a digit may stand, so with a digit in each place the text must be a tag.
        let shape = rules::is_tag(&text.replace('*', "0"));
        let stars = text.bytes().filter(|b| *b == b'*').count();
        let number = |b: Option<&u8>| b.is_some_and(|b| b.is_ascii_digit() || *b == b'*');
        let bytes = text.as_bytes();
        let alone = bytes.iter().enumerate().all(|(at, b)| {
            *b != b'*'
                || !(number(at.checked_sub(1).and_then(|before| bytes.get(before)))
                    || number(at.checked_add(1).and_then(|after| bytes.get(after))))
        });
        (shape && stars <= MAX_STARS && alone).then(|| VersionLine(text.to_owned()))
    }

    /// The line as it is written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether the line is one tag. Then it has no higher version, only new content behind the same name.
    #[must_use]
    pub fn is_one_tag(&self) -> bool {
        !self.0.contains('*')
    }

    /// The number that stands at each star, or `None` when the tag is not in the line.
    fn numbers(&self, tag: &str) -> Option<Vec<u64>> {
        if !rules::is_tag(tag) {
            return None;
        }
        let mut parts = self.0.split('*');
        let mut rest = tag.strip_prefix(parts.next()?)?;
        let mut numbers = Vec::new();
        for part in parts {
            let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
            if !(1..=MAX_DIGITS).contains(&digits) {
                return None;
            }
            let (number, after) = rest.split_at_checked(digits)?;
            numbers.push(number.parse().ok()?);
            rest = after.strip_prefix(part)?;
        }
        rest.is_empty().then_some(numbers)
    }

    /// Whether a tag is in the line: the same text with a number in the place of each star.
    #[must_use]
    pub fn holds(&self, tag: &str) -> bool {
        self.numbers(tag).is_some()
    }

    /// Compares two tags of the line. `Greater` means that `a` is the higher one. `None` when one of them is not in
    /// the line.
    ///
    /// The larger number at the first star where they differ decides. With equal numbers the shorter tag is higher,
    /// and then the one that sorts first. So only the same text is equal.
    #[must_use]
    pub fn compare(&self, a: &str, b: &str) -> Option<Ordering> {
        let numbers = self.numbers(a)?.cmp(&self.numbers(b)?);
        Some(
            numbers
                .then_with(|| b.len().cmp(&a.len()))
                .then_with(|| b.cmp(a)),
        )
    }
}

impl fmt::Display for VersionLine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
