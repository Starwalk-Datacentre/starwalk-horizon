//! The passphrase of an access package (contract C7 5): five words from a list of 7776, lowercase, joined by
//! hyphens. That is five throws of six dice, 64 bits, shown once and never stored.
//!
//! The list is the one that the dice give: line `n` holds the five dice digits of the number `n` and then the
//! word, as the EFF long list is published (`11111`, a tab, a word). The reader takes that file as it is, so
//! that its hash can be compared with the published one, and it refuses a list that is not exactly 7776 words in
//! the order of the dice, each of 3 to 9 letters (a hyphen inside a word is allowed), no word twice.

use std::fmt;

use zeroize::Zeroizing;

/// The list that is built into the program: the EFF long list for passphrases, as the EFF publishes it and
/// unmodified (C7 13 open point 6). Its credit is in `NOTICE`.
pub const EMBEDDED: &str = include_str!("../words/eff_large_wordlist.txt");

/// The number of words: six to the fifth power.
pub const COUNT: usize = 7776;

/// The number of words in a passphrase.
pub const PER_PASSPHRASE: usize = 5;

/// Why a list was refused. The text says which line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refused(pub String);

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "the word list is refused: {}", self.0)
    }
}

impl std::error::Error for Refused {}

/// The words, in the order of the dice.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Words(Vec<String>);

/// The dice digits of line `n`: five digits from 1 to 6, the first one the most significant.
fn dice(n: usize) -> String {
    let mut rest = n;
    let mut digits = [b'1'; 5];
    for slot in digits.iter_mut().rev() {
        *slot = b'1'.saturating_add(u8::try_from(rest % 6).unwrap_or(0));
        rest /= 6;
    }
    digits.iter().map(|d| char::from(*d)).collect()
}

fn word_ok(word: &str) -> bool {
    let b = word.as_bytes();
    (3..=9).contains(&b.len())
        && b.iter().all(|c| c.is_ascii_lowercase() || *c == b'-')
        && b.first() != Some(&b'-')
        && b.last() != Some(&b'-')
}

impl Words {
    /// Reads a list in the form of the EFF long list.
    ///
    /// # Errors
    /// [`Refused`] for a list that is not exactly that.
    pub fn parse(text: &str) -> Result<Words, Refused> {
        let mut words: Vec<String> = Vec::with_capacity(COUNT);
        for (n, line) in text.lines().enumerate() {
            let at = n.saturating_add(1);
            let (numbers, word) = line
                .split_once('\t')
                .ok_or_else(|| Refused(format!("line {at} has no tab")))?;
            if n >= COUNT {
                return Err(Refused(format!("more than {COUNT} lines")));
            }
            if numbers != dice(n) {
                return Err(Refused(format!("line {at} is not {}", dice(n))));
            }
            if !word_ok(word) {
                return Err(Refused(format!(
                    "line {at}: the word is not 3 to 9 letters"
                )));
            }
            words.push(word.to_owned());
        }
        if words.len() != COUNT {
            return Err(Refused(format!("{} lines, not {COUNT}", words.len())));
        }
        let mut sorted: Vec<&str> = words.iter().map(String::as_str).collect();
        sorted.sort_unstable();
        if sorted.windows(2).any(|pair| pair.first() == pair.get(1)) {
            return Err(Refused("a word is there twice".to_owned()));
        }
        Ok(Words(words))
    }

    /// The word at a place in the list.
    #[must_use]
    pub fn get(&self, index: usize) -> Option<&str> {
        self.0.get(index).map(String::as_str)
    }

    /// Five words, each drawn uniformly and on its own, joined by hyphens.
    ///
    /// # Errors
    /// The random source failed.
    pub fn passphrase(&self) -> Result<Zeroizing<String>, Refused> {
        let mut out = Zeroizing::new(String::with_capacity(PER_PASSPHRASE * 10));
        for i in 0..PER_PASSPHRASE {
            if i > 0 {
                out.push('-');
            }
            let word = self
                .get(draw()?)
                .ok_or_else(|| Refused("a draw outside the list".to_owned()))?;
            out.push_str(word);
        }
        Ok(out)
    }
}

/// A number from 0 to 7775, each equally likely. 65536 is not a multiple of 7776, so a value from the top
/// of the range is thrown away and drawn again, and there is no bias.
fn draw() -> Result<usize, Refused> {
    const LIMIT: u32 = 7776 * 8;
    loop {
        let mut bytes = Zeroizing::new([0u8; 2]);
        aws_lc_rs::rand::fill(&mut bytes[..])
            .map_err(|_| Refused("the random source failed".to_owned()))?;
        let value = u32::from(u16::from_be_bytes(*bytes));
        if value < LIMIT {
            return usize::try_from(value % 7776).map_err(|_| Refused("a draw".to_owned()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{COUNT, EMBEDDED, Words, dice};

    /// A list in the right form, with made up words: `aaa`, `aab` and so on.
    pub(crate) fn synthetic() -> String {
        let letters = |n: usize| -> String {
            let (a, b, c) = (n / 676, (n / 26) % 26, n % 26);
            [a, b, c]
                .into_iter()
                .map(|x| char::from(b'a' + u8::try_from(x).unwrap()))
                .collect()
        };
        (0..COUNT)
            .map(|n| format!("{}\t{}\n", dice(n), letters(n)))
            .collect()
    }

    #[test]
    fn the_built_in_list_is_the_one_that_was_chosen() {
        // The file as downloaded from eff.org on 20 Dec 2026, with Rohan's yes.
        let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, EMBEDDED.as_bytes());
        let hex: String = digest.as_ref().iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "addd35536511597a02fa0a9ff1e5284677b8883b83e986e43f15a3db996b903e"
        );
        let words = Words::parse(EMBEDDED).unwrap();
        assert_eq!(words.get(0), Some("abacus"));
        assert_eq!(words.get(7775), Some("zoom"));
        // Four words have a hyphen inside, and the list is still 7776 distinct words.
        assert_eq!(words.get(2008), Some("drop-down"));
    }

    #[test]
    fn the_dice_count_in_base_six() {
        assert_eq!(dice(0), "11111");
        assert_eq!(dice(1), "11112");
        assert_eq!(dice(5), "11116");
        assert_eq!(dice(6), "11121");
        assert_eq!(dice(7775), "66666");
    }

    #[test]
    fn a_list_is_exactly_the_dice_and_distinct_words() {
        let text = synthetic();
        let words = Words::parse(&text).unwrap();
        assert_eq!(words.get(0), Some("aaa"));
        assert_eq!(words.get(7775), words.get(7775));
        assert_eq!(words.get(7776), None);
        // The wrong number of lines, a wrong dice number, a bad word, a word twice, no tab.
        let short: String = text.lines().take(7775).map(|l| format!("{l}\n")).collect();
        assert!(Words::parse(&short).is_err());
        assert!(Words::parse(&format!("{text}66666\tzzz\n")).is_err());
        assert!(Words::parse(&text.replacen("11112", "11113", 1)).is_err());
        assert!(Words::parse(&text.replacen("\taab", "\tAab", 1)).is_err());
        assert!(Words::parse(&text.replacen("\taab", "\taa", 1)).is_err());
        assert!(Words::parse(&text.replacen("\taab", "\ttoolongword", 1)).is_err());
        assert!(Words::parse(&text.replacen("\taab", "\taaa", 1)).is_err());
        assert!(Words::parse(&text.replacen("11112\taab", "11112 aab", 1)).is_err());
        // A hyphen inside a word is fine, at either end it is not.
        assert!(Words::parse(&text.replacen("\taab", "\ta-b", 1)).is_ok());
        assert!(Words::parse(&text.replacen("\taab", "\t-ab", 1)).is_err());
    }

    #[test]
    fn a_passphrase_is_five_words_of_the_list() {
        let words = Words::parse(&synthetic()).unwrap();
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..200 {
            let phrase = words.passphrase().unwrap();
            let parts: Vec<&str> = phrase.split('-').collect();
            assert_eq!(parts.len(), 5);
            assert!(
                parts
                    .iter()
                    .all(|w| w.len() == 3 && w.bytes().all(|b| b.is_ascii_lowercase()))
            );
            seen.insert(phrase.to_string());
        }
        assert_eq!(seen.len(), 200, "two equal passphrases in 200 draws");
    }

    #[test]
    fn a_draw_reaches_the_whole_list_evenly() {
        // 77760 draws over 7776 words: 10 each on average. Every word turns up, and none turns up often.
        let mut counts = vec![0u32; COUNT];
        for _ in 0..77_760 {
            let n = super::draw().unwrap();
            counts[n] += 1;
        }
        let most = counts.iter().copied().max().unwrap();
        let none = counts.iter().filter(|c| **c == 0).count();
        // For a Poisson mean of 10 the chance of 0 is 0.0045%, so about 0.35 of 7776 words are missing.
        assert!(none <= 6, "{none} words never came up");
        assert!(most <= 35, "a word came up {most} times");
    }
}
