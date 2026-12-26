//! Release versions, as their tags write them: `X.Y.Z`, or `X.Y.Z-pre` for a candidate. They are ordered as
//! semantic versioning orders them, so that `swh upgrade` can refuse an older one, and `sw node add` knows which
//! server has older software than itself.

use std::cmp::Ordering;

/// One part of a pre release name. A number sorts before a word.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Part {
    Number(u64),
    Word(String),
}

/// The version of a release.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Version {
    numbers: (u64, u64, u64),
    pre: Vec<Part>,
}

impl Version {
    /// A version that a release can have, or `None`.
    #[must_use]
    pub fn parse(text: &str) -> Option<Version> {
        if !crate::is_version(text) {
            return None;
        }
        let (release, pre) = match text.split_once('-') {
            Some((release, pre)) => (release, Some(pre)),
            None => (text, None),
        };
        let mut numbers = release.split('.').map(|n| n.parse::<u64>().ok());
        let numbers = (numbers.next()??, numbers.next()??, numbers.next()??);
        let pre = pre.map_or_else(Vec::new, |pre| {
            pre.split('.')
                .map(|part| {
                    part.parse()
                        .map_or_else(|_| Part::Word(part.to_owned()), Part::Number)
                })
                .collect()
        });
        Some(Version { numbers, pre })
    }

    /// The three numbers, as a C1 `version` holds them.
    #[must_use]
    pub fn base(&self) -> Option<(u16, u16, u16)> {
        let (major, minor, patch) = self.numbers;
        Some((
            u16::try_from(major).ok()?,
            u16::try_from(minor).ok()?,
            u16::try_from(patch).ok()?,
        ))
    }
}

impl Ord for Version {
    fn cmp(&self, other: &Version) -> Ordering {
        self.numbers.cmp(&other.numbers).then_with(|| {
            // A candidate comes before its release.
            match (self.pre.is_empty(), other.pre.is_empty()) {
                (true, true) => Ordering::Equal,
                (true, false) => Ordering::Greater,
                (false, true) => Ordering::Less,
                (false, false) => self.pre.cmp(&other.pre),
            }
        })
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Version) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::Version;

    #[test]
    fn versions_in_order() {
        let ordered = [
            "0.1.0-alpha",
            "0.1.0-rc.1",
            "0.1.0-rc.2",
            "0.1.0-rc.10",
            "0.1.0",
            "0.1.1",
            "0.2.0-rc.1",
            "0.10.0",
            "1.0.0",
        ];
        let parsed: Vec<Version> = ordered.iter().map(|v| Version::parse(v).unwrap()).collect();
        assert!(parsed.windows(2).all(|w| w[0] < w[1]), "{parsed:?}");
        assert_eq!(
            Version::parse("0.1.0-rc.1").unwrap().base(),
            Some((0, 1, 0))
        );
        for no in [
            "1.2", "1.2.3.4", "v1.2.3", "1.2.x", "", "1.2.3-", "../1.2.3",
        ] {
            assert_eq!(Version::parse(no), None, "{no}");
        }
        assert!(Version::parse(env!("CARGO_PKG_VERSION")).is_some());
    }
}
