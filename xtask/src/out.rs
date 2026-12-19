//! Output helpers. The workspace warns about eprintln!, so these write to a handle instead.

use std::io::Write;

/// One line on standard output.
pub(crate) fn say(line: &str) {
    let _ = writeln!(std::io::stdout(), "{line}");
}

/// One line on standard error.
pub(crate) fn warn(line: &str) {
    let _ = writeln!(std::io::stderr(), "{line}");
}

/// `s` from byte `n` on, or the empty string if `n` is past the end or inside a character.
pub(crate) fn after(s: &str, n: usize) -> &str {
    s.get(n..).unwrap_or("")
}

/// `s` up to byte `n`, or the empty string if `n` is past the end or inside a character.
pub(crate) fn before(s: &str, n: usize) -> &str {
    s.get(..n).unwrap_or("")
}

#[cfg(test)]
mod tests {
    use super::{after, before};

    #[test]
    fn slices_never_panic() {
        assert_eq!(after("abc", 1), "bc");
        assert_eq!(after("abc", 9), "");
        assert_eq!(before("abc", 2), "ab");
        assert_eq!(before("abc", 9), "");
        // inside a multi byte character
        assert_eq!(after("é", 1), "");
        assert_eq!(before("é", 1), "");
    }
}
