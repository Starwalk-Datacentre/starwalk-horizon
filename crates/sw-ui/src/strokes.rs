//! The paths of logos take half a byte for most of their characters, so that a program that shows them is about two
//! megabytes smaller. `build.rs` packs them from the lists in `assets/icons/`, which stay readable, and refuses to
//! build when one does not come back exactly as it was. Both use this file.

/// The signs of digits come first: each takes one half. Any other takes two: which sixteen, and which of them.
const SIGNS: &[u8; 37] = b".102-3 456789calhvzmMHVLCZsAqStQTeE,+";
const SHORT: usize = 13;
/// The last half of a path with an odd number of them.
const END: u8 = 15;

/// Packs a path, or gives nothing when a sign is not one of a path.
#[allow(dead_code)]
pub(crate) fn pack(path: &str) -> Option<Vec<u8>> {
    let mut halves = Vec::with_capacity(path.len());
    for sign in path.bytes() {
        let at = SIGNS.iter().position(|held| *held == sign)?;
        match at.checked_sub(SHORT) {
            None => halves.push(u8::try_from(at).ok()?),
            Some(rest) => {
                halves.push(u8::try_from(SHORT + rest / 16).ok()?);
                halves.push(u8::try_from(rest % 16).ok()?);
            }
        }
    }
    Some(
        halves
            .chunks(2)
            .map(|two| {
                let first = two.first().copied().unwrap_or(END);
                first << 4 | two.get(1).copied().unwrap_or(END)
            })
            .collect(),
    )
}

/// The path again.
pub(crate) fn unpack(packed: &[u8]) -> String {
    let mut path = String::with_capacity(packed.len() * 2);
    let mut halves = packed.iter().flat_map(|byte| [byte >> 4, byte & 15]);
    while let Some(half) = halves.next() {
        let half = usize::from(half);
        let at = match half.checked_sub(SHORT) {
            None => half,
            Some(group) => {
                // The end, or what no path has.
                let Some(next) = halves.next() else { break };
                SHORT + group * 16 + usize::from(next)
            }
        };
        if let Some(sign) = SIGNS.get(at) {
            path.push(char::from(*sign));
        }
    }
    path
}

#[cfg(test)]
mod tests {
    use super::{SIGNS, pack, unpack};

    #[test]
    fn a_path_comes_back_as_it_was() {
        let every: String = SIGNS.iter().map(|sign| char::from(*sign)).collect();
        for path in ["", "M", "M0", "M0 0h24v24H0z", "m1.5-2e-4,3+1", &every] {
            let packed = pack(path);
            assert_eq!(packed.map(|p| unpack(&p)).as_deref(), Some(path));
        }
        assert_eq!(pack("M0 0\""), None);
        assert_eq!(pack("M0 0").map(|p| p.len()), Some(3));
    }
}
