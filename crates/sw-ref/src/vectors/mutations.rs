//! Single byte mutations of the valid examples, made from a fixed seed. Each case is one
//! example with one byte replaced, removed or inserted, and the verdict that this reader gives.
//! Most are refused. Some are still good documents, and those are accepted with the digest of
//! what the writer produces from them.

use super::Set;
use super::docs::{EXAMPLES, Examples, Group, group_name};
use crate::examples::{Built, Fixed};
use crate::frames::Sender;
use crate::rng::Rng;

/// How many mutations of each example.
const PER_EXAMPLE: usize = 8;

/// The bytes a mutation may put in: mostly printable ones, and the ones a document must refuse.
fn new_byte(rng: &mut Rng) -> u8 {
    match rng.below(10) {
        0 => b'\n',
        1 => b'\r',
        2 => b'\t',
        3 => 0,
        4 => 0x7f,
        5 => 0x80_u8.saturating_add(u8::try_from(rng.below(128)).unwrap_or(0)),
        6 => b' ',
        _ => 0x20_u8.saturating_add(u8::try_from(rng.below(95)).unwrap_or(0)),
    }
}

/// One byte replaced (5 times in 8), removed (2 in 8) or inserted (1 in 8). The result is never
/// the same as what it started from.
pub fn mutate_once(rng: &mut Rng, base: &[u8]) -> Vec<u8> {
    loop {
        let mut b = base.to_vec();
        if b.is_empty() {
            return vec![new_byte(rng)];
        }
        let at = rng.below(b.len());
        match rng.below(8) {
            0..=4 => {
                let c = new_byte(rng);
                if let Some(slot) = b.get_mut(at) {
                    *slot = c;
                }
            }
            5 | 6 => {
                b.remove(at);
            }
            _ => b.insert(at, new_byte(rng)),
        }
        if b != base {
            return b;
        }
    }
}

/// Adds the mutations of the examples that are documents, of the signature files and of the
/// frames.
///
/// # Errors
///
/// What went wrong, in a few words.
pub fn add_all(set: &mut Set, built: &Built, fixed: &Fixed) -> Result<(), String> {
    let ex = Examples::new(built, fixed);
    let mut rng = Rng::new(0x5eed_2026_1219);
    for (group, path, verb) in EXAMPLES {
        let base = ex.get(path);
        let name = path.rsplit('/').next().unwrap_or(path).replace('.', "-");
        for n in 0..PER_EXAMPLE {
            let mutated = mutate_once(&mut rng, &base);
            Group::new(set, group_name(group)?).add(&format!("mut-{name}-{n}"), &mutated, *verb);
        }
    }
    // the signature files, as the signature file reader sees them
    for (name, path) in [
        ("intent-admin-lead", "intent.admin-lead.sig"),
        ("policy-owner", "policy.sig"),
        ("login-answer", "api/challenge.sig"),
    ] {
        let base = built.get(path).unwrap_or_default().to_vec();
        for n in 0..PER_EXAMPLE {
            let mutated = mutate_once(&mut rng, &base);
            let line = match crate::sshsig::dearmor(&mutated) {
                Ok(blob) => format!(
                    "accept sha256:{}",
                    crate::prim::hex(&crate::prim::sha256(&blob))
                ),
                Err(e) => format!("refuse {}", e.code.as_str()),
            };
            set.add(
                "sshsig-file",
                &format!("mut-{name}-{n}"),
                vec![("in", mutated)],
                &line,
            );
        }
    }
    // the frames
    for (name, path, sender) in [
        ("hello", "wire/frame-hello.bin", Sender::Node),
        ("work", "wire/frame-work.bin", Sender::Horizon),
    ] {
        let base = built.get(path).unwrap_or_default().to_vec();
        let who = if sender == Sender::Node {
            "node"
        } else {
            "horizon"
        };
        for n in 0..PER_EXAMPLE {
            let mutated = mutate_once(&mut rng, &base);
            let line = match crate::frames::unpack_wire(&mutated, sender) {
                Ok(frame) => crate::frames::repack(&frame).map_or_else(
                    || "refuse internal".to_string(),
                    |b| {
                        format!(
                            "accept sha256:{}",
                            crate::prim::hex(&crate::prim::sha256(&b))
                        )
                    },
                ),
                Err(e) => format!("refuse {}", e.code.as_str()),
            };
            set.add(
                "frame",
                &format!("mut-{name}-{n}"),
                vec![("in", mutated), ("sender", format!("{who}\n").into_bytes())],
                &line,
            );
        }
    }
    Ok(())
}
