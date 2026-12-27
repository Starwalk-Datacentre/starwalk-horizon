//! Size budgets for the release binaries, and on Linux the checks that they are static and start
//! fast. This replaces tests/rust/budgets.sh. The numbers are proposals (docs/phase1-plan.md
//! section 8) and become final after step 1.2 measures them.
//!
//! `cargo xtask budgets <dir>` looks in <dir> for the programs by name. A program that is not
//! built is skipped. The static check reads the ELF headers itself, so it needs no `readelf`.

use crate::out::{say, warn};
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Instant;

const MIB: u64 = 1024 * 1024;

const BUDGETS: &[(&str, u64)] = &[
    ("sw", 8 * MIB),
    ("swh", 8 * MIB),
    ("starwalk-node", 3 * MIB),
    ("starwalk-node-priv", 3 * MIB),
    ("starwalk-node-lookup", 3 * MIB),
    ("starwalk-horizon-web", 12 * MIB),
    ("starwalk-horizon-agent", 12 * MIB),
    ("starwalk-horizon-parse", 12 * MIB),
    ("starwalk-horizon-issuer", 12 * MIB),
    ("starwalk-horizon-setup", 12 * MIB),
];

/// The start-up budget of `sw`, in milliseconds, the best of 20 runs.
const START_MS: u128 = 10;

pub(crate) fn run(args: &[String]) -> u8 {
    let Some(dir) = args.first() else {
        warn("usage: cargo xtask budgets <dir with the release binaries>");
        return 64;
    };
    let mut fail = false;
    for (name, budget) in BUDGETS {
        let path = Path::new(dir).join(name);
        let Ok(meta) = fs::metadata(&path) else {
            say(&format!("[-] {name}: not built, skipped"));
            continue;
        };
        if meta.len() > *budget {
            say(&format!(
                "[x] {name}: {} bytes, budget {budget}",
                meta.len()
            ));
            fail = true;
        } else {
            say(&format!(
                "[ok] {name}: {} bytes (budget {budget})",
                meta.len()
            ));
        }
        if cfg!(target_os = "linux")
            && let Some(why) = fs::read(&path).ok().and_then(|bytes| not_static(&bytes))
        {
            say(&format!("[x] {name} is not static ({why})"));
            fail = true;
        }
    }
    if cfg!(target_os = "linux") && !start_up_ok(&Path::new(dir).join("sw")) {
        fail = true;
    }
    u8::from(fail)
}

/// Runs `sw` 20 times and reports the best time. True if it is within the budget or not built.
fn start_up_ok(sw: &Path) -> bool {
    if !sw.is_file() {
        return true;
    }
    let mut best = u128::MAX;
    for _ in 0..20 {
        let started = Instant::now();
        let ran = Command::new(sw)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok();
        let took = started.elapsed().as_millis();
        if ran && took < best {
            best = took;
        }
    }
    if best > START_MS {
        say(&format!(
            "[x] sw start-up takes {best} ms (budget {START_MS})"
        ));
        false
    } else {
        say(&format!("[ok] sw start-up: {best} ms (budget {START_MS})"));
        true
    }
}

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        bytes.get(at..at.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn u64_at(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(at..at.checked_add(8)?)?.try_into().ok()?,
    ))
}

fn usize_at(bytes: &[u8], at: usize) -> Option<usize> {
    usize::try_from(u64_at(bytes, at)?).ok()
}

/// Why this file is not a static program, or `None` if it is static or not an ELF file.
/// Not static: it asks for a program loader (PT_INTERP) or lists a shared library (DT_NEEDED).
fn not_static(bytes: &[u8]) -> Option<&'static str> {
    const PT_DYNAMIC: u32 = 2;
    const PT_INTERP: u32 = 3;
    const DT_NEEDED: u64 = 1;
    if bytes.get(..4) != Some(b"\x7fELF".as_slice()) {
        return None;
    }
    // 64 bit, little endian: x86_64 and aarch64
    if bytes.get(4) != Some(&2) || bytes.get(5) != Some(&1) {
        return Some("not a 64 bit little endian ELF file");
    }
    let (Some(phoff), Some(phentsize), Some(phnum)) = (
        usize_at(bytes, 0x20),
        u16_at(bytes, 0x36),
        u16_at(bytes, 0x38),
    ) else {
        return Some("a damaged ELF header");
    };
    for i in 0..usize::from(phnum) {
        let Some(at) = i
            .checked_mul(usize::from(phentsize))
            .and_then(|o| o.checked_add(phoff))
        else {
            return Some("a damaged ELF header");
        };
        match u32_at(bytes, at) {
            Some(PT_INTERP) => return Some("it asks for a program loader"),
            Some(PT_DYNAMIC) => {
                let (Some(offset), Some(size)) = (
                    at.checked_add(8).and_then(|a| usize_at(bytes, a)),
                    at.checked_add(32).and_then(|a| usize_at(bytes, a)),
                ) else {
                    return Some("a damaged ELF header");
                };
                for n in 0..size / 16 {
                    let Some(entry) = n.checked_mul(16).and_then(|o| o.checked_add(offset)) else {
                        break;
                    };
                    match u64_at(bytes, entry) {
                        Some(DT_NEEDED) => return Some("it needs shared libraries"),
                        Some(0) | None => break,
                        Some(_) => {}
                    }
                }
            }
            Some(_) => {}
            None => return Some("a damaged ELF header"),
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::not_static;

    /// A minimal ELF64 file with the given program headers: (type, offset, size).
    fn elf(headers: &[(u32, u64, u64)], body: &[u8]) -> Vec<u8> {
        let mut f = vec![0u8; 64];
        f[..4].copy_from_slice(b"\x7fELF");
        f[4] = 2;
        f[5] = 1;
        f[0x20..0x28].copy_from_slice(&64u64.to_le_bytes());
        f[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
        f[0x38..0x3a].copy_from_slice(&u16::try_from(headers.len()).unwrap().to_le_bytes());
        for (ty, offset, size) in headers {
            let mut h = vec![0u8; 56];
            h[..4].copy_from_slice(&ty.to_le_bytes());
            h[8..16].copy_from_slice(&offset.to_le_bytes());
            h[32..40].copy_from_slice(&size.to_le_bytes());
            f.extend_from_slice(&h);
        }
        f.extend_from_slice(body);
        f
    }

    fn dynamic(tags: &[u64]) -> Vec<u8> {
        tags.iter()
            .flat_map(|t| t.to_le_bytes().into_iter().chain([0u8; 8]))
            .collect()
    }

    #[test]
    fn a_static_program_passes() {
        let body = dynamic(&[0]);
        let at = 64 + 56;
        assert_eq!(not_static(&elf(&[(2, at, 16)], &body)), None);
        assert_eq!(not_static(&elf(&[], &[])), None);
    }

    #[test]
    fn a_loader_or_a_library_fails() {
        assert!(not_static(&elf(&[(3, 0, 0)], &[])).is_some());
        let body = dynamic(&[1, 0]);
        assert!(not_static(&elf(&[(2, 64 + 56, 32)], &body)).is_some());
    }

    #[test]
    fn other_files_and_damage() {
        assert_eq!(not_static(b"MZ not an elf"), None);
        assert_eq!(not_static(b""), None);
        assert!(not_static(&elf(&[(2, 1 << 40, 1 << 40)], &[])).is_none());
        let mut short = elf(&[(3, 0, 0)], &[]);
        short.truncate(70);
        assert!(not_static(&short).is_some());
        let mut thirty_two_bit = elf(&[], &[]);
        thirty_two_bit[4] = 1;
        assert!(not_static(&thirty_two_bit).is_some());
    }
}
