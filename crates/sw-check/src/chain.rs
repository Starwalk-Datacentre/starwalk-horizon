//! `sw-check chain`: a node's receipts, checked as `sw` will check them (C6 9), from a journal
//! file: the frames that the helper appends (C10 6.2). The key is the node's report key, as
//! `starwalk-node-priv key` prints it for root.

use sw_frame::ReadError;
use sw_journal::both::Receipt;
use sw_journal::chain::{Chain, Word};
use sw_journal::journal::TABLE;
use sw_text::PublicKey;

/// What the check found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checked {
    /// One line for each receipt, then one for the chain.
    pub lines: Vec<String>,
    /// Every receipt verified and the chain has no break.
    pub held: bool,
}

fn line(receipt: &Receipt) -> String {
    format!(
        "{:>3}  {:6}  {:9}  {}",
        receipt.rseq(),
        receipt.kind(),
        receipt.result(),
        receipt.code()
    )
}

/// Checks every receipt of a journal against the key, in order.
///
/// # Errors
/// The key is no `ssh-ed25519` public key, or the file is not a journal.
pub fn check(node: &str, key: &str, journal: &[u8]) -> Result<Checked, String> {
    let key = PublicKey::parse(key.trim()).map_err(|e| format!("the key: {e}"))?;
    let mut chain = Chain::new(node, &key);
    let mut stream = journal;
    let mut checked = Checked {
        lines: Vec::new(),
        held: true,
    };
    let mut count = 0;
    loop {
        let frame = match sw_frame::read_frame(&mut stream, &TABLE) {
            Ok(frame) => frame,
            Err(ReadError::Closed) => break,
            Err(error) => return Err(format!("not a journal: {error}")),
        };
        let [receipt, signature] = <[Vec<u8>; 2]>::try_from(frame.parts)
            .map_err(|_| "not a journal: a record without two parts".to_owned())?;
        count += 1;
        let word = match chain.receipt(&receipt, &signature) {
            Ok(receipt) => {
                checked.lines.push(line(&receipt));
                continue;
            }
            // A new journal. `sw` asks the admin to confirm it; here it is shown and taken.
            Err(Word::Restart) => {
                let epoch = Receipt::parse(&receipt).map_err(|e| e.to_string())?.epoch();
                chain.confirm_restart(epoch);
                checked
                    .lines
                    .push(format!("     the journal restarted: epoch {epoch}"));
                match chain.receipt(&receipt, &signature) {
                    Ok(receipt) => {
                        checked.lines.push(line(&receipt));
                        continue;
                    }
                    Err(word) => word,
                }
            }
            Err(word) => word,
        };
        // Nothing of a receipt that does not hold is shown.
        checked
            .lines
            .push(format!("record {count} of the file: {word}"));
        checked.held = false;
        break;
    }
    checked.lines.push(if checked.held {
        format!("{count} receipts, the chain holds")
    } else {
        "the chain does not hold".to_owned()
    });
    Ok(checked)
}

#[cfg(test)]
mod tests {
    use super::check;

    fn example(name: &str) -> Vec<u8> {
        let path = format!(
            "{}/../../docs/contracts/examples/{name}",
            env!("CARGO_MANIFEST_DIR")
        );
        std::fs::read(path).unwrap()
    }

    #[test]
    fn the_example_journal() {
        let signers = String::from_utf8(example("wire/allowed_signers_node")).unwrap();
        let key: Vec<&str> = signers.split_whitespace().skip(2).take(2).collect();
        let key = key.join(" ");
        let journal = example("internal/journal.bin");
        let found = check("app-1", &key, &journal).unwrap();
        assert!(found.held, "{:?}", found.lines);
        assert_eq!(found.lines.last().unwrap(), "2 receipts, the chain holds");
        // The first receipt taken out: a gap.
        let first = 2 + 8 + 430 + 310;
        let found = check("app-1", &key, &journal[first..]).unwrap();
        assert_eq!(found.lines[0], "record 1 of the file: gap");
        // One byte of the first receipt changed: forged.
        let mut changed = journal.clone();
        changed[first - 400] ^= 1;
        let found = check("app-1", &key, &changed).unwrap();
        assert_eq!(found.lines[0], "record 1 of the file: forged");
        assert!(!found.held);
        assert!(check("app-1", "ssh-ed25519 nothing", &journal).is_err());
        assert!(check("app-1", &key, b"not a journal").is_err());
    }
}
