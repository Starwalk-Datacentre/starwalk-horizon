//! What `sw` checks of a node's receipts and reports, against the report key that it pinned
//! itself (contract C6 9). Horizon's word is never used. A chain can hold receipts of both versions.
//!
//! The answer is one of `ok`, `gap`, `restart`, `stale`, `behind` and `forged`.

use std::collections::BTreeMap;
use std::fmt;

use sw_sig::{Namespace, Require, sha256, verify};
use sw_text::PublicKey;

use crate::both::{Receipt, Report};

/// The seconds that a report's `time` may lie from now before it is stale.
pub const FRESH_SECONDS: u64 = 600;

/// What is wrong with what a node or Horizon showed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Word {
    /// A receipt is missing: Horizon holds one back.
    Gap,
    /// The journal started again. The admin is asked to confirm it.
    Restart,
    /// The report is old.
    Stale,
    /// The node's policy is older than the newest bundle the admin knows.
    Behind,
    /// Something that the node cannot have made, or not honestly.
    Forged,
}

impl Word {
    /// The word as `sw` says it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Word::Gap => "gap",
            Word::Restart => "restart",
            Word::Stale => "stale",
            Word::Behind => "behind",
            Word::Forged => "forged",
        }
    }
}

impl fmt::Display for Word {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// What has been verified of one node.
#[derive(Clone, Debug)]
pub struct Chain {
    node: String,
    keys: [Vec<u8>; 1],
    epoch: Option<u32>,
    digests: BTreeMap<u32, [u8; 32]>,
    seq: Option<u32>,
}

impl Chain {
    /// A node whose key was just pinned and of which nothing has been seen.
    #[must_use]
    pub fn new(node: &str, key: &PublicKey) -> Chain {
        Chain {
            node: node.to_owned(),
            keys: [key.blob().to_vec()],
            epoch: None,
            digests: BTreeMap::new(),
            seq: None,
        }
    }

    /// A node as `sw` left it, from what it recorded (C6 9): the journal's epoch, the newest receipt it holds
    /// with its digest, and the number of the newest report it checked. With no receipt, the next is the first
    /// of the epoch.
    #[must_use]
    pub fn resume(
        node: &str,
        key: &PublicKey,
        epoch: u32,
        last: Option<(u32, [u8; 32])>,
        seq: Option<u32>,
    ) -> Chain {
        let mut chain = Chain::new(node, key);
        chain.epoch = Some(epoch);
        chain.digests.extend(last);
        chain.seq = seq;
        chain
    }

    /// The newest receipt verified: its epoch, number and digest.
    #[must_use]
    pub fn last(&self) -> Option<(u32, u32, [u8; 32])> {
        let epoch = self.epoch?;
        let (rseq, digest) = self.digests.iter().next_back()?;
        Some((epoch, *rseq, *digest))
    }

    /// Takes the new journal that the admin confirmed.
    pub fn confirm_restart(&mut self, epoch: u32) {
        self.epoch = Some(epoch);
        self.digests.clear();
        self.seq = None;
    }

    fn signed_by_the_node(&self, message: &[u8], signature: &[u8]) -> Result<(), Word> {
        verify(
            signature,
            message,
            Namespace::Report,
            &self.keys,
            Require::Any,
        )
        .map(|_| ())
        .map_err(|_| Word::Forged)
    }

    /// Checks a receipt and, if it holds, takes it into the chain. One already held, byte for
    /// byte, is fine.
    ///
    /// # Errors
    /// The word for what is wrong. A `restart` changes nothing until it is confirmed.
    pub fn receipt(&mut self, receipt: &[u8], signature: &[u8]) -> Result<Receipt, Word> {
        self.signed_by_the_node(receipt, signature)?;
        let parsed = Receipt::parse(receipt).map_err(|_| Word::Forged)?;
        if parsed.node() != self.node {
            return Err(Word::Forged);
        }
        let digest = sha256(receipt).map_err(|_| Word::Forged)?;
        match self.epoch {
            Some(epoch) if parsed.epoch() < epoch => return Err(Word::Forged),
            Some(epoch) if parsed.epoch() > epoch => return Err(Word::Restart),
            _ => {}
        }
        if parsed.rseq() == 1 && parsed.prev() != [0; 32] {
            return Err(Word::Forged);
        }
        match self.digests.iter().next_back() {
            None if parsed.rseq() != 1 => return Err(Word::Gap),
            None => {}
            Some((&last, &before)) => {
                if let Some(held) = self.digests.get(&parsed.rseq()) {
                    return if *held == digest {
                        Ok(parsed)
                    } else {
                        Err(Word::Forged)
                    };
                }
                if parsed.rseq() != last.saturating_add(1) || parsed.prev() != before {
                    return Err(Word::Gap);
                }
            }
        }
        self.epoch = Some(parsed.epoch());
        self.digests.insert(parsed.rseq(), digest);
        Ok(parsed)
    }

    /// Checks a report, the last step of C6 9: it names no receipt that is not held, its number is
    /// newer than the last and its time is near `now`. `newest_bundle` is the highest policy
    /// version that the admin knows, 0 if none.
    ///
    /// # Errors
    /// `forged` when nothing of the report can be trusted, and `restart` when it is of a journal
    /// that the admin has not confirmed.
    pub fn report(
        &mut self,
        report: &[u8],
        signature: &[u8],
        now: u64,
        newest_bundle: u32,
    ) -> Result<(Report, Vec<Word>), Word> {
        self.signed_by_the_node(report, signature)?;
        let parsed = Report::parse(report).map_err(|_| Word::Forged)?;
        if parsed.node != self.node {
            return Err(Word::Forged);
        }
        match self.epoch {
            Some(epoch) if parsed.epoch < epoch => return Err(Word::Forged),
            Some(epoch) if parsed.epoch > epoch => return Err(Word::Restart),
            _ => {}
        }
        let mut words = Vec::new();
        let newest = self.digests.keys().next_back().copied().unwrap_or(0);
        if parsed.rseq == 0 {
            if parsed.rdigest != [0; 32] {
                return Err(Word::Forged);
            }
        } else if parsed.rseq > newest {
            words.push(Word::Gap);
        } else if self
            .digests
            .get(&parsed.rseq)
            .is_some_and(|held| *held != parsed.rdigest)
        {
            return Err(Word::Forged);
        }
        let old = self.seq.is_some_and(|seq| parsed.seq <= seq);
        if old || parsed.time.abs_diff(now) > FRESH_SECONDS {
            words.push(Word::Stale);
        }
        if parsed.policy_version < newest_bundle {
            words.push(Word::Behind);
        }
        self.seq = Some(self.seq.map_or(parsed.seq, |seq| seq.max(parsed.seq)));
        Ok((parsed, words))
    }
}

#[cfg(test)]
mod tests {
    use sw_docs::{Receipt, Report, v2};
    use sw_sig::{Namespace, Signer, sha256};
    use sw_text::PublicKey;

    use super::{Chain, Word};
    use crate::both;

    fn example(name: &str) -> Vec<u8> {
        let path = format!(
            "{}/../../docs/contracts/examples/wire/{name}",
            env!("CARGO_MANIFEST_DIR")
        );
        std::fs::read(path).unwrap()
    }

    fn pinned() -> PublicKey {
        let line = String::from_utf8(example("allowed_signers_node")).unwrap();
        // The line is the name, the namespace option, then the key.
        let key: Vec<&str> = line.split_whitespace().skip(2).take(2).collect();
        PublicKey::parse(&key.join(" ")).unwrap()
    }

    /// A node of our own, to make the receipts that a real node would not.
    struct Node(Signer);

    impl Node {
        fn new() -> Node {
            Node(Signer::from_seed(&[3; 32]).unwrap())
        }

        fn sign(&self, bytes: &[u8]) -> Vec<u8> {
            self.0.sign(Namespace::Report, bytes).unwrap()
        }

        fn receipt(&self, epoch: u32, rseq: u32, prev: [u8; 32], time: u64) -> Vec<u8> {
            let mut receipt = Receipt::parse(&example("receipt2")).unwrap();
            receipt.epoch = epoch;
            receipt.rseq = rseq;
            receipt.prev = prev;
            receipt.time = time;
            receipt.to_bytes().unwrap()
        }

        fn add(&self, chain: &mut Chain, bytes: &[u8]) -> Result<(), Word> {
            chain.receipt(bytes, &self.sign(bytes)).map(|_| ())
        }
    }

    /// The example chain, a missing receipt, a swapped receipt, a repeated `rseq` with other
    /// bytes, a higher epoch and a lower one.
    #[test]
    fn chain_verify() {
        let mut chain = Chain::new("app-1", &pinned());
        for name in ["receipt1", "receipt2", "receipt2"] {
            let signature = example(&format!("{name}.sig"));
            assert!(chain.receipt(&example(name), &signature).is_ok(), "{name}");
        }
        assert_eq!(chain.last().map(|l| (l.0, l.1)), Some((1_797_599_000, 2)));
        let mut late = Chain::new("app-1", &pinned());
        let signature = example("receipt2.sig");
        assert_eq!(
            late.receipt(&example("receipt2"), &signature).map(|_| ()),
            Err(Word::Gap)
        );
        let mut other = Chain::new("web-1", &pinned());
        let signature = example("receipt1.sig");
        assert_eq!(
            other.receipt(&example("receipt1"), &signature).map(|_| ()),
            Err(Word::Forged)
        );

        let node = Node::new();
        let mut chain = Chain::new("app-1", node.0.public());
        let first = node.receipt(100, 1, [0; 32], 1);
        let second = node.receipt(100, 2, sha256(&first).unwrap(), 2);
        let third = node.receipt(100, 3, sha256(&second).unwrap(), 3);
        assert_eq!(node.add(&mut chain, &first), Ok(()));
        assert_eq!(node.add(&mut chain, &third), Err(Word::Gap));
        assert_eq!(node.add(&mut chain, &second), Ok(()));
        assert_eq!(node.add(&mut chain, &third), Ok(()));
        let swapped = node.receipt(100, 2, sha256(&first).unwrap(), 9);
        assert_eq!(node.add(&mut chain, &swapped), Err(Word::Forged));
        let unlinked = node.receipt(100, 4, sha256(&swapped).unwrap(), 4);
        assert_eq!(node.add(&mut chain, &unlinked), Err(Word::Gap));
        let lower = node.receipt(99, 1, [0; 32], 1);
        assert_eq!(node.add(&mut chain, &lower), Err(Word::Forged));
        let higher = node.receipt(200, 1, [0; 32], 1);
        assert_eq!(node.add(&mut chain, &higher), Err(Word::Restart));
        assert_eq!(chain.last().map(|l| (l.0, l.1)), Some((100, 3)));
        chain.confirm_restart(200);
        assert_eq!(node.add(&mut chain, &higher), Ok(()));
        let by_another = Signer::from_seed(&[4; 32]).unwrap();
        let signature = by_another.sign(Namespace::Report, &higher).unwrap();
        assert_eq!(
            chain.receipt(&higher, &signature).map(|_| ()),
            Err(Word::Forged)
        );
    }

    /// A server that was updated goes on in the same chain, with receipts of version 2. It is checked the same way.
    #[test]
    fn a_chain_goes_on_after_the_update() {
        let node = Node::new();
        let mut chain = Chain::new("app-1", node.0.public());
        let first = node.receipt(100, 1, [0; 32], 1);
        let click = |rseq: u32, prev: [u8; 32]| {
            let mut receipt = v2::receipt::Receipt::parse(&example("receipt-click")).unwrap();
            (receipt.epoch, receipt.rseq, receipt.prev) = (100, rseq, prev);
            receipt.to_bytes().unwrap()
        };
        let second = click(2, sha256(&first).unwrap());
        let third = click(3, sha256(&second).unwrap());
        assert_eq!(node.add(&mut chain, &first), Ok(()));
        assert_eq!(node.add(&mut chain, &third), Err(Word::Gap));
        assert_eq!(node.add(&mut chain, &second), Ok(()));
        let unlinked = click(3, sha256(&first).unwrap());
        assert_eq!(node.add(&mut chain, &unlinked), Err(Word::Gap));
        assert_eq!(node.add(&mut chain, &third), Ok(()));

        let path = format!(
            "{}/../../tests/vectors/report-2/valid-report.in",
            env!("CARGO_MANIFEST_DIR")
        );
        let mut report = v2::report::Report::parse(&std::fs::read(path).unwrap()).unwrap();
        (report.epoch, report.rseq) = (100, 3);
        report.rdigest = sha256(&third).unwrap();
        let mut look = |report: &v2::report::Report, newest| {
            let bytes = report.to_bytes().unwrap();
            chain
                .report(&bytes, &node.sign(&bytes), report.time, newest)
                .map(|(_, words)| words)
        };
        assert_eq!(look(&report, 0), Ok(Vec::new()));
        report.seq += 1;
        assert_eq!(
            look(&report, report.policy_version + 1),
            Ok(vec![Word::Behind])
        );
        report.rdigest = [9; 32];
        assert_eq!(look(&report, 0), Err(Word::Forged));

        // Neither version, and signed all the same.
        let newer = String::from_utf8(third).unwrap();
        let newer = newer.replacen("version = 2", "version = 3", 1);
        assert!(both::Receipt::parse(newer.as_bytes()).is_err());
        assert_eq!(node.add(&mut chain, newer.as_bytes()), Err(Word::Forged));
    }

    /// An old `seq`, an old `time`, and a report that names a receipt not held.
    #[test]
    fn report_freshness() {
        let mut chain = Chain::new("app-1", &pinned());
        for name in ["receipt1", "receipt2"] {
            let signature = example(&format!("{name}.sig"));
            chain.receipt(&example(name), &signature).unwrap();
        }
        let report = example("report");
        let signature = example("report.sig");
        let time = Report::parse(&report).unwrap().time;
        let words = |chain: &mut Chain, now: u64, newest: u32| {
            chain
                .report(&report, &signature, now, newest)
                .map(|(_, words)| words)
        };
        let mut fresh = chain.clone();
        assert_eq!(words(&mut fresh, time + 60, 7), Ok(Vec::new()));
        // The same report again is old.
        assert_eq!(words(&mut fresh, time + 90, 7), Ok(vec![Word::Stale]));
        assert_eq!(
            words(&mut chain.clone(), time + 601, 7),
            Ok(vec![Word::Stale])
        );
        assert_eq!(
            words(&mut chain.clone(), time - 601, 7),
            Ok(vec![Word::Stale])
        );
        assert_eq!(words(&mut chain.clone(), time, 8), Ok(vec![Word::Behind]));
        // Horizon holds receipt 2 back: the report names it.
        let mut held_back = Chain::new("app-1", &pinned());
        let first = example("receipt1.sig");
        held_back.receipt(&example("receipt1"), &first).unwrap();
        assert_eq!(words(&mut held_back, time, 7), Ok(vec![Word::Gap]));
        let mut restarted = chain.clone();
        restarted.confirm_restart(1_900_000_000);
        assert_eq!(words(&mut restarted, time, 7), Err(Word::Forged));
    }
}
