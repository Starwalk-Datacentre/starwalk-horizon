//! What Horizon asks for with `READ` and the helper needs time for (C5 8): lines of a log, facts, and a look for new
//! versions. Each runs in a thread of its own, because one may take a minute, and a click that comes meanwhile is
//! answered within 2 seconds. The limits are those of C5 10. The helper has them too, and decides.

use std::collections::VecDeque;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::{Duration, Instant};

use sw_docs::v2::wire::{Read, ReadKind};

use crate::helper::{Failed, Helper, LogsAnswer, Signed};

/// The least between two logs requests.
const BETWEEN_LOGS: Duration = Duration::from_secs(2);

/// The least between two looks for new versions.
const BETWEEN_LOOKS: Duration = Duration::from_secs(300);

/// The questions about images and about Docker in a minute.
const IMAGES_A_MINUTE: usize = 30;
const DOCKER_A_MINUTE: usize = 12;

/// How many run at a time. The helper takes 8 calls at once (C10 4.5), and there is always room for a click and for a
/// report beside these.
const AT_ONCE: usize = 6;

/// How many wait. Somebody who adds an app asks about all its images at once.
const WAITING: usize = 32;

/// What became of a `READ`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Taken {
    /// It runs, or waits for its turn.
    Yes,
    /// The answer is a report, and nothing else has to be done for it.
    Report,
    /// It came too soon, so there is no answer.
    TooSoon,
}

/// What a read gave.
#[derive(Debug)]
pub enum Done {
    /// The lines of a log.
    Logs(Result<LogsAnswer, Failed>),
    /// Facts.
    Facts(Result<Signed, Failed>),
    /// The helper looked, and a report says what it found.
    Looked(Result<(), Failed>),
}

/// An answer, and to which kind of question.
type Answer = (ReadKind, Done);

/// The reads of one session.
#[derive(Debug)]
pub struct Reads {
    helper: Helper,
    waiting: VecDeque<(Read, Vec<u8>)>,
    running: Vec<ReadKind>,
    /// The reads taken in the last 5 minutes.
    taken: VecDeque<(ReadKind, Instant)>,
    done: (Sender<Answer>, Receiver<Answer>),
}

fn work(helper: &Helper, read: &Read, sent: Vec<u8>) -> Done {
    match read.kind {
        ReadKind::Logs => Done::Logs(helper.logs(read)),
        ReadKind::Look | ReadKind::Report => Done::Looked(helper.look()),
        ReadKind::Docker | ReadKind::Image | ReadKind::Writes => {
            Done::Facts(helper.facts(read.kind, sent))
        }
    }
}

impl Reads {
    /// None yet.
    #[must_use]
    pub fn new(helper: Helper) -> Reads {
        Reads {
            helper,
            waiting: VecDeque::new(),
            running: Vec::new(),
            taken: VecDeque::new(),
            done: channel(),
        }
    }

    fn since(&self, kind: ReadKind, now: Instant, within: Duration) -> usize {
        self.taken
            .iter()
            .filter(|(other, at)| *other == kind && now.duration_since(*at) < within)
            .count()
    }

    /// Whether one of this kind runs or waits.
    fn is_open(&self, kind: ReadKind) -> bool {
        self.running.contains(&kind) || self.waiting.iter().any(|(read, _)| read.kind == kind)
    }

    /// Takes a `READ`. `sent` is its document as it came.
    pub fn take(&mut self, read: Read, sent: Vec<u8>, now: Instant) -> Taken {
        while self
            .taken
            .front()
            .is_some_and(|(_, at)| now.duration_since(*at) >= BETWEEN_LOOKS)
        {
            self.taken.pop_front();
        }
        let kind = read.kind;
        let minute = Duration::from_secs(60);
        let free = match kind {
            ReadKind::Report => return Taken::Report,
            // It looked a moment ago, so what a report says is as good as new.
            ReadKind::Look if self.since(kind, now, BETWEEN_LOOKS) > 0 => return Taken::Report,
            ReadKind::Look => true,
            ReadKind::Logs => !self.is_open(kind) && self.since(kind, now, BETWEEN_LOGS) == 0,
            ReadKind::Writes => !self.is_open(kind),
            ReadKind::Image => self.since(kind, now, minute) < IMAGES_A_MINUTE,
            ReadKind::Docker => self.since(kind, now, minute) < DOCKER_A_MINUTE,
        };
        if !free || self.waiting.len() >= WAITING {
            return Taken::TooSoon;
        }
        self.taken.push_back((kind, now));
        self.waiting.push_back((read, sent));
        self.start();
        Taken::Yes
    }

    fn start(&mut self) {
        while self.running.len() < AT_ONCE {
            let Some((read, sent)) = self.waiting.pop_front() else {
                return;
            };
            let (helper, done, kind) = (self.helper.clone(), self.done.0.clone(), read.kind);
            let thread = std::thread::Builder::new().name("read".to_owned());
            // When the session has ended meanwhile, nobody waits for the answer.
            let started = thread.spawn(move || {
                let _ = done.send((kind, work(&helper, &read, sent)));
            });
            if started.is_ok() {
                self.running.push(kind);
            }
        }
    }

    /// The next answer that is ready.
    pub fn next_done(&mut self) -> Option<Done> {
        let (kind, done) = self.done.1.try_recv().ok()?;
        if let Some(at) = self.running.iter().position(|other| *other == kind) {
            self.running.swap_remove(at);
        }
        self.start();
        Some(done)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use sw_docs::v2::wire::Lines;

    fn read(kind: ReadKind) -> Read {
        Read {
            id: "3q8d5n1w7r2t4y6b9c0e2f4g6h".to_owned(),
            kind,
            app: None,
            container: None,
            docker: Vec::new(),
            image: None,
            lines: Lines::default(),
        }
    }

    /// Waits until nothing runs and nothing waits. There is no helper, so every answer says that.
    fn drain(reads: &mut Reads) -> usize {
        let mut answers = 0;
        while !(reads.running.is_empty() && reads.waiting.is_empty()) {
            match reads.next_done() {
                Some(Done::Logs(Err(_)) | Done::Facts(Err(_)) | Done::Looked(Err(_))) => {
                    answers += 1;
                }
                Some(other) => panic!("{other:?}"),
                None => std::thread::sleep(Duration::from_millis(1)),
            }
        }
        answers
    }

    /// The rows of C5 10 about reads, each at its limit and one over.
    #[test]
    fn each_kind_has_its_limit() {
        let mut reads = Reads::new(Helper {
            socket: PathBuf::from("/nonexistent/priv.sock"),
        });
        let start = Instant::now();
        let after = |seconds: u64| start + Duration::from_secs(seconds);
        let take = |reads: &mut Reads, kind, at| reads.take(read(kind), Vec::new(), after(at));

        assert_eq!(take(&mut reads, ReadKind::Report, 0), Taken::Report);
        // One at a time, and 2 seconds apart.
        assert_eq!(take(&mut reads, ReadKind::Logs, 0), Taken::Yes);
        assert_eq!(take(&mut reads, ReadKind::Logs, 5), Taken::TooSoon);
        assert_eq!(drain(&mut reads), 1);
        assert_eq!(take(&mut reads, ReadKind::Logs, 1), Taken::TooSoon);
        assert_eq!(take(&mut reads, ReadKind::Logs, 2), Taken::Yes);
        assert_eq!(take(&mut reads, ReadKind::Writes, 2), Taken::Yes);
        assert_eq!(take(&mut reads, ReadKind::Writes, 2), Taken::TooSoon);
        assert_eq!(drain(&mut reads), 2);
        // More at once than run at once: they wait for their turn, and every one is answered.
        for (kind, most) in [(ReadKind::Image, 30), (ReadKind::Docker, 12)] {
            for _ in 0..most {
                assert_eq!(take(&mut reads, kind, 3), Taken::Yes);
                assert!(reads.running.len() <= AT_ONCE);
            }
            assert_eq!(take(&mut reads, kind, 62), Taken::TooSoon);
            assert_eq!(drain(&mut reads), most);
            assert_eq!(take(&mut reads, kind, 63), Taken::Yes);
            assert_eq!(drain(&mut reads), 1);
        }
        // Looked a moment ago: a report is the answer.
        assert_eq!(take(&mut reads, ReadKind::Look, 63), Taken::Yes);
        assert_eq!(take(&mut reads, ReadKind::Look, 362), Taken::Report);
        assert_eq!(take(&mut reads, ReadKind::Look, 363), Taken::Yes);
    }
}
