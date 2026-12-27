//! The lines of a log with their times (contract C6 7.1, version 2): how the files that Podman writes are read, and how
//! an answer is checked.
//!
//! [`read`] runs as the app's own user, because the app may have written what is in the files. The helper checks its
//! answer with [`check`] before it signs, and so does whoever gets it from the helper.

use std::collections::VecDeque;
use std::io::{self, Read, Seek, SeekFrom};
use std::time::Instant;

use sw_docs::reports::{LOG_MAX_BYTES, LOG_MAX_LINES};
use sw_docs::v2::LogPlace;
use sw_docs::v2::click::Target;
use sw_docs::v2::logs::{Logs, Slot};
use sw_docs::v2::wire::Lines;
use sw_sig::sha256;
use sw_text::{Refusal, Scalar, Value};

use crate::logs::MAX_LINE;

/// Seconds since 1970, UTC, and thousandths.
pub type Moment = (u64, u16);

/// How much is read at once, going back from the end of a file.
const BLOCK: u64 = 64 * 1024;

/// The most bytes that are kept of one record in a file. Podman cuts what an app prints into pieces of 8 KiB.
const MAX_RECORD: usize = 16 * 1024;

/// Files that are larger than this together are searched for the place where an older page begins. Smaller ones are
/// read from their end, which is quick and does not need the clock to have gone forward all the time.
pub const LEAP_FROM: u64 = 32 * 1024 * 1024;

/// How much later than the place that is looked for the reading begins in such files.
const MARGIN: u64 = 60;

/// How many records are looked at for the piece before a piece. What an app prints on its two outputs is mixed in the
/// file, also in the middle of a line.
const LOOK_BACK: usize = 64;

/// The last moment that a `time` can hold.
const LAST: u64 = 99_999_999_999;

/// The files of one container.
#[derive(Debug)]
pub struct Files<R> {
    /// The container.
    pub container: String,
    /// Its files, the newest first.
    pub files: Vec<R>,
}

/// What was found: the parts of an answer that come from the files.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Found {
    /// The lines, in the form of C6 7.1.
    pub body: Vec<u8>,
    /// How many.
    pub lines: u32,
    /// Where the next older answer begins.
    pub next: Option<LogPlace>,
    /// The oldest line there is.
    pub oldest: Option<Moment>,
    /// How far back the counts go, when the time was too short for all.
    pub counted: Option<Moment>,
    /// The counts.
    pub slots: Vec<Slot>,
}

/// One line that an app printed.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Line {
    moment: Moment,
    text: Vec<u8>,
}

/// One record of a file: a line, or a piece of one.
struct Record {
    moment: Moment,
    /// It came from the standard error.
    error: bool,
    /// More of the same line follows.
    more: bool,
    text: Vec<u8>,
}

enum Trouble {
    /// The time was too short.
    Late,
    File(io::Error),
}

impl From<io::Error> for Trouble {
    fn from(error: io::Error) -> Trouble {
        Trouble::File(error)
    }
}

fn digits(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(bytes).ok()?.parse().ok()
}

/// Days from 1970-01-01 to a day of the calendar.
fn days(year: u64, month: u64, day: u64) -> Option<u64> {
    let leap = |y: u64| (y.is_multiple_of(4) && !y.is_multiple_of(100)) || y.is_multiple_of(400);
    const BEFORE: [u64; 12] = [0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334];
    const LENGTH: [u64; 12] = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    let index = usize::try_from(month.checked_sub(1)?).ok()?;
    let extra = u64::from(leap(year));
    let length = LENGTH.get(index)? + if month == 2 { extra } else { 0 };
    if year < 1970 || day == 0 || day > length {
        return None;
    }
    let past = year - 1;
    let leaps = |y: u64| y / 4 - y / 100 + y / 400;
    let years = (year - 1970) * 365 + leaps(past) - leaps(1969);
    Some(years + BEFORE.get(index)? + if month > 2 { extra } else { 0 } + day - 1)
}

/// A moment as a person reads it: `2026-12-26T03:01:14.123Z`, in UTC.
#[must_use]
pub fn utc((seconds, thousandths): Moment) -> String {
    let past = seconds / 86_400;
    // Every year has at most 366 days, so this is never too late.
    let mut year = 1970 + past / 366;
    while days(year + 1, 1, 1).is_some_and(|first| first <= past) {
        year += 1;
    }
    let mut month = 12;
    while month > 1 && days(year, month, 1).is_some_and(|first| first > past) {
        month -= 1;
    }
    let day = past - days(year, month, 1).unwrap_or(past) + 1;
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{thousandths:03}Z",
        seconds / 3600 % 24,
        seconds / 60 % 60,
        seconds % 60
    )
}

/// Reads `2026-12-26T03:01:14.123456789+05:30`.
fn moment_of(stamp: &[u8]) -> Option<Moment> {
    let part = |from: usize, to: usize| digits(stamp.get(from..to)?);
    let signs = [(4, b'-'), (7, b'-'), (10, b'T'), (13, b':'), (16, b':')];
    if !signs.iter().all(|&(at, sign)| stamp.get(at) == Some(&sign)) {
        return None;
    }
    let (hour, minute, second) = (part(11, 13)?, part(14, 16)?, part(17, 19)?);
    if hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let mut rest = stamp.get(19..)?;
    let mut thousandths = 0;
    if let Some((b'.', after)) = rest.split_first() {
        let length = after.iter().take_while(|b| b.is_ascii_digit()).count();
        if !(1..=9).contains(&length) {
            return None;
        }
        for place in 0..3 {
            let digit = after.get(place).filter(|b| b.is_ascii_digit());
            thousandths = thousandths * 10 + digit.map_or(0, |b| u16::from(b - b'0'));
        }
        rest = after.get(length..)?;
    }
    let local =
        days(part(0, 4)?, part(5, 7)?, part(8, 10)?)? * 86_400 + hour * 3600 + minute * 60 + second;
    let zone = |from: &[u8]| {
        if from.len() != 5 || from.get(2) != Some(&b':') {
            return None;
        }
        let (hours, minutes) = (digits(from.get(..2)?)?, digits(from.get(3..)?)?);
        (hours < 24 && minutes < 60).then_some(hours * 3600 + minutes * 60)
    };
    let seconds = match rest.split_first()? {
        (b'Z', []) => local,
        (b'+', from) => local.checked_sub(zone(from)?)?,
        (b'-', from) => local + zone(from)?,
        _ => return None,
    };
    (1..=LAST)
        .contains(&seconds)
        .then_some((seconds, thousandths))
}

/// Reads `<time> <stdout or stderr> <F or P> <text>`. What is not in this form is no record.
fn record_of(bytes: &[u8]) -> Option<Record> {
    let mut parts = bytes.splitn(4, |&b| b == b' ');
    let moment = moment_of(parts.next()?)?;
    let error = match parts.next()? {
        b"stdout" => false,
        b"stderr" => true,
        _ => return None,
    };
    let more = match parts.next()? {
        b"F" => false,
        b"P" => true,
        _ => return None,
    };
    // A line without text may stand without the last space.
    let text = parts.next().unwrap_or_default();
    Some(Record {
        moment,
        error,
        more,
        text: text.iter().take(MAX_LINE).copied().collect(),
    })
}

/// The records of some files, from the newest back.
struct Back<R> {
    /// The files that are left, the oldest first, each with the place where reading it begins.
    files: Vec<(R, u64)>,
    /// What was read and not used yet: the bytes up to `end`.
    block: Vec<u8>,
    end: usize,
    /// Where `block` begins in the file.
    at: u64,
    /// The rest of a record whose beginning is further back.
    rest: Vec<u8>,
    /// No line end was seen in this file yet. What stands after the last one is still being written.
    open: bool,
    until: Instant,
    /// The first block is always read, so that an answer never holds nothing for want of time.
    began: bool,
}

impl<R: Read + Seek> Back<R> {
    fn record(&mut self) -> Result<Option<Vec<u8>>, Trouble> {
        loop {
            let here = self.block.get(..self.end).unwrap_or_default();
            if let Some(found) = here.iter().rposition(|&b| b == b'\n') {
                let mut record = here.get(found + 1..).unwrap_or_default().to_vec();
                record.append(&mut self.rest);
                record.truncate(MAX_RECORD);
                self.end = found;
                if !std::mem::take(&mut self.open) {
                    return Ok(Some(record));
                }
                continue;
            }
            if self.at == 0 {
                let mut record = here.to_vec();
                record.append(&mut self.rest);
                record.truncate(MAX_RECORD);
                let whole = !self.open && !self.files.is_empty();
                self.files.pop();
                self.start();
                if whole {
                    return Ok(Some(record));
                }
                if self.files.is_empty() {
                    return Ok(None);
                }
                continue;
            }
            let mut rest = here.to_vec();
            rest.append(&mut self.rest);
            rest.truncate(MAX_RECORD);
            self.rest = rest;
            self.fill()?;
        }
    }

    /// Goes to the end of the file that is next.
    fn start(&mut self) {
        self.block.clear();
        (self.end, self.open) = (0, true);
        self.at = self.files.last().map_or(0, |file| file.1);
    }

    fn fill(&mut self) -> Result<(), Trouble> {
        if std::mem::replace(&mut self.began, true) && Instant::now() >= self.until {
            return Err(Trouble::Late);
        }
        let from = self.at.saturating_sub(BLOCK);
        let Some((file, _)) = self.files.last_mut() else {
            return Ok(());
        };
        self.block = part(file, from, self.at - from)?;
        // A file that became shorter while it was read has nothing there any more.
        (self.end, self.at) = (self.block.len(), from);
        Ok(())
    }
}

fn part<R: Read + Seek>(file: &mut R, from: u64, length: u64) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::with_capacity(usize::try_from(length).unwrap_or(0));
    file.seek(SeekFrom::Start(from))?;
    file.take(length).read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// Where a record begins in a block, after its first line end, and the moment of that record.
fn first_record(block: &[u8]) -> Option<(u64, Moment)> {
    let mut from = 0;
    let mut lines = block.split_inclusive(|&b| b == b'\n');
    // The first may be the rest of a record.
    from += lines.next()?.len();
    for line in lines {
        if let Some(record) = line.strip_suffix(b"\n").and_then(record_of) {
            return Some((u64::try_from(from).ok()?, record.moment));
        }
        from += line.len();
    }
    None
}

/// In a file whose records are in order: where a record begins that is later than `moment`, and near the first such.
fn after<R: Read + Seek>(file: &mut R, length: u64, moment: Moment) -> io::Result<u64> {
    let (mut low, mut high) = (0, length);
    while high - low > 4 * BLOCK {
        let middle = low + (high - low) / 2;
        match first_record(&part(file, middle, BLOCK)?) {
            Some((offset, found)) if found > moment => high = middle + offset,
            // Where nothing can be read, more is read than has to be, and nothing is left out.
            _ => low = middle,
        }
    }
    Ok(high)
}

/// The lines of one container, from the newest back.
struct Stream<R> {
    container: String,
    back: Back<R>,
    /// Records that were read and not used yet, the newest first.
    ahead: VecDeque<Record>,
    /// The rest of a line of the standard output, and of the standard error, whose beginning is further back.
    rest: [Vec<u8>; 2],
    /// The moment of the line before this one, which is newer.
    last: Moment,
    ended: bool,
}

impl<R: Read + Seek> Stream<R> {
    fn new(
        files: Files<R>,
        before: Option<Moment>,
        until: Instant,
        leap_from: u64,
    ) -> io::Result<Stream<R>> {
        let mut sized = Vec::new();
        for mut file in files.files {
            let length = file.seek(SeekFrom::End(0))?;
            sized.push((file, length));
        }
        let all: u64 = sized.iter().map(|file| file.1).sum();
        if let Some((seconds, thousandths)) = before.filter(|_| all > leap_from) {
            for (file, length) in &mut sized {
                *length = after(file, *length, (seconds.saturating_add(MARGIN), thousandths))?;
            }
        }
        sized.reverse();
        let mut back = Back {
            files: sized,
            block: Vec::new(),
            end: 0,
            at: 0,
            rest: Vec::new(),
            open: true,
            until,
            began: false,
        };
        back.start();
        Ok(Stream {
            container: files.container,
            back,
            ahead: VecDeque::new(),
            rest: [Vec::new(), Vec::new()],
            last: (u64::MAX, 0),
            ended: false,
        })
    }

    /// Reads one more record. `false` at the oldest end.
    fn look(&mut self) -> Result<bool, Trouble> {
        while !self.ended {
            match self.back.record()? {
                Some(bytes) => {
                    if let Some(record) = record_of(&bytes) {
                        self.ahead.push_back(record);
                        return Ok(true);
                    }
                }
                None => self.ended = true,
            }
        }
        Ok(false)
    }

    /// Whether the piece before the newest record, on the same output, says that this one goes on with its line.
    fn goes_on(&mut self, error: bool) -> Result<bool, Trouble> {
        for index in 1..=LOOK_BACK {
            while self.ahead.len() <= index {
                if !self.look()? {
                    return Ok(false);
                }
            }
            if let Some(record) = self.ahead.get(index).filter(|r| r.error == error) {
                return Ok(record.more);
            }
        }
        Ok(false)
    }

    /// The next older line. It stands where its first piece stands. When the clock of the server was set back, the
    /// lines from before that have the moment of the first line after it, so that the order holds.
    fn line(&mut self) -> Result<Option<Line>, Trouble> {
        loop {
            if self.ahead.is_empty() && !self.look()? {
                return Ok(None);
            }
            let Some(error) = self.ahead.front().map(|record| record.error) else {
                return Ok(None);
            };
            let goes_on = self.goes_on(error)?;
            let Some(mut record) = self.ahead.pop_front() else {
                return Ok(None);
            };
            let [out, err] = &mut self.rest;
            let rest = if error { err } else { out };
            record.text.append(rest);
            record.text.truncate(MAX_LINE);
            if goes_on {
                *rest = record.text;
                continue;
            }
            self.last = self.last.min(record.moment);
            for byte in &mut record.text {
                if !(0x20..=0x7e).contains(byte) {
                    *byte = b'?';
                }
            }
            return Ok(Some(Line {
                moment: self.last,
                text: record.text,
            }));
        }
    }

    /// The moment of the oldest record there is.
    fn oldest(&mut self) -> io::Result<Option<Moment>> {
        for (file, _) in &mut self.back.files {
            let block = part(file, 0, BLOCK)?;
            let found = block
                .split_inclusive(|&b| b == b'\n')
                .find_map(|line| line.strip_suffix(b"\n").and_then(record_of));
            if let Some(record) = found {
                return Ok(Some(record.moment));
            }
        }
        Ok(None)
    }
}

/// The words of a question, in small letters.
struct Words {
    find: Option<String>,
    marks: Vec<String>,
}

impl Words {
    fn of(asked: &Lines) -> Words {
        Words {
            find: asked.find.as_ref().map(|word| word.to_ascii_lowercase()),
            marks: asked.marks.iter().map(|m| m.to_ascii_lowercase()).collect(),
        }
    }

    /// Whether a line has the text that is looked for, and whether it has a mark.
    fn look(&self, text: &str) -> (bool, bool) {
        if self.find.is_none() && self.marks.is_empty() {
            return (true, false);
        }
        let text = text.to_ascii_lowercase();
        let found = self.find.as_ref().is_none_or(|word| text.contains(word));
        (found, self.marks.iter().any(|mark| text.contains(mark)))
    }
}

fn thousandths((seconds, rest): Moment) -> u64 {
    seconds.saturating_mul(1000).saturating_add(u64::from(rest))
}

/// The counts in equal parts of the time.
struct Counts {
    from: u64,
    to: u64,
    slots: Vec<Slot>,
}

impl Counts {
    fn add(&mut self, moment: Moment, marked: bool) {
        let count = u64::try_from(self.slots.len()).unwrap_or(0);
        let (at, span) = (
            thousandths(moment).saturating_sub(self.from),
            self.to.saturating_sub(self.from),
        );
        // A line at the very end belongs to the last part.
        let index = at
            .saturating_mul(count)
            .checked_div(span)
            .unwrap_or(count)
            .min(count.saturating_sub(1));
        let slot = usize::try_from(index)
            .ok()
            .and_then(|index| self.slots.get_mut(index));
        if let Some(slot) = slot {
            slot.lines = slot.lines.saturating_add(1);
            slot.marked = slot.marked.saturating_add(u32::from(marked));
        }
    }
}

/// Reads the newest lines that a question asks for, going back from the end, and stops at `until`.
///
/// `find` is about the lines and the counts. `marked` is about the lines only, so that the counts show both.
///
/// # Errors
/// A file cannot be read.
pub fn read<R: Read + Seek>(
    logs: Vec<Files<R>>,
    asked: &Lines,
    now: Moment,
    until: Instant,
    leap_from: u64,
) -> io::Result<Found> {
    let before = asked.before;
    let mut streams = Vec::new();
    for files in logs {
        let at = before.map(|place| place.moment);
        streams.push(Stream::new(files, at, until, leap_from)?);
    }
    streams.sort_by(|a, b| a.container.cmp(&b.container));
    let mut oldest: Option<Moment> = None;
    for stream in &mut streams {
        let found = stream.oldest()?;
        oldest = match (oldest, found) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
    }
    let words = Words::of(asked);
    let since = asked.since.map_or((0, 0), |seconds| (seconds, 0));
    let mut counts = asked.slots.map(|count| Counts {
        from: thousandths(since.max(oldest.unwrap_or_default())),
        to: thousandths(before.map_or(now, |place| place.moment)),
        slots: vec![
            Slot {
                lines: 0,
                marked: 0
            };
            usize::try_from(count).unwrap_or(0)
        ],
    });
    let most = asked.lines.unwrap_or(LOG_MAX_LINES).min(LOG_MAX_LINES);
    let mut found = Found::default();
    let mut kept: Vec<Vec<u8>> = Vec::new();
    let mut size = 0;
    // How far the reading has come, and how far the lines in the answer go: the moment, and how many of its lines.
    let start = before.unwrap_or(LogPlace {
        moment: now,
        count: 0,
    });
    let (mut seen, mut given): (Option<LogPlace>, Option<LogPlace>) = (None, None);
    let (mut late, mut older) = (false, false);

    let mut heads: Vec<Option<Line>> = Vec::new();
    for stream in &mut streams {
        match stream.line() {
            Ok(line) => heads.push(line),
            Err(Trouble::Late) => {
                late = true;
                heads.push(None);
            }
            Err(Trouble::File(error)) => return Err(error),
        }
    }
    // The newest line of all, and at one moment that of the last container.
    while !late {
        let newest = heads
            .iter()
            .enumerate()
            .filter_map(|(index, line)| Some((line.as_ref()?.moment, index)))
            .max();
        let Some((moment, index)) = newest.filter(|newest| newest.0 >= since) else {
            break;
        };
        let (Some(stream), Some(head)) = (streams.get_mut(index), heads.get_mut(index)) else {
            break;
        };
        let Some(line) = head.take() else { break };
        match stream.line() {
            Ok(next) => *head = next,
            Err(Trouble::Late) => late = true,
            Err(Trouble::File(error)) => return Err(error),
        }
        oldest = Some(oldest.map_or(moment, |oldest| oldest.min(moment)));
        if before.is_some_and(|before| moment > before.moment) {
            continue;
        }
        let count = seen
            .filter(|place| place.moment == moment)
            .map_or(1, |place| place.count.saturating_add(1));
        let place = LogPlace { moment, count };
        seen = Some(place);
        if before.is_some_and(|before| moment == before.moment && count <= before.count) {
            continue;
        }
        let text = String::from_utf8_lossy(&line.text);
        let (has, marked) = words.look(&text);
        if !has {
            continue;
        }
        if let Some(counts) = &mut counts {
            counts.add(moment, marked);
        }
        if (asked.marked && !marked) || older {
            continue;
        }
        let text = format!("{}.{:03} {} {text}\n", moment.0, moment.1, stream.container);
        let full = found.lines == most
            || size + text.len() > usize::try_from(LOG_MAX_BYTES).unwrap_or(usize::MAX);
        if full {
            older = true;
            if counts.is_none() {
                break;
            }
            continue;
        }
        size += text.len();
        found.lines += 1;
        kept.push(text.into_bytes());
        given = Some(place);
    }
    // When the time was too short, the next answer goes on where this one stopped looking. When the lines were enough
    // before that, it goes on after the last of them.
    let enough = older || found.lines == most;
    // Among the lines that the question leaves out already, nothing new was seen.
    let seen = seen
        .filter(|seen| seen.moment != start.moment || seen.count > start.count)
        .unwrap_or(start);
    found.next = (late || older).then(|| given.filter(|_| enough).unwrap_or(seen));
    if let Some(counts) = counts {
        found.counted = late.then_some(seen.moment);
        found.slots = counts.slots;
    }
    found.oldest = oldest;
    found.body = kept.into_iter().rev().flatten().collect();
    if found.body.is_empty() {
        found.body.push(b'\n');
    }
    Ok(found)
}

/// One line of an answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shown<'a> {
    /// When it was printed.
    pub moment: Moment,
    /// The container. `None` for one in Docker.
    pub container: Option<&'a str>,
    /// What it says.
    pub text: &'a str,
}

fn shown(line: &str) -> Option<Shown<'_>> {
    let mut parts = line.splitn(3, ' ');
    let Ok(Value::Moment(seconds, thousandths)) = Scalar::Moment.parse(parts.next()?) else {
        return None;
    };
    let name = parts.next()?;
    let container = match name {
        "-" => None,
        _ => {
            Scalar::Name.parse(name).ok()?;
            Some(name)
        }
    };
    let text = parts.next()?;
    let clean = text.bytes().all(|b| (0x20..=0x7e).contains(&b)) && text.len() <= MAX_LINE;
    clean.then_some(Shown {
        moment: (seconds, thousandths),
        container,
        text,
    })
}

/// Whether an answer that passed [`check`] is one to this question: no more lines than were asked for, as many counts,
/// each line from the time and with the words that were asked for, and nothing that leads forward again.
#[must_use]
pub fn answers(header: &Logs, shown: &[Shown<'_>], asked: &Lines) -> bool {
    let words = Words::of(asked);
    let since = asked.since.unwrap_or(0);
    let not_after = |moment: Moment| asked.before.is_none_or(|before| moment <= before.moment);
    let count = u32::try_from(header.slots.len()).unwrap_or(u32::MAX);
    header.lines <= asked.lines.unwrap_or(LOG_MAX_LINES)
        && count == asked.slots.unwrap_or(0)
        && header.next.is_none_or(|next| not_after(next.moment))
        && shown.iter().all(|line| {
            let (has, marked) = words.look(line.text);
            has && (marked || !asked.marked) && line.moment.0 >= since && not_after(line.moment)
        })
}

/// The lines of a body that has some.
///
/// # Errors
/// `bad_format`.
pub fn check_form(body: &[u8]) -> Result<Vec<Shown<'_>>, Refusal> {
    let text = std::str::from_utf8(body).map_err(|_| Refusal::BadFormat)?;
    let text = text.strip_suffix('\n').ok_or(Refusal::BadFormat)?;
    let lines: Option<Vec<Shown<'_>>> = text.split('\n').map(shown).collect();
    lines.ok_or(Refusal::BadFormat)
}

/// The lines of a body as a person reads them, each with its time in UTC and its container. One in Docker has no name.
#[must_use]
pub fn readable(shown: &[Shown<'_>]) -> String {
    let mut text = String::new();
    for line in shown {
        text.push_str(&utc(line.moment));
        for part in [line.container.unwrap_or_default(), line.text] {
            if !part.is_empty() {
                text.push(' ');
                text.push_str(part);
            }
        }
        text.push('\n');
    }
    text
}

/// Checks a body against its header, and gives its lines: the size, the digest and the number of lines, the form and
/// the order of each line, and that a line is from a container that the header is about.
///
/// # Errors
/// `bad_format`, and `too_large` for a body over the limit.
pub fn check<'a>(header: &Logs, body: &'a [u8]) -> Result<Vec<Shown<'a>>, Refusal> {
    let bad = Refusal::BadFormat;
    if body.len() > usize::try_from(LOG_MAX_BYTES).unwrap_or(usize::MAX) {
        return Err(Refusal::TooLarge);
    }
    if u32::try_from(body.len()) != Ok(header.bytes) || sha256(body)? != header.body {
        return Err(bad);
    }
    if header.lines == 0 {
        return if body == b"\n" {
            Ok(Vec::new())
        } else {
            Err(bad)
        };
    }
    let lines = check_form(body)?;
    let docker = matches!(header.target, Target::Docker(_));
    let named = lines
        .iter()
        .all(|line| match (&header.container, line.container) {
            (Some(only), Some(name)) => only == name,
            (_, name) => name.is_none() == docker,
        });
    let in_order = lines.is_sorted_by_key(|line| (line.moment, line.container));
    // An older answer begins where this one ends, and not in the middle of it.
    let older = header.next.is_none_or(|next| {
        lines
            .first()
            .is_none_or(|first| next.moment <= first.moment)
    });
    if u32::try_from(lines.len()) != Ok(header.lines) || !named || !in_order || !older {
        return Err(bad);
    }
    Ok(lines)
}
