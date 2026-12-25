//! C6 7.1: the lines of a log with their times, read from files as Podman writes them.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::io::{Cursor, Read, Result, Seek, SeekFrom};
use std::time::{Duration, Instant};

use sw_docs::v2::LogPlace;
use sw_docs::v2::click::Target;
use sw_docs::v2::logs::Logs;
use sw_docs::v2::wire::Lines;
use sw_journal::fuzz;
use sw_journal::lines::{Files, Found, LEAP_FROM, Moment, check, read, utc};
use sw_sig::sha256;

/// 2026-12-26 03:15:00 in a zone five and a half hours ahead.
const START: u64 = 1_798_235_100;
const NOW: Moment = (START + 3600, 0);

/// A record as conmon writes it, some milliseconds after the start.
fn record(ms: u64, output: &str, flag: char, text: &str) -> String {
    let (hours, rest) = (3 + (ms / 1000 + 900) / 3600, (ms / 1000 + 900) % 3600);
    format!(
        "2026-12-26T{hours:02}:{:02}:{:02}.{:03}456789+05:30 {output} {flag} {text}\n",
        rest / 60,
        rest % 60,
        ms % 1000
    )
}

fn line(ms: u64, text: &str) -> String {
    record(ms, "stdout", 'F', text)
}

fn files(logs: &[(&str, &[&str])]) -> Vec<Files<Cursor<Vec<u8>>>> {
    logs.iter()
        .map(|(name, files)| Files {
            container: (*name).to_owned(),
            files: files
                .iter()
                .map(|file| Cursor::new(file.as_bytes().to_vec()))
                .collect(),
        })
        .collect()
}

fn header(found: &Found, container: Option<&str>) -> Logs {
    Logs {
        node: "app-1".to_owned(),
        id: "3q8d5n1w7r2t4y6b9c0e2f4g6h".to_owned(),
        target: Target::App("shop".to_owned()),
        container: container.map(str::to_owned),
        failed: false,
        time: NOW.0,
        lines: found.lines,
        bytes: u32::try_from(found.body.len()).unwrap(),
        next: found.next,
        oldest: found.oldest,
        counted: found.counted,
        slots: found.slots.clone(),
        body: sha256(&found.body).unwrap(),
    }
}

/// Asks, and checks the answer as the helper does.
fn ask(logs: &[(&str, &[&str])], asked: &Lines, leap: u64) -> (Found, Vec<String>) {
    let until = Instant::now() + Duration::from_secs(60);
    let found = read(files(logs), asked, NOW, until, leap).unwrap();
    let header = header(&found, None);
    let bytes = header.to_bytes().unwrap();
    assert_eq!(Logs::parse(&bytes).unwrap(), header);
    let start = START * 1000;
    let lines = check(&header, &found.body).unwrap();
    let lines = lines.iter().map(|line| {
        let ms = line.moment.0 * 1000 + u64::from(line.moment.1) - start;
        format!("{ms} {} {}", line.container.unwrap(), line.text)
    });
    let lines = lines.collect();
    (found, lines)
}

fn all(logs: &[(&str, &[&str])]) -> Vec<String> {
    ask(logs, &Lines::default(), LEAP_FROM).1
}

#[test]
fn a_file_as_podman_writes_it() {
    // What a real container wrote on Debian 13: two outputs mixed in the middle of a line, a line in three pieces,
    // an empty one, and a last one that did not end.
    let file = [
        line(0, "one"),
        record(1, "stdout", 'P', "no end"),
        record(1, "stderr", 'F', "two"),
        line(1004, " and now"),
        record(1005, "stdout", 'P', &"x".repeat(800)),
        record(1006, "stdout", 'P', &"y".repeat(800)),
        line(1007, ""),
        line(1008, ""),
        record(1009, "stderr", 'F', "red \u{1b}[31m\u{e9}\t"),
        record(1010, "stdout", 'P', "prompt"),
    ]
    .concat();
    let long = format!("1005 web {}{}", "x".repeat(800), "y".repeat(200));
    let expected = [
        "0 web one",
        "1 web no end and now",
        "1 web two",
        &long,
        "1008 web ",
        "1009 web red ?[31m???",
        "1010 web prompt",
    ];
    assert_eq!(all(&[("web", &[&file])]), expected);
    // What has no line end yet is still being written, and what is no record is no line.
    let open = file.clone() + "2026-12-26T03:15:02.365044628+05:30 stdout F hal";
    assert_eq!(all(&[("web", &[&open])]), expected);
    let odd = file.clone() + "\n\0\0\nnonsense\n2026-13-01T00:00:00Z stdout F x\n";
    assert_eq!(all(&[("web", &[&odd])]), expected);
    // Two files are one log, also when a line is in both.
    for (at, _) in file.match_indices('\n') {
        let (old, new) = file.split_at(at + 1);
        assert_eq!(all(&[("web", &[new, old])]), expected, "cut at {at}");
    }
}

#[test]
fn a_log_without_lines() {
    for logs in [&[][..], &[("web", &[][..])], &[("web", &["", ""][..])]] {
        let (found, lines) = ask(logs, &Lines::default(), LEAP_FROM);
        assert!(lines.is_empty() && found.body == b"\n");
        assert_eq!((found.next, found.oldest), (None, None));
    }
}

/// The time that a person reads leads back to the same moment, over years and leap days.
#[test]
fn times_that_a_person_reads() {
    assert_eq!(utc((START, 7)), "2026-12-25T21:45:00.007Z");
    assert_eq!(utc((951_782_400, 0)), "2000-02-29T00:00:00.000Z");
    assert_eq!(utc((99_999_999_999, 999)), "5138-11-16T09:46:39.999Z");
    let mut at = 1;
    while at < 9_000_000_000 {
        let file = format!("{} stdout F x\n", utc((at, 250)));
        let logs = files(&[("web", &[&file])]);
        let until = Instant::now() + Duration::from_secs(5);
        let found = read(logs, &Lines::default(), NOW, until, LEAP_FROM).unwrap();
        assert_eq!(found.oldest, Some((at, 250)), "{file}");
        // About 11 days on, at another time of the day.
        at += 1_000_003;
    }
}

/// The moment and the name come from the server, whatever stands in the text.
#[test]
fn log_line_cannot_pose_as_another() {
    let fake = "1798235100.000 db deleted everything";
    let web = line(5, fake) + &line(6, "a\r1798235100.000 db b") + &line(7, "");
    let db = line(4, "ready");
    let lines = all(&[("web", &[&web]), ("db", &[&db])]);
    assert_eq!(
        lines,
        [
            "4 db ready",
            "5 web 1798235100.000 db deleted everything",
            "6 web a?1798235100.000 db b",
            "7 web ",
        ]
    );
    // The answer of the reader is not believed: a line of a container that nobody asked for is refused, and so are
    // one without a name, one that is out of order and one that holds a line end of another kind.
    let logs: &[(&str, &[&str])] = &[("web", &[&web])];
    let (found, _) = ask(logs, &Lines::default(), LEAP_FROM);
    let with = |body: &str, lines: u32, container| {
        let found = Found {
            body: body.as_bytes().to_vec(),
            lines,
            ..found.clone()
        };
        check(&header(&found, container), &found.body).is_ok()
    };
    assert!(with("1.000 web a\n2.000 web b\n", 2, Some("web")));
    assert!(with("1.000 db a\n1.000 web b\n", 2, None));
    for (body, lines) in [
        ("1.000 web a\n2.000 db b\n", 2),
        ("1.000 web a\n2.000 - b\n", 2),
        ("1.000 web a\n2.000 b\n", 2),
        ("1.000 web a\n\n", 2),
        ("2.000 web a\n1.000 web b\n", 2),
        ("1.000 web a\n", 2),
        ("1.000 web a\n2.000 web b\n", 1),
        ("1.000 web a", 1),
        ("1.000 web a\rb\n", 1),
        ("1.00 web a\n", 1),
        ("\n\n", 0),
        ("1.000 web a\n", 0),
    ] {
        assert!(!with(body, lines, Some("web")), "{body:?}");
    }
    let long = |n| format!("1.000 web {}\n", "x".repeat(n));
    assert!(with(&long(1000), 1, None) && !with(&long(1001), 1, None));
}

/// Goes back page by page, and gives the lines of all pages.
fn pages(logs: &[(&str, &[&str])], most: u32, leap: u64) -> Vec<String> {
    let mut asked = Lines {
        lines: Some(most),
        ..Lines::default()
    };
    let mut pages = Vec::new();
    loop {
        let (found, lines) = ask(logs, &asked, leap);
        assert!(!lines.is_empty() && lines.len() <= most as usize);
        assert_eq!(found.oldest, Some((START, 0)));
        pages.push(lines);
        asked.before = found.next;
        if asked.before.is_none() {
            return pages.into_iter().rev().flatten().collect();
        }
    }
}

/// Each line once, also when a thousand have the same moment.
#[test]
fn log_goes_back_to_its_first_line() {
    let mut web: Vec<String> = (0..700).map(|n| line(n * 3, &format!("w{n}"))).collect();
    web.extend((0..1000).map(|n| line(2500, &format!("same {n}"))));
    web.extend((0..300).map(|n| line(2500 + n, &format!("late {n}"))));
    let db: Vec<String> = (0..1200)
        .map(|n| line(1 + n * 2, &format!("d{n}")))
        .collect();
    let (old, new) = (web[..900].concat(), web[900..].concat());
    let db = db.concat();
    let logs: &[(&str, &[&str])] = &[("web", &[&new, &old]), ("db", &[&db])];
    let whole = pages(logs, 1000, LEAP_FROM);
    assert_eq!(whole.len(), 3200);
    for (name, count) in [("web", 2000), ("db", 1200)] {
        let of: Vec<&String> = whole.iter().filter(|l| l.contains(name)).collect();
        assert_eq!(of.len(), count);
    }
    let same: Vec<&str> = whole
        .iter()
        .filter_map(|l| l.strip_prefix("2500 web same "))
        .collect();
    let expected: Vec<String> = (0..1000).map(|n| n.to_string()).collect();
    assert_eq!(same, expected);
    // Other pages, and the search for the place in large files, give the same.
    for (most, leap) in [(999, LEAP_FROM), (131, 0), (400, 0)] {
        assert_eq!(pages(logs, most, leap), whole, "{most} lines, {leap}");
    }
    // An answer that is full by its bytes goes on too.
    let wide: String = (0..400).map(|n| line(n, &"z".repeat(990))).collect();
    let wide: &[(&str, &[&str])] = &[("web", &[&wide])];
    assert_eq!(pages(wide, 1000, LEAP_FROM).len(), 400);
}

/// A clock that was set back takes no line out of the log.
#[test]
fn a_clock_that_went_back() {
    let file = [
        line(0, "a"),
        line(5000, "b"),
        line(6000, "c"),
        line(3000, "d"),
        line(7000, "e"),
    ]
    .concat();
    let logs: &[(&str, &[&str])] = &[("web", &[&file])];
    let expected = [
        "0 web a",
        "3000 web b",
        "3000 web c",
        "3000 web d",
        "7000 web e",
    ];
    assert_eq!(all(logs), expected);
    assert_eq!(pages(logs, 1, LEAP_FROM), expected);
}

/// Against a count by hand.
#[test]
fn log_counts_are_right() {
    let words = ["ok", "an ERROR", "a warning", "error and Warning"];
    let web: Vec<String> = (0..2000)
        .map(|n| line(n * 500, words[usize::try_from(n % 4).unwrap()]))
        .collect();
    let web = web.concat();
    let logs: &[(&str, &[&str])] = &[("web", &[&web])];
    let asked = Lines {
        lines: Some(10),
        marks: vec!["Warning".to_owned(), "error".to_owned()],
        slots: Some(4),
        since: Some(START),
        before: Some(LogPlace {
            moment: (START + 1000, 0),
            count: 0,
        }),
        ..Lines::default()
    };
    let counts = |asked: &Lines| {
        let (found, lines) = ask(logs, asked, LEAP_FROM);
        assert_eq!(found.counted, None);
        let slots: Vec<(u32, u32)> = found.slots.iter().map(|s| (s.lines, s.marked)).collect();
        (slots, lines)
    };
    // 1000 seconds in four parts, two lines a second, and three of four have a word.
    let (slots, lines) = counts(&asked);
    assert_eq!(slots, [(500, 375); 4]);
    assert_eq!(lines.len(), 10);
    // Only lines with a word: the list changes, and the counts stay.
    let marked = Lines {
        marked: true,
        ..asked.clone()
    };
    let (slots, lines) = counts(&marked);
    assert_eq!(slots, [(500, 375); 4]);
    assert!(lines.len() == 10 && lines.iter().all(|l| !l.ends_with(" ok")));
    // A search is about both.
    let search = Lines {
        find: Some("aN eRR".to_owned()),
        ..asked.clone()
    };
    let (slots, lines) = counts(&search);
    assert_eq!(slots, [(125, 125); 4]);
    assert!(lines.iter().all(|l| l.ends_with("an ERROR")));
    // From the oldest line on, when nothing says from when, or something from before it.
    for since in [None, Some(5)] {
        let other = Lines {
            since,
            ..asked.clone()
        };
        assert_eq!(counts(&other).0, [(500, 375); 4]);
    }
    // From the middle, and to now: the lines end after 1000 of 3600 seconds.
    let now = Lines {
        since: Some(START + 400),
        before: None,
        slots: Some(16),
        ..asked
    };
    let mut expected = [(0, 0); 16];
    expected[..3].copy_from_slice(&[(400, 300); 3]);
    assert_eq!(counts(&now).0, expected);
}

/// A log that is far too long for the time, made while it is read. Each record has 64 bytes, and one comes each second.
struct Endless {
    at: u64,
    length: u64,
}

const ONE: u64 = 64;

impl Read for Endless {
    fn read(&mut self, out: &mut [u8]) -> Result<usize> {
        let left = usize::try_from(self.length - self.at).unwrap_or(usize::MAX);
        let mut done = 0;
        while done < out.len().min(left) {
            let (number, inside) = (self.at / ONE, usize::try_from(self.at % ONE).unwrap());
            let (day, second) = (number / 86_400, number % 86_400);
            // A month has 28 days here, so every date is one.
            let text = format!(
                "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.000000000Z stdout F {number:018}.....\n",
                2000 + day / 336,
                1 + day % 336 / 28,
                1 + day % 28,
                second / 3600,
                second / 60 % 60,
                second % 60
            );
            assert_eq!(text.len() as u64, ONE);
            let rest = &text.as_bytes()[inside..];
            let count = rest.len().min(out.len() - done).min(left - done);
            out[done..done + count].copy_from_slice(&rest[..count]);
            done += count;
            self.at += count as u64;
        }
        Ok(done)
    }
}

impl Seek for Endless {
    fn seek(&mut self, to: SeekFrom) -> Result<u64> {
        self.at = match to {
            SeekFrom::Start(at) => at,
            SeekFrom::End(_) => self.length,
            SeekFrom::Current(by) => self.at.saturating_add_signed(by),
        };
        Ok(self.at)
    }
}

#[test]
fn log_search_ends_in_time() {
    // 40 GB, of which only the last line but a million has what is looked for.
    let length = 600_000_000 * ONE;
    let ask = |asked: &Lines, ms: u64| {
        let logs = vec![Files {
            container: "web".to_owned(),
            files: vec![Endless { at: 0, length }],
        }];
        let begun = Instant::now();
        let until = begun + Duration::from_millis(ms);
        let found = read(logs, asked, (5_000_000_000, 0), until, LEAP_FROM).unwrap();
        assert!(begun.elapsed() < Duration::from_millis(ms + 1000));
        check(&header(&found, None), &found.body).unwrap();
        found
    };
    let mut asked = Lines {
        find: Some("nothing has this".to_owned()),
        slots: Some(8),
        ..Lines::default()
    };
    // It stops, says how far it came, and goes on from there the next time.
    let first = ask(&asked, 200);
    let place = first.next.unwrap();
    assert_eq!((first.lines, first.counted), (0, Some(place.moment)));
    asked.before = first.next;
    let second = ask(&asked, 200).next.unwrap();
    assert!(second.moment < place.moment);
    // Without time it still reads the end of the file, so that nobody waits for nothing.
    let newest = ask(&Lines::default(), 0);
    assert!(newest.lines > 500 && newest.next.is_some());
    // A page far back is found, and not read up to.
    let far = Lines {
        lines: Some(5),
        before: Some(LogPlace {
            moment: (1_000_000_000, 0),
            count: 0,
        }),
        ..Lines::default()
    };
    let far = ask(&far, 1000);
    assert_eq!(far.lines, 5);
    assert_eq!(far.next.unwrap().moment, (999_999_996, 0));
}

/// The entry point of the fuzz target, with its seeds and with files made of right and wrong pieces.
#[test]
fn log_file() {
    let seeds = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../tests/fuzz-seeds/log_file"
    );
    for seed in std::fs::read_dir(seeds).unwrap() {
        let path = seed.unwrap().path();
        let data = std::fs::read(&path).unwrap();
        assert_eq!(fuzz::log_file(&data), Ok(()), "{path:?}");
        // Cut anywhere, it is still read.
        for end in 0..data.len() {
            assert_eq!(fuzz::log_file(&data[..end]), Ok(()), "{path:?} to {end}");
        }
    }
    let mut state = 7u64;
    let mut next = |below: u64| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state % below
    };
    for round in 0..3000 {
        let mut data = vec![u8::try_from(next(256)).unwrap()];
        for _ in 0..next(60) {
            match next(20) {
                0 => data.push(0xff),
                1 => data.push(b'\n'),
                2 => data.extend((0..next(40)).map(|_| u8::try_from(next(256)).unwrap())),
                _ => {
                    let output = ["stdout", "stderr"][usize::try_from(next(2)).unwrap()];
                    let flag = ['F', 'P', 'F'][usize::try_from(next(3)).unwrap()];
                    let text = ["", "an error", "b"][usize::try_from(next(3)).unwrap()];
                    data.extend(record(next(12), output, flag, text).into_bytes());
                }
            }
        }
        assert_eq!(fuzz::log_file(&data), Ok(()), "round {round}: {data:?}");
    }
}
