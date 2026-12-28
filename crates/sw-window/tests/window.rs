//! The window without a screen: which `sw` it starts, how it talks to one, and which page it shows.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::fs;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};
use std::path::PathBuf;
use std::sync::mpsc;
use std::time::Duration;

use sw_frame::window::Page;
use sw_window::{Act, Desk, Reply, Said, Sw, Untrusted, trusted};
use zeroize::Zeroizing;

fn work(name: &str) -> PathBuf {
    let work = std::env::temp_dir().join(format!("sw-window-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&work);
    fs::create_dir_all(&work).unwrap();
    work
}

/// C9 4.1: the window starts `sw` only when root owns it and nobody else can write to it.
#[test]
fn window_starts_only_our_sw() {
    let work = work("trust");
    let program = work.join("sw");
    assert_eq!(trusted(&program, 0), Err(Untrusted::Missing));
    fs::write(&program, "#!/bin/sh\n").unwrap();
    // The tests are not root, so their own user stands for it here.
    let me = fs::metadata(&program).unwrap().uid();
    for (mode, good) in [
        (0o755, true),
        (0o555, true),
        (0o775, false),
        (0o757, false),
        (0o777, false),
    ] {
        fs::set_permissions(&program, fs::Permissions::from_mode(mode)).unwrap();
        let want = if good { Ok(()) } else { Err(Untrusted::Open) };
        assert_eq!(trusted(&program, me), want, "{mode:o}");
        // Another owner than the one it must have.
        assert_eq!(trusted(&program, me + 1), Err(Untrusted::Open));
    }
    fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
    let link = work.join("link");
    symlink(&program, &link).unwrap();
    assert_eq!(trusted(&link, me), Err(Untrusted::Open));
    assert_eq!(trusted(&work, me), Err(Untrusted::Open));
    fs::remove_dir_all(work).unwrap();
}

fn page(number: u32, html: &str) -> Page {
    Page {
        number,
        html: html.as_bytes().to_vec(),
    }
}

fn shown(act: &Act<u8>) -> (u8, String) {
    match act {
        Act::Answer(to, Reply { body, .. }) => (*to, String::from_utf8(body.to_vec()).unwrap()),
        other => panic!("{other:?}"),
    }
}

/// C10 3.4: a form goes to `sw` once and only from the newest page, and its answer is the next page.
#[test]
fn a_form_of_a_page_that_is_gone_goes_nowhere() {
    let mut desk = Desk::new();
    let first = desk.asked("GET", "/", Vec::new(), 1_u8);
    assert!(shown(&first[0]).1.contains("Opening"));
    // A page that nobody asked for is loaded.
    assert_eq!(desk.page(page(1, "one")), [Act::Load("/1".to_owned())]);
    let got = desk.asked("GET", "/1", Vec::new(), 2);
    assert_eq!(shown(&got[0]), (2, "one".to_owned()));
    // The form waits for the next page, and so does a second press.
    let body = b"do=approve".to_vec();
    let sent = desk.asked("POST", "/1", body.clone(), 3);
    assert_eq!(sent, [Act::Send(1, Zeroizing::new(body.clone()))]);
    assert!(desk.asked("POST", "/1", body.clone(), 4).is_empty());
    let next = desk.page(page(2, "two"));
    let next: Vec<_> = next.iter().map(shown).collect();
    assert_eq!(next, [(3, "two".to_owned()), (4, "two".to_owned())]);
    // A form of the page before, one that is empty, and what is not there.
    let late = desk.asked("POST", "/1", body, 5);
    assert_eq!(shown(&late[0]), (5, "two".to_owned()));
    let empty = desk.asked("POST", "/2", Vec::new(), 6);
    assert_eq!((empty.len(), shown(&empty[0]).0), (1, 6));
    for (method, path, status) in [
        ("GET", "/window.js", 404),
        ("GET", "/../etc/passwd", 404),
        ("GET", "/window.css", 200),
        ("PUT", "/2", 405),
    ] {
        let got = desk.asked(method, path, Vec::new(), 7);
        assert!(matches!(&got[..], [Act::Answer(7, reply)] if reply.status == status));
    }
    // A number that is not the next one ends it, and what comes after that is not shown.
    let bad = desk.page(page(9, "nine"));
    assert_eq!(bad, [Act::Load("/3".to_owned())]);
    let got = desk.asked("GET", "/3", Vec::new(), 8);
    assert!(shown(&got[0]).1.contains("StarWalk stopped"));
    assert!(desk.page(page(3, "three")).is_empty());
    // The button on a page of its own closes the window, and `sw` hears nothing.
    let close = desk.asked("POST", "/3", b"do=close".to_vec(), 9);
    assert_eq!(close.last(), Some(&Act::Close));
    assert!(!close.iter().any(|act| matches!(act, Act::Send(..))));
}

/// The window goes when `sw` ends as it should, and says so when it does not.
#[test]
fn the_end_of_sw_is_the_end_of_the_window() {
    let mut desk: Desk<u8> = Desk::new();
    desk.page(page(1, "one"));
    assert_eq!(desk.end(true), [Act::Close]);
    let mut desk = Desk::new();
    desk.page(page(1, "one"));
    desk.asked("POST", "/1", b"a=b".to_vec(), 1);
    let ended = desk.end(false);
    assert!(shown(&ended[0]).1.contains("StarWalk stopped"));
    for (why, words) in [
        (Untrusted::Missing, "sw is not on this computer"),
        (Untrusted::Open, "sw was not started"),
    ] {
        let mut desk = Desk::new();
        desk.cannot(why);
        let got = desk.asked("GET", "/1", Vec::new(), 1);
        assert!(shown(&got[0]).1.contains(words));
    }
}

/// What a program says that is not `sw`: nothing after the first wrong message is a page.
#[test]
fn a_program_that_is_not_sw_is_not_listened_to() {
    // A frame in the octal of `printf`: the type, two parts, their lengths, and the parts.
    let good = r"\200\2\0\0\0\1\0\0\0\0021hi";
    let no_number = r"\200\2\0\0\0\1\0\0\0\002xhi";
    for (at, said, pages) in [
        (0, "hello".to_owned(), 0),
        (1, format!("{good}hello"), 1),
        (2, format!("{no_number}{good}"), 0),
    ] {
        let work = work(&format!("other-{at}"));
        let program = work.join("sw");
        // It takes some of the link first, so that the pipe is not closed on the window.
        let script = format!("#!/bin/sh\nhead -c 10 >/dev/null\nprintf '{said}'\n");
        fs::write(&program, script).unwrap();
        fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
        let (tell, heard) = mpsc::channel();
        let sw = Sw::start(&program, "starwalk:x", move |said| {
            let _ = tell.send(said);
        });
        let _sw = sw.unwrap();
        let mut got = 0;
        let well = loop {
            match heard.recv_timeout(Duration::from_secs(10)).unwrap() {
                Said::Page(page) => {
                    assert_eq!((page.number, page.html.as_slice()), (1, &b"hi"[..]));
                    got += 1;
                }
                Said::Ended(well) => break well,
            }
        };
        assert_eq!((got, well), (pages, false), "{said}");
        fs::remove_dir_all(work).unwrap();
    }
}
