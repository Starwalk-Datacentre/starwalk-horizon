//! What an approval says in sentences (C2 7): made from the bytes, with nothing left out.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::collections::BTreeSet;

use sw_docs::v2::approval::Approval;
use sw_policy::Code;
use sw_policy::says::{Base, Known, Said, publishers, says};
use sw_sig::sha256;

const ID: &str = "id = 5q2w8r4t6y1p9a3s7d0f5g2h4j";
const DIGEST: &str = "26575987c12f53b1a42af45aaf6b0989d725ac88ee780cd15e509a33600a78a0";

fn when(time: u64) -> String {
    format!("time {time}")
}

fn photos() -> String {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/contracts/examples/intent-2-photos"
    );
    std::fs::read_to_string(path).unwrap()
}

/// An app with every key that a `deploy` can have, as far as they go together.
fn full() -> String {
    format!(
        r"format = starwalk-intent
version = 2
{ID}
node = app-1
app = photos
environment = production
generation = 2
created = 1798106460
expires = 1798110060
proposer = admin-lead
action = deploy
reason = more room
wait_days = 3
updates = show
page = server 3001
open = home
memory_mb = 2048
cpu_millis = 1500
left_out = server: extra_hosts, the server itself

[container builder]
image = docker.io/library/docker
line = 28.*.*-dind
version = 28.1.1-dind
digest = sha256:{DIGEST}
rights = usual
access = docker
health = running

[container once]
image = registry.example.com/tools/setup
version = 1.0.0
digest = sha256:{DIGEST}
rights = none
once = yes

[container server]
image = registry.example.com/photos/server
line = 2.*.*
version = 2.4.1
digest = sha256:{DIGEST}
called = photos_server
called = pics
hostname = photos
entrypoint = /bin/run
entrypoint = --now
command = serve
command = --port 3001
user = 1000:1000
workdir = /srv
rights = chown,kill
access = containers own
access = device graphics /dev/dri /dev/dri
access = vpn
docker_of = builder
port = 53/udp
port = 3001
health = run
health_arg = ping
health_arg = -c 1
health_wait = 60
needs = builder healthy
needs = once done
memory_mb = 1024
cpu_millis = 1000
shm_mb = 128
stop_signal = SIGINT
stop_wait = 30
init = yes
read_only = yes
tty = yes
stdin = yes
ulimit = nofile 1024 unlimited
sysctl = net.core.somaxconn=1024
dns = 10.0.0.1
dns = 10.0.0.2
setting = EMPTY=
setting = GREETING=Sch\u{{f6}}ne Fotos
setting = TZ=Europe/Berlin
kept = DB_PASSWORD
mount = memory 64 write /cache
mount = file photos-yml read /etc/my photos.yml
mount = lent photos write /photos
mount = data thumbs write /thumbs
label = com.example.team=photos
kept_label = com.example.token

[container side]
image = docker.io/example/side
line = 1.*
version = 1.2
digest = sha256:{DIGEST}
rights = usual
network_of = server
health = image

[data thumbs]
copy = no

[file photos-yml]
digest = sha256:{DIGEST}
bytes = 10
exec = yes

[lent photos]
path = /mnt/photos
user = 1000:1000
"
    )
}

/// The text as one that takes the place of `before`.
fn over(before: &str, text: &str) -> String {
    let digest: String = sha256(before.as_bytes())
        .unwrap()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    text.replacen(
        "\ncreated = ",
        &format!("\nbase = sha256:{digest}\ncreated = "),
        1,
    )
}

fn say(text: &str, base: Base<'_>, allowed: &[&str]) -> Result<Said, Code> {
    let allowed: BTreeSet<String> = allowed.iter().map(|one| (*one).to_owned()).collect();
    let known = Known {
        base,
        allowed: &allowed,
        when,
    };
    says(text.as_bytes(), &known)
}

/// The change from one to the other, a line for each row.
fn change(before: &str, now: &str) -> Vec<String> {
    let said = say(&over(before, now), Base::Text(before.as_bytes()), &[]).unwrap();
    let row = |row: sw_policy::says::Row| {
        format!(
            "{}|{}|{}|{}",
            row.of.unwrap_or_default(),
            row.what,
            row.before.unwrap_or("-".to_owned()),
            row.after.unwrap_or("-".to_owned())
        )
    };
    said.changes.into_iter().map(row).collect()
}

fn sentences(said: &Said) -> Vec<String> {
    let one = |one: &sw_policy::says::Sentence| {
        let mark = if one.care { "! " } else { "" };
        let note = one.note.as_ref().map(|note| format!(" / {note}"));
        format!("{mark}{}{}", one.text, note.unwrap_or_default())
    };
    said.sentences.iter().map(one).collect()
}

#[test]
fn a_new_app_says_everything_that_gives_power() {
    let said = say(&photos(), Base::Nothing, &[]).unwrap();
    assert!(said.changes.is_empty());
    assert_eq!(
        sentences(&said),
        [
            "! You never allowed images of registry.example.com/photos before. / Check that this is the publisher you mean.",
            "! The folder thumbs is never copied. / What a new version does to it cannot be undone.",
            "It takes over 2 containers from Docker on app-1. / They stop there, and their data is copied. Docker's copy stays, switched off.",
            "database runs docker.io/library/postgres, versions 16.*-alpine. / Official image. It starts with 16.9-alpine.",
            "server runs registry.example.com/photos/server, versions 2.*.*. / It starts with 2.4.1.",
            "A click in Horizon updates it, within these versions. / A new version waits until app-1 has known it for 3 days.",
            "Its page opens on app-1 only.",
            "server uses the device graphics of app-1, /dev/dri.",
            "It reads and changes the folder /mnt/photos of app-1.",
            "It keeps data in 1 folder, copied before each new version.",
            "It gets 5 settings. / Horizon can read them.",
            "It gets 2 values that only app-1 knows.",
            "It gets 1 file. / Horizon can read it.",
        ]
    );
    assert_eq!(said.left_out, ["server: extra_hosts, the server itself"]);
    // A publisher that the person allowed before is no warning any more.
    let again = say(&photos(), Base::Nothing, &["registry.example.com/photos"]).unwrap();
    assert_eq!(sentences(&again), sentences(&said)[1..]);
    let read = Approval::parse(photos().as_bytes()).unwrap();
    let all: Vec<String> = publishers([&read]).into_iter().collect();
    assert_eq!(all, ["registry.example.com/photos"]);
}

#[test]
fn every_access_has_its_own_words() {
    let base = photos();
    let with = |line: &str| {
        let text = base.replace("access = device graphics /dev/dri /dev/dri", line);
        assert_ne!(text, base);
        let said = say(&text, Base::Nothing, &["registry.example.com/photos"]).unwrap();
        let before = say(&base, Base::Nothing, &["registry.example.com/photos"]).unwrap();
        let old = sentences(&before);
        let new = sentences(&said)
            .into_iter()
            .filter(|one| !old.contains(one));
        new.collect::<Vec<_>>().join("\n")
    };
    for (line, words) in [
        (
            "all-rights",
            "! server has all rights inside its container.",
        ),
        ("containers own", "server sees the containers of this app."),
        (
            "containers environment",
            "server sees the containers of every app in production.",
        ),
        (
            "containers all",
            "server sees the containers of every app on app-1.",
        ),
        (
            "device disk /dev/sda /dev/sda",
            "server uses the device disk of app-1, /dev/sda.",
        ),
        (
            "home 10.0.0.9/24",
            "! server has an address of its own in the network of app-1, 10.0.0.9/24.",
        ),
        ("server-docker", "! server controls Docker on app-1."),
        (
            "server-network",
            "! server uses the network of app-1 itself.",
        ),
        ("vpn", "server can change its own network, for a VPN."),
    ] {
        let said = with(&format!("access = {line}"));
        assert!(said.starts_with(words), "{line}: {said}");
    }
    let docker = sentences(&say(&full(), Base::Nothing, &[]).unwrap());
    for words in [
        "! builder runs a Docker of its own.",
        "server uses the Docker of builder.",
        "! Everyone in your network can open it. / The app's own login protects it. The connection is not encrypted.",
        "once runs registry.example.com/tools/setup, only 1.0.0. / It gets no updates.",
        "! You never allowed images of docker.io/example before.",
    ] {
        assert!(docker.iter().any(|one| one.starts_with(words)), "{words}");
    }
}

/// How the app is updated, and a version that is known by nothing but the server's Docker.
#[test]
fn updates_and_images_that_nobody_else_has() {
    let photos = photos();
    let of = |from: &str, to: &str| {
        let text = photos.replace(from, to);
        assert_ne!(text, photos, "{from}");
        sentences(&say(&text, Base::Nothing, &[]).unwrap()).join("\n")
    };
    assert!(of("updates = show", "updates = self").contains("It updates by itself at night"));
    assert!(of("updates = show", "updates = touch").contains("Every update needs a touch."));
    assert!(of("wait_days = 3", "wait_days = 0").contains("A new version does not wait"));
    assert!(of("wait_days = 3", "wait_days = 1").contains("has known it for 1 day."));
    assert!(of("lent photos write", "lent photos read").contains("and cannot change it."));
    let start = "line = 2.*.*\nversion = 2.4.1\ndigest = ";
    let said = of(start, "version = 2.4.1\nimage_id = ");
    assert!(said.contains(
        "! server runs an image that no registry has, sha256:9b2bdb5cd886. / It comes from Docker on app-1."
    ));
    // Nobody can allow its publisher, because it has none.
    assert!(!said.contains("You never allowed"));
}

/// No line of an approval can change without a word about it.
#[test]
fn every_changed_line_is_said() {
    let before = full();
    assert!(change(&before, &before).is_empty());
    // What is about this one approval, and the node or the app, which cannot change.
    let quiet = [
        "format",
        "version",
        "id",
        "node",
        "app",
        "generation",
        "created",
        "expires",
        "proposer",
        "action",
        "reason",
        "left_out",
    ];
    let lines: Vec<&str> = before.lines().collect();
    let head = lines.iter().position(|line| line.is_empty()).unwrap();
    let (mut gone, mut other) = (0, 0);
    for (at, line) in lines.iter().enumerate() {
        let Some((key, value)) = line.split_once(" = ") else {
            continue;
        };
        if at < head && quiet.contains(&key) {
            continue;
        }
        let with = |instead: Option<String>| {
            let mut all: Vec<String> = lines.iter().map(|l| (*l).to_owned()).collect();
            match instead {
                Some(line) => all[at] = line,
                None => drop(all.remove(at)),
            }
            let text = all.join("\n") + "\n";
            Approval::parse(text.as_bytes()).ok().map(|_| text)
        };
        // Without the line.
        if let Some(less) = with(None) {
            gone += 1;
            for (a, b) in [(&before, &less), (&less, &before)] {
                let rows = change(a, b);
                assert!(!rows.is_empty(), "{line}");
                let said = rows.join("\n");
                let part = value
                    .strip_prefix("sha256:")
                    .map_or(value, |hex| &hex[..12]);
                let last = match key {
                    "exec" => "can be run",
                    "updates" => "by a click",
                    _ => part.split([' ', '=']).next_back().unwrap(),
                };
                assert!(said.contains(last), "{line}\n{said}");
            }
        }
        // With another value.
        for (from, to) in [
            ("1", "2"),
            ("0", "1"),
            ("2", "3"),
            ("yes", "no"),
            ("a", "b"),
            ("e", "f"),
            ("no", "yes"),
            ("show", "self"),
            ("own", "all"),
            ("running", "image"),
            ("image", "running"),
            ("healthy", "started"),
            ("none", "usual"),
            ("kill", "setuid"),
            ("INT", "TERM"),
        ] {
            let Some(at) = value.rfind(from) else {
                continue;
            };
            let new = format!("{}{to}{}", &value[..at], &value[at + from.len()..]);
            if let Some(text) = with(Some(format!("{key} = {new}"))) {
                other += 1;
                assert!(!change(&before, &text).is_empty(), "{line} to {new}");
            }
        }
    }
    // It did look at most of them.
    assert!(gone > 45 && other > 80, "{gone} {other}");
}

#[test]
fn a_change_says_what_was_and_what_is() {
    let before = photos();
    let now = before
        .replace(
            "version = 16.9-alpine\ndigest = sha256:2657",
            "version = 16.10-alpine\ndigest = sha256:3657",
        )
        .replace(
            "setting = GREETING=Sch\\u{f6}ne Fotos\n",
            "setting = GREETING=Schone Fotos\nsetting = NEW=\n",
        )
        .replace("setting = POSTGRES_USER=photos\n", "")
        .replace("updates = show", "updates = self")
        .replace("[data thumbs]\ncopy = no", "[data thumbs]\ncopy = yes")
        .replace("path = /mnt/photos", "path = /mnt/pictures")
        .replace(
            "access = device graphics /dev/dri /dev/dri",
            "access = server-docker",
        );
    assert_eq!(
        change(&before, &now),
        [
            "|Updates|by a click|by itself, at night",
            "database|Setting POSTGRES_USER|photos|-",
            "database|Version|16.9-alpine, sha256:26575987c12f|16.10-alpine, sha256:36575987c12f",
            "server|Access device graphics /dev/dri /dev/dri|yes|-",
            "server|Access server-docker|-|yes",
            "server|Setting GREETING|Sch\\u{f6}ne Fotos|Schone Fotos",
            "server|Setting NEW|-|empty",
            "|Data folder thumbs|never copied, from Docker's /srv/photos/thumbs|copied before a new version, from Docker's /srv/photos/thumbs",
            "|Folder of the server photos|/mnt/photos, as 1000:1000|/mnt/pictures, as 1000:1000",
        ]
    );
    // Naming no content changes nothing, for what runs stays (C2 3.3). A sentence says so, and there is no row for it.
    let lines: Vec<&str> = before.lines().collect();
    let at = lines.iter().position(|l| *l == "version = 2.4.1").unwrap();
    assert!(lines[at + 1].starts_with("digest = "));
    let less = [&lines[..at], &lines[at + 2..]].concat().join("\n") + "\n";
    assert!(change(&before, &less).is_empty());
    let said = say(&over(&before, &less), Base::Text(before.as_bytes()), &[]).unwrap();
    let said = sentences(&said).join("\n");
    assert!(said.contains("The version that runs now stays."), "{said}");
    // A container as a whole.
    let more = before.replace(
        "[container server]",
        "[container helper]\nimage = docker.io/library/redis\nline = 8.*\nversion = 8.2\ndigest = sha256:26575987c12f53b1a42af45aaf6b0989d725ac88ee780cd15e509a33600a78a0\nrights = usual\nhealth = running\n\n[container server]",
    );
    assert_eq!(
        change(&before, &more),
        ["|Container helper|-|docker.io/library/redis"]
    );
    assert_eq!(
        change(&more, &before),
        ["|Container helper|docker.io/library/redis|-"]
    );
    // Two digests that begin alike are two digests.
    let alike = before.replace("600a78a0", "600a78a1");
    let rows = change(&before, &alike);
    assert_eq!(rows.len(), 1);
    assert!(
        rows[0].contains("600a78a0|") && rows[0].ends_with("600a78a1"),
        "{}",
        rows[0]
    );
    let alike = before.replace("7e211e53", "7e211e54");
    let rows = change(&before, &alike);
    assert_eq!(rows.len(), 1);
    assert!(
        rows[0].contains("7e211e53|") && rows[0].ends_with("7e211e54"),
        "{}",
        rows[0]
    );
    // Nothing is new, and that is said.
    let same = say(&over(&before, &before), Base::Text(before.as_bytes()), &[]).unwrap();
    let same = sentences(&same);
    assert!(same.iter().any(|one| one.starts_with("Nothing is new.")));
}

/// An app without data loses none, so nothing is said to stay.
#[test]
fn a_removal_says_whether_data_stays() {
    let bare = format!(
        "format = starwalk-intent\nversion = 2\n{ID}\nnode = app-1\napp = photos\nenvironment = production\ngeneration = 1\ncreated = 1798106460\nexpires = 1798110060\nproposer = admin-lead\naction = deploy\nwait_days = 3\nupdates = show\n\n[container web]\nimage = docker.io/library/nginx\nline = 1.*.*\nversion = 1.29.4\ndigest = sha256:{DIGEST}\nrights = usual\nhealth = running\n"
    );
    let said = |before: &str, data: &str| {
        let now = format!(
            "{}action = remove\ndata = {data}\n",
            bare.split_once("action = ").unwrap().0
        );
        let now = over(before, &now);
        sentences(&say(&now, Base::Text(before.as_bytes()), &[]).unwrap()).join("\n")
    };
    let gone = "Removes the containers and the images of photos.";
    assert_eq!(said(&bare, "keep"), gone);
    assert!(said(&photos(), "keep").contains("Its data stays on app-1."));
    assert!(said(&bare, "delete").starts_with("! Deletes photos with all its data"));
}

/// The approval before is the one that the bytes name, for the same app on the same server, or nothing is shown.
#[test]
fn the_approval_before_is_the_one_that_is_named() {
    let before = photos();
    let now = over(&before, &before.replace("wait_days = 3", "wait_days = 9"));
    assert!(say(&now, Base::Text(before.as_bytes()), &[]).is_ok());
    let gone = say(&now, Base::Gone, &[]).unwrap();
    assert!(gone.changes.is_empty());
    assert!(sentences(&gone)[0].starts_with("! What is new cannot be shown."));
    let wrong = |now: &str, base: Base<'_>| {
        assert_eq!(say(now, base, &[]), Err(Code::DigestMismatch));
    };
    wrong(&now, Base::Nothing);
    wrong(&now, Base::Text(before.replace("16.9", "16.8").as_bytes()));
    wrong(&before, Base::Text(before.as_bytes()));
    wrong(&before, Base::Gone);
    for (from, to) in [
        ("app = photos", "app = other"),
        ("node = app-1", "node = app-2"),
    ] {
        let of_another = before.replace(from, to);
        wrong(
            &over(&of_another, &before),
            Base::Text(of_another.as_bytes()),
        );
    }
    // And bytes that are not the one form of an approval say nothing at all.
    assert!(say(&before.replace("node = ", "node =  "), Base::Nothing, &[]).is_err());
}

#[test]
fn what_is_not_a_deploy_says_what_it_does() {
    let head = |app: &str, rest: &str| {
        format!(
            "format = starwalk-intent\nversion = 2\n{ID}\nnode = app-1\n{app}created = 1798106460\nexpires = 1798110060\nproposer = admin-lead\n{rest}\n"
        )
    };
    let app = "app = photos\nenvironment = production\ngeneration = 2\n";
    let of = |action: &str| {
        let text = head(app, &format!("action = {action}"));
        sentences(&say(&text, Base::Nothing, &[]).unwrap()).join("\n")
    };
    for (action, words) in [
        (
            "remove\ndata = delete",
            "! Deletes photos with all its data and every copy of it. / This cannot be undone.",
        ),
        (
            "remove\ndata = keep",
            "Removes the containers and the images of photos. / Its data stays on app-1.",
        ),
        (
            "restore\ncopy = 1798100000",
            "! Puts back the data of photos from time 1798100000.",
        ),
        (
            "move-back",
            "! Ends photos here, and starts Docker's copy of it again.",
        ),
        (
            "undo",
            "Goes back to the version of photos before the last update.",
        ),
        ("backup", "Copies the data of photos."),
        ("start", "Starts photos."),
        ("stop", "Stops photos."),
        ("restart", "Stops photos and starts it again."),
        (
            "update",
            "Updates photos to the newest version that is ready.",
        ),
    ] {
        assert!(of(action).starts_with(words), "{action}: {}", of(action));
    }
    let take = of(&format!("update\ntake = server 2.5.0 sha256:{DIGEST}"));
    assert!(take.starts_with("server takes version 2.5.0 now, sha256:26575987c12f."));
    let docker = head(
        &format!("docker = {DIGEST}\nenvironment = production\n"),
        "action = stop",
    );
    let docker = sentences(&say(&docker, Base::Nothing, &[]).unwrap());
    assert!(docker[0].starts_with("Stops a container that Docker runs on app-1"));
    let unlock = head("", "action = unlock\nlock = 1798100000");
    let unlock = sentences(&say(&unlock, Base::Nothing, &[]).unwrap());
    assert!(unlock[0].starts_with("Ends the lock of time 1798100000."));
}
