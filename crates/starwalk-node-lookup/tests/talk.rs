//! The talk with a registry, step by step (contract C10 5.1). The registry is a list of replies, in this process.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::VecDeque;

use starwalk_node_lookup::registry::{MAX_PAGES, answer};
use starwalk_node_lookup::web::{Reply, Request, Trouble, Web};
use sw_docs::v2::lookup::{Ask, Found, Lookup, Miss, Outcome, Said};
use sw_text::{Scalar, Value};

const HERE: &str = "amd64";

/// A registry that says what is written down for it, and keeps what it was asked.
#[derive(Default)]
struct Played {
    replies: VecDeque<Result<Reply, Trouble>>,
    asked: Vec<String>,
}

impl Web for Played {
    fn send(&mut self, request: &Request<'_>) -> Result<Reply, Trouble> {
        let method = if request.head { "HEAD" } else { "GET" };
        let token = request.token.map(|t| format!(" [{t}]")).unwrap_or_default();
        self.asked.push(format!("{method} {}{token}", request.url));
        self.replies.pop_front().expect("one request too many")
    }
}

fn status(status: u16) -> Reply {
    Reply {
        status,
        ..Reply::default()
    }
}

fn body(body: impl Into<Vec<u8>>) -> Reply {
    Reply {
        status: 200,
        body: body.into(),
        ..Reply::default()
    }
}

fn to(location: &str) -> Reply {
    Reply {
        location: Some(location.to_owned()),
        ..status(307)
    }
}

fn wants(challenge: &str) -> Reply {
    Reply {
        challenges: vec![challenge.to_owned()],
        ..status(401)
    }
}

fn question(source: &str, ask: Ask) -> Lookup {
    Lookup {
        ask,
        source: Scalar::Source
            .parse(source)
            .unwrap()
            .as_source()
            .unwrap()
            .clone(),
        private: false,
    }
}

fn play(source: &str, ask: Ask, replies: Vec<Reply>) -> (Found, Vec<String>) {
    let mut web = Played {
        replies: replies.into_iter().map(Ok).collect(),
        asked: Vec::new(),
    };
    let found = answer(&question(source, ask), HERE, &mut web);
    assert_eq!(web.replies.len(), 0, "a reply that nobody asked for");
    (found, web.asked)
}

fn missed(found: &Found) -> Outcome {
    found.result.as_ref().unwrap_err().outcome
}

fn sha(bytes: &[u8]) -> [u8; 32] {
    sw_sig::sha256(bytes).unwrap()
}

fn named(digest: [u8; 32]) -> String {
    Value::Digest(digest).to_string()
}

fn latest() -> Ask {
    Ask::Digest("latest".to_owned())
}

#[test]
fn a_tag_has_a_content() {
    let digest = named([7; 32]);
    let (found, asked) = play(
        "docker.io/library/nginx",
        latest(),
        vec![
            wants(
                "Bearer realm=\"https://auth.docker.io/token\",service=\"registry.docker.io\",scope=\"repository:library/nginx:pull\"",
            ),
            body("{\"token\":\"abc\"}"),
            Reply {
                digest: Some(digest),
                ..status(200)
            },
        ],
    );
    assert_eq!(found.result, Ok(Said::Digest([7; 32])));
    assert_eq!(
        asked,
        [
            "HEAD https://registry-1.docker.io/v2/library/nginx/manifests/latest",
            "GET https://auth.docker.io/token?service=registry.docker.io&scope=repository%3Alibrary%2Fnginx%3Apull",
            "HEAD https://registry-1.docker.io/v2/library/nginx/manifests/latest [abc]",
        ]
    );
}

#[test]
fn a_registry_that_does_not_name_the_content_is_read() {
    let (found, asked) = play("r.io/a", latest(), vec![status(200), body("{}")]);
    assert_eq!(found.result, Ok(Said::Digest(sha(b"{}"))));
    assert_eq!(asked[1], "GET https://r.io/v2/a/manifests/latest");
    let (found, _) = play("r.io/a", latest(), vec![status(405), body("{}")]);
    assert_eq!(found.result, Ok(Said::Digest(sha(b"{}"))));
    for digest in ["", "sha256:12", "sha512:00", "SHA256:"] {
        let reply = Reply {
            digest: Some(digest.to_owned()),
            ..status(200)
        };
        assert_eq!(
            missed(&play("r.io/a", latest(), vec![reply]).0),
            Outcome::BadAnswer
        );
    }
}

#[test]
fn the_word_that_lets_us_in_goes_to_the_registry_only() {
    let digest = Reply {
        digest: Some(named([7; 32])),
        ..status(200)
    };
    let (found, asked) = play(
        "r.io/a",
        latest(),
        vec![
            wants("Bearer realm=\"https://r.io/token?x=1\""),
            to("/other?x=1"),
            body("{\"access_token\":\"abc\"}"),
            to("https://elsewhere.example.com/v2/a"),
            to("https://r.io/v2/b/manifests/latest"),
            digest,
        ],
    );
    assert!(found.result.is_ok());
    assert_eq!(
        asked[1..],
        [
            "GET https://r.io/token?x=1&scope=repository%3Aa%3Apull",
            "GET https://r.io/other?x=1",
            "HEAD https://r.io/v2/a/manifests/latest [abc]",
            "HEAD https://elsewhere.example.com/v2/a",
            "HEAD https://r.io/v2/b/manifests/latest [abc]",
        ]
    );
}

#[test]
fn a_registry_with_the_usual_port_is_the_same_registry() {
    let digest = Reply {
        digest: Some(named([7; 32])),
        ..status(200)
    };
    let (found, asked) = play(
        "r.io:443/a",
        latest(),
        vec![
            wants("Bearer realm=\"https://r.io/t\""),
            body("{\"token\":\"abc\"}"),
            digest,
        ],
    );
    assert!(found.result.is_ok());
    assert_eq!(asked[2], "HEAD https://r.io/v2/a/manifests/latest [abc]");
}

#[test]
fn what_a_registry_does_not_give() {
    let limited = |retry: &str| Reply {
        retry: Some(retry.to_owned()),
        ..status(429)
    };
    for (replies, outcome, retry) in [
        (vec![status(404)], Outcome::NotFound, None),
        (vec![status(403)], Outcome::NotFound, None),
        (vec![wants("Basic realm=\"r\"")], Outcome::NotFound, None),
        (vec![status(401)], Outcome::NotFound, None),
        (
            vec![
                wants("Bearer realm=\"https://r.io/t\""),
                body("{\"token\":\"a\"}"),
                wants("Bearer realm=\"https://r.io/t\""),
            ],
            Outcome::NotFound,
            None,
        ),
        (vec![status(429)], Outcome::RegistryLimit, None),
        (vec![limited("60")], Outcome::RegistryLimit, Some(60)),
        (vec![limited("0")], Outcome::RegistryLimit, Some(1)),
        (
            vec![limited("999999999")],
            Outcome::RegistryLimit,
            Some(86400),
        ),
        (vec![limited("9999999999")], Outcome::RegistryLimit, None),
        (vec![limited("-5")], Outcome::RegistryLimit, None),
        (
            vec![limited("Sun, 27 Dec 2026 08:51:35 GMT")],
            Outcome::RegistryLimit,
            None,
        ),
        (
            vec![wants("Bearer realm=\"https://r.io/t\""), limited("5")],
            Outcome::RegistryLimit,
            Some(5),
        ),
        (vec![status(500)], Outcome::Unreachable, None),
        (vec![status(503)], Outcome::Unreachable, None),
        (vec![status(204)], Outcome::BadAnswer, None),
        (vec![status(418)], Outcome::BadAnswer, None),
        (vec![status(301)], Outcome::BadAnswer, None),
        (vec![to("http://r.io/v2/a")], Outcome::BadAnswer, None),
        (vec![to("https://10.0.0.7/")], Outcome::BadAnswer, None),
        (vec![to("/x"); 6], Outcome::BadAnswer, None),
        (
            vec![wants("Bearer realm=\"http://r.io/t\"")],
            Outcome::BadAnswer,
            None,
        ),
        (
            vec![wants("Bearer realm=\"https://r.io/t\""), body("no")],
            Outcome::BadAnswer,
            None,
        ),
    ] {
        let (found, asked) = play("r.io/a", latest(), replies);
        assert_eq!(found.result, Err(Miss { outcome, retry }), "{asked:?}");
    }
    for (trouble, outcome) in [
        (Trouble::Unreachable, Outcome::Unreachable),
        (Trouble::TooLarge, Outcome::TooLarge),
        (Trouble::BadAnswer, Outcome::BadAnswer),
    ] {
        let mut web = Played {
            replies: [Err(trouble)].into(),
            asked: Vec::new(),
        };
        let found = answer(&question("r.io/a", latest()), HERE, &mut web);
        assert_eq!(missed(&found), outcome);
    }
}

fn page(tags: &[&str], link: Option<&str>) -> Reply {
    let tags: Vec<String> = tags.iter().map(|t| format!("\"{t}\"")).collect();
    Reply {
        link: link.map(str::to_owned),
        ..body(format!("{{\"name\":\"a\",\"tags\":[{}]}}", tags.join(",")))
    }
}

#[test]
fn all_pages_of_tags() {
    let (found, asked) = play(
        "r.io/a",
        Ask::Tags(None),
        vec![
            page(
                &["2.0", "1.0", "-x", "a b"],
                Some("</v2/a/tags/list?n=1000&last=1.0>; rel=\"next\""),
            ),
            page(
                &["1.0", "\\u0033"],
                Some("<https://r.io/v2/a/tags/list?last=3>;rel=next"),
            ),
            page(&[], None),
        ],
    );
    let said = Said::Tags {
        left_out: 2,
        tags: vec!["1.0".to_owned(), "2.0".to_owned(), "3".to_owned()],
    };
    assert_eq!(found.result, Ok(said));
    assert_eq!(
        asked,
        [
            "GET https://r.io/v2/a/tags/list?n=1000",
            "GET https://r.io/v2/a/tags/list?n=1000&last=1.0",
            "GET https://r.io/v2/a/tags/list?last=3",
        ]
    );
    let none = Said::Tags {
        left_out: 0,
        tags: Vec::new(),
    };
    assert_eq!(
        play("r.io/a", Ask::Tags(None), vec![body("{\"tags\":null}")])
            .0
            .result,
        Ok(none)
    );
}

#[test]
fn it_signs_in_once_for_one_question() {
    let next = "</v2/a/tags/list?last=1>; rel=\"next\"";
    let (found, asked) = play(
        "r.io/a",
        Ask::Tags(None),
        vec![
            wants("Bearer realm=\"https://r.io/t\""),
            body("{\"token\":\"abc\"}"),
            page(&["1"], Some(next)),
            wants("Bearer realm=\"https://r.io/t\""),
        ],
    );
    assert_eq!((missed(&found), asked.len()), (Outcome::NotFound, 4));
}

#[test]
fn a_next_page_is_one_of_the_same_list() {
    for link in [
        "</v2/b/tags/list?last=1>; rel=\"next\"",
        "</v2/a/manifests/latest>; rel=\"next\"",
        "<https://r.io>; rel=\"next\"",
        "<tags/list?last=1>; rel=\"next\"",
        "</v2/a/tags/list?last=1 x>; rel=\"next\"",
        "/v2/a/tags/list?last=1; rel=\"next\"",
        "</v2/a/tags/list?last=1",
    ] {
        let (found, asked) = play("r.io/a", Ask::Tags(None), vec![page(&["1"], Some(link))]);
        assert_eq!(missed(&found), Outcome::BadAnswer, "{link}");
        assert_eq!(asked.len(), 1);
    }
    let (found, _) = play(
        "r.io/a",
        Ask::Tags(None),
        vec![page(&["1"], Some("</v2/a/tags/list?n=1>; rel=\"prev\""))],
    );
    assert!(found.result.is_ok());
    // A wrong host in it is not asked.
    for host in [
        "http://r.io",
        "https://evil.example.com",
        "http://10.0.0.7:5000",
    ] {
        let link = format!("<{host}/v2/a/tags/list?last=1>; rel=\"next\"");
        let (found, asked) = play(
            "r.io/a",
            Ask::Tags(None),
            vec![page(&["1"], Some(&link)), page(&["2"], None)],
        );
        assert!(found.result.is_ok());
        assert_eq!(asked[1], "GET https://r.io/v2/a/tags/list?last=1");
    }
}

/// A list in the order in which the versions were made starts at the one that runs (revision 33).
#[test]
fn a_long_list_starts_at_the_version_that_runs() {
    let from = |tag: &str| Ask::Tags(Some(tag.to_owned()));
    let next = |last: &str| format!("</v2/a/tags/list?last={last}&n=1000>; rel=\"next\"");
    let tags = |found: &Found| match &found.result {
        Ok(Said::Tags { tags, .. }) => tags.clone(),
        other => panic!("{other:?}"),
    };
    let first = page(&["v1.9", "pr-7", "v1.10"], Some(&next("v1.10")));
    let (found, asked) = play(
        "r.io/a",
        from("v2.0"),
        vec![
            first.clone(),
            page(&["v2.1", "pr-9"], Some(&next("pr-9"))),
            page(&["v2.2"], None),
        ],
    );
    assert_eq!(tags(&found), ["pr-9", "v2.1", "v2.2"]);
    assert_eq!(
        asked,
        [
            "GET https://r.io/v2/a/tags/list?n=1000",
            "GET https://r.io/v2/a/tags/list?n=1000&last=v2.0",
            "GET https://r.io/v2/a/tags/list?last=pr-9&n=1000",
        ]
    );
    // It gives nothing there, or refuses: then the whole list is read.
    for reply in [page(&[], None), status(400), status(404), body("no")] {
        let replies = vec![first.clone(), reply, page(&["v2.0", "v2.1"], None)];
        let (found, asked) = play("r.io/a", from("v2.0"), replies);
        assert_eq!(tags(&found), ["pr-7", "v1.10", "v1.9", "v2.0", "v2.1"]);
        assert_eq!(
            asked[2],
            "GET https://r.io/v2/a/tags/list?last=v1.10&n=1000"
        );
    }
    // It does not answer now: that is what we say.
    for (reply, outcome) in [
        (status(429), Outcome::RegistryLimit),
        (status(503), Outcome::Unreachable),
    ] {
        let (found, asked) = play("r.io/a", from("v2.0"), vec![first.clone(), reply]);
        assert_eq!((missed(&found), asked.len()), (outcome, 2));
    }
}

/// Where names stand in the order of their letters, `10` comes before `9`, so nothing may be passed over.
#[test]
fn a_list_by_name_is_read_from_its_beginning() {
    let from = || Ask::Tags(Some("9".to_owned()));
    let next = "</v2/a/tags/list?last=x>; rel=\"next\"";
    for names in [["10", "11", "8"], ["a", "B", "c"], ["B", "C", "a"]] {
        let replies = vec![page(&names, Some(next)), page(&["z"], None)];
        let (found, asked) = play("r.io/a", from(), replies);
        assert!(found.result.is_ok());
        assert_eq!(asked[1], "GET https://r.io/v2/a/tags/list?last=x");
    }
    // Nor is there a second question when the first page is all there is.
    let (found, asked) = play("r.io/a", from(), vec![page(&["9", "10"], None)]);
    assert!(found.result.is_ok());
    assert_eq!(asked.len(), 1);
}

#[test]
fn too_many_pages_and_too_many_tags() {
    let next = Some("</v2/a/tags/list?last=1>; rel=\"next\"");
    let (found, asked) = play(
        "r.io/a",
        Ask::Tags(None),
        vec![page(&["1"], next); MAX_PAGES],
    );
    assert_eq!((missed(&found), asked.len()), (Outcome::TooLarge, 20));
    // The page that takes the place of the first one counts too.
    let mut pages = vec![page(&["2", "1"], next); MAX_PAGES];
    let from = Ask::Tags(Some("1".to_owned()));
    let (found, asked) = play("r.io/a", from, pages);
    assert_eq!((missed(&found), asked.len()), (Outcome::TooLarge, 20));
    pages = vec![page(&["1"], next); MAX_PAGES - 1];
    pages.push(page(&["2"], None));
    assert!(play("r.io/a", Ask::Tags(None), pages).0.result.is_ok());

    let many = |count: usize| {
        let tags: Vec<String> = (0..count).map(|n| format!("\"{n}\"")).collect();
        play(
            "r.io/a",
            Ask::Tags(None),
            vec![body(format!("{{\"tags\":[{}]}}", tags.join(",")))],
        )
        .0
    };
    assert!(many(20_000).result.is_ok());
    assert_eq!(missed(&many(20_001)), Outcome::TooLarge);
    // The rest of such a list is not asked for.
    let tags: Vec<String> = (0..20_001).map(|n| format!("\"{n}\"")).collect();
    let first = Reply {
        link: next.map(str::to_owned),
        ..body(format!("{{\"tags\":[{}]}}", tags.join(",")))
    };
    let (found, asked) = play("r.io/a", Ask::Tags(None), vec![first]);
    assert_eq!((missed(&found), asked.len()), (Outcome::TooLarge, 1));
    // They are few enough, and too long together to be handed on.
    let long: Vec<String> = (0..10_000).map(|n| format!("\"{n:0128}\"")).collect();
    let long = body(format!("{{\"tags\":[{}]}}", long.join(",")));
    assert_eq!(
        missed(&play("r.io/a", Ask::Tags(None), vec![long]).0),
        Outcome::TooLarge
    );
}

/// An image for one kind of computer: its manifest, and what it says about itself.
fn image(config: &str) -> (Vec<u8>, Vec<u8>) {
    let config = config.as_bytes().to_vec();
    let manifest = format!(
        "{{\"schemaVersion\":2,\"config\":{{\"size\":1,\"digest\":\"{}\"}},\"layers\":[]}}",
        named(sha(&config))
    );
    (manifest.into_bytes(), config)
}

fn index(entries: &[(&str, &str, [u8; 32])]) -> Vec<u8> {
    let entries: Vec<String> = entries
        .iter()
        .map(|(os, kind, digest)| {
            format!(
                "{{\"digest\":\"{}\",\"platform\":{{\"architecture\":\"{kind}\",\"os\":\"{os}\"}}}}",
                named(*digest)
            )
        })
        .collect();
    format!(
        "{{\"schemaVersion\":2,\"manifests\":[{}]}}",
        entries.join(",")
    )
    .into_bytes()
}

#[test]
fn what_an_image_says_about_itself() {
    let (manifest, config) = image(
        "{\"architecture\":\"amd64\",\"config\":{\"ExposedPorts\":{\"80/tcp\":{},\"53/udp\":{}},\"Volumes\":{\"/data/\":{}}}}",
    );
    let list = index(&[
        ("windows", "amd64", [1; 32]),
        ("linux", "arm64", [2; 32]),
        ("linux", "amd64", sha(&manifest)),
        ("unknown", "unknown", [3; 32]),
        ("linux", "amd64", [4; 32]),
    ]);
    let (found, asked) = play(
        "r.io/a",
        Ask::About(sha(&list)),
        vec![
            body(list.clone()),
            body(manifest.clone()),
            body(config.clone()),
        ],
    );
    let said = found.result.clone().unwrap();
    let Said::About { ports, folders } = &said else {
        panic!("{said:?}");
    };
    let ports: Vec<String> = ports.iter().map(ToString::to_string).collect();
    assert_eq!(
        (ports.join(" "), folders.join(" ")),
        ("53/udp 80".to_owned(), "/data".to_owned())
    );
    assert_eq!(
        asked,
        [
            format!("GET https://r.io/v2/a/manifests/{}", named(sha(&list))),
            format!("GET https://r.io/v2/a/manifests/{}", named(sha(&manifest))),
            format!("GET https://r.io/v2/a/blobs/{}", named(sha(&config))),
        ]
    );
    // One that is for one kind of computer only.
    let ask = Ask::About(sha(&manifest));
    let (single, _) = play("r.io/a", ask, vec![body(manifest), body(config)]);
    assert_eq!(single.result, Ok(said));
}

#[test]
fn an_image_is_what_its_digest_says() {
    let (manifest, config) = image("{}");
    let list = index(&[("linux", "amd64", sha(&manifest))]);
    let other = image("{\"config\":{}}");
    let all = |list: &[u8], manifest: &[u8], config: &[u8], asked: usize| {
        let mut replies = vec![body(list), body(manifest), body(config)];
        replies.truncate(asked);
        play(
            "r.io/a",
            Ask::About(sha(&index(&[("linux", "amd64", sha(&image("{}").0))]))),
            replies,
        )
        .0
    };
    assert!(all(&list, &manifest, &config, 3).result.is_ok());
    assert_eq!(
        missed(&all(b"{}", &manifest, &config, 1)),
        Outcome::BadAnswer
    );
    assert_eq!(
        missed(&all(&list, &other.0, &config, 2)),
        Outcome::BadAnswer
    );
    assert_eq!(
        missed(&all(&list, &manifest, &other.1, 3)),
        Outcome::BadAnswer
    );
    // A list in a list is none.
    let nested = index(&[("linux", "amd64", sha(&list))]);
    let (found, _) = play(
        "r.io/a",
        Ask::About(sha(&nested)),
        vec![body(nested), body(list)],
    );
    assert_eq!(missed(&found), Outcome::BadAnswer);
    // It is not there for this kind of computer.
    let foreign = index(&[("linux", "arm64", [2; 32])]);
    let (found, _) = play("r.io/a", Ask::About(sha(&foreign)), vec![body(foreign)]);
    assert_eq!(missed(&found), Outcome::NotFound);
}

#[test]
fn wishes_that_cannot_be_told() {
    let about = |config: &str| {
        let (manifest, config) = image(config);
        let ask = Ask::About(sha(&manifest));
        play("r.io/a", ask, vec![body(manifest), body(config)])
            .0
            .result
    };
    let ports = |what: &str| {
        about(&format!(
            "{{\"config\":{{\"ExposedPorts\":{{\"{what}\":{{}}}}}}}}"
        ))
    };
    let folder = |what: &str| {
        about(&format!(
            "{{\"config\":{{\"Volumes\":{{\"{what}\":{{}}}}}}}}"
        ))
    };
    assert!(ports("7000-7063").is_ok());
    let outcome = |result: Result<Said, Miss>| result.unwrap_err().outcome;
    assert_eq!(outcome(ports("7000-7064")), Outcome::TooLarge);
    assert_eq!(outcome(ports("1-65535")), Outcome::TooLarge);
    assert_eq!(outcome(ports("80/sctp")), Outcome::BadAnswer);
    assert!(folder("/data").is_ok());
    // It is written in one line, with the break as two characters (C1 3.4.1).
    assert!(folder("/a\\nb").is_ok());
    for text in ["data", "/", "/a:b", "/a,b", "/../a", "/proc/a", ""] {
        assert_eq!(outcome(folder(text)), Outcome::BadAnswer, "{text}");
    }
}
