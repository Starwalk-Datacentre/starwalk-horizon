//! The icons of apps and servers. Nobody has to choose one: the first that fits is taken, a logo by the name of the
//! image, then one of our own icons by the name of the app, then its two letters.
//!
//! An icon is a help for the eye and never a proof. Anybody can give an image the name of a product, so the name of
//! the app always stands beside its icon. Everything ships with Horizon, and no page asks an outside service.
//!
//! `assets/icons/logos.txt` is written by `cargo xtask icons`: name, title, colour and path, one logo a line, sorted
//! by name. Those under share alike licences are in a folder of their own beside it. `build.rs` packs both. `assets/icons/own.txt` is drawn by hand, nine by nine dots each.

use std::fmt::Write as _;
use std::sync::LazyLock;

use maud::{Html, html};

use crate::strokes::unpack;

/// The logo of a product, from Simple Icons. The marks belong to their owners.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Logo {
    pub name: &'static str,
    pub title: &'static str,
    /// Empty when it takes the colour of the text.
    colour: &'static str,
    /// Its path, packed.
    path: &'static [u8],
}

/// One of our own icons.
#[derive(Debug, PartialEq, Eq)]
pub struct Own {
    pub name: &'static str,
    /// What else it stands for.
    words: Vec<&'static str>,
    path: String,
}

/// What stands on the tile of an app or a server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Picture {
    Logo(Logo),
    Own(&'static Own),
    Letters(String),
}

static LOGOS: LazyLock<Vec<&'static str>> = LazyLock::new(|| {
    include_str!(concat!(env!("OUT_DIR"), "/logos.txt"))
        .lines()
        .collect()
});

static PATHS: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/logos.bin"));

static OWN: LazyLock<Vec<Own>> = LazyLock::new(|| {
    include_str!("../assets/icons/own.txt")
        .split("\n\n")
        .filter_map(|part| {
            let (head, rows) = part.trim().split_once('\n')?;
            let (name, words) = head.split_once('|')?;
            let mut path = String::new();
            for (y, row) in rows.lines().enumerate() {
                for (x, _) in row.bytes().enumerate().filter(|(_, b)| *b == b'#') {
                    let _ = write!(path, "M{x}.5 {y}.5h0");
                }
            }
            Some(Own {
                name: name.trim(),
                words: words.split_whitespace().collect(),
                path,
            })
        })
        .collect()
});

/// Images whose name is not the name of their logo: the end of the path, and the logo or our own icon.
const KNOWN: [(&str, &str, &str); 44] = [
    ("adguard/adguardhome", "adguard", "shield"),
    ("actual-server", "actualbudget", "card"),
    ("amir20/dozzle", "", "prompt"),
    ("calcom", "caldotcom", "calendar"),
    ("cal.com", "caldotcom", "calendar"),
    ("codercom/code-server", "", "code"),
    ("ddclient", "", "globe"),
    ("eclipse-mosquitto", "eclipsemosquitto", "signal"),
    ("element-web", "element", "chat"),
    ("filebrowser/filebrowser", "", "folder"),
    ("firefly-iii/core", "fireflyiii", "card"),
    ("fireflyiii/core", "fireflyiii", "card"),
    ("forgejo", "forgejo", "branch"),
    ("hedgedoc", "", "pen"),
    ("homarr", "homarr", "window"),
    ("immich-machine-learning", "immich", "camera"),
    ("immich-server", "immich", "camera"),
    ("it-tools", "", "wrench"),
    ("jc21/nginx-proxy-manager", "nginxproxymanager", "network"),
    ("keycloak", "", "key"),
    ("library/node", "nodedotjs", "code"),
    ("library/registry", "docker", "container"),
    ("mastodon", "mastodon", "chat"),
    ("mealie", "mealie", "food"),
    ("memcached", "", "database"),
    ("mongo", "mongodb", "database"),
    ("n8nio/n8n", "n8n", "gear"),
    ("navidrome", "", "music"),
    ("node-exporter", "prometheus", "pulse"),
    ("open-webui", "", "robot"),
    ("photoprism", "", "camera"),
    ("pgvector", "postgresql", "database"),
    ("postgis", "postgresql", "database"),
    ("postgres", "postgresql", "database"),
    ("redmine", "redmine", "board"),
    ("requarks/wiki", "wikidotjs", "book"),
    ("rustdesk-server", "rustdesk", "phone"),
    ("synapse", "matrix", "chat"),
    ("syncthing", "syncthing", "cloud"),
    ("traefik", "traefikproxy", "network"),
    ("vabene1111/recipes", "", "food"),
    ("valkey", "", "database"),
    ("wg-easy", "wireguard", "shield"),
    ("woodpecker-server", "", "gear"),
];

/// Registries where the name of an image is the name of a product. In a company's own registry `team/signal` is
/// rather its own app, so there only the names of the list above count.
const PUBLIC: [&str; 11] = [
    "docker.io",
    "registry-1.docker.io",
    "ghcr.io",
    "quay.io",
    "lscr.io",
    "gcr.io",
    "mcr.microsoft.com",
    "public.ecr.aws",
    "registry.gitlab.com",
    "codeberg.org",
    "docker.elastic.co",
];

/// What people add to the name of a product.
const ENDS: [&str; 14] = [
    "server",
    "web",
    "app",
    "ce",
    "ee",
    "oss",
    "core",
    "community",
    "docker",
    "ngx",
    "alpine",
    "backend",
    "frontend",
    "image",
];

/// Who builds images of the products of others, so their own logo would say nothing.
const BUILDERS: [&str; 6] = [
    "library",
    "linuxserver",
    "bitnami",
    "bitnamilegacy",
    "hotio",
    "google-containers",
];

/// The logo of this name.
#[must_use]
pub fn logo(name: &str) -> Option<Logo> {
    let field = |line: &'static str| line.split_once('\t');
    let at = LOGOS
        .binary_search_by_key(&name, |line| field(line).map_or("", |(name, _)| name))
        .ok()?;
    let (name, rest) = field(LOGOS.get(at)?)?;
    let (title, rest) = field(rest)?;
    let (colour, place) = field(rest)?;
    let (start, long) = field(place)?;
    let start: usize = start.parse().ok()?;
    let path = PATHS.get(start..start.checked_add(long.parse().ok()?)?)?;
    Some(Logo {
        name,
        title,
        colour,
        path,
    })
}

/// Our own icon of this name.
#[must_use]
pub fn own(name: &str) -> Option<&'static Own> {
    OWN.iter().find(|own| own.name == name)
}

/// Our own icon that fits a name of several words. `team-calendar` is rather a calendar than a chat: a word that is the
/// name of an icon counts more than one that an icon only stands for.
fn own_for(name: &str) -> Option<&'static Own> {
    let words = || {
        name.split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|word| word.len() > 2)
            .flat_map(|word| [Some(word), word.strip_suffix('s')])
            .flatten()
    };
    words()
        .find_map(own)
        .or_else(|| words().find_map(|word| OWN.iter().find(|own| own.words.contains(&word))))
}

/// The name of a logo that a part of an image's path could stand for.
fn plain(part: &str) -> String {
    part.chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

fn logo_of(part: &str) -> Option<Logo> {
    let whole = plain(part);
    // `it` or `go` is rather a word.
    if whole.len() < 3 {
        return None;
    }
    logo(&whole).or_else(|| {
        let (name, end) = part.rsplit_once(['-', '_'])?;
        ENDS.contains(&end).then(|| logo_of(name)).flatten()
    })
}

fn by_image(registry: &str, path: &str) -> Option<Picture> {
    let known = KNOWN.iter().find(|(end, _, _)| {
        path.strip_suffix(end)
            .is_some_and(|before| before.is_empty() || before.ends_with('/'))
    });
    if let Some((_, name, picture)) = known {
        return logo(name)
            .map(Picture::Logo)
            .or_else(|| own(picture).map(Picture::Own));
    }
    if !PUBLIC.contains(&registry) {
        return None;
    }
    let mut parts = path.rsplit('/');
    let name = parts.next().and_then(logo_of);
    name.or_else(|| {
        parts
            .next()
            .filter(|p| !BUILDERS.contains(p))
            .and_then(logo_of)
    })
    .map(Picture::Logo)
}

/// The icon of an app, by the registry and the path of its main image, or by its name.
#[must_use]
pub fn of_app(name: &str, image: Option<(&str, &str)>) -> Picture {
    image
        .and_then(|(registry, path)| by_image(registry, path))
        .or_else(|| own_for(name).map(Picture::Own))
        .unwrap_or_else(|| Picture::Letters(crate::page::letters(name)))
}

/// The icon of a server, by what it says of its system, such as `Ubuntu 24.04.3 LTS`.
#[must_use]
pub fn of_system(system: &str) -> Option<Picture> {
    let words = system.to_ascii_lowercase();
    let name = match words.split_whitespace().next()? {
        "alma" => "almalinux",
        "alpine" => "alpinelinux",
        "arch" => "archlinux",
        "raspbian" => "raspberrypi",
        "red" => "redhat",
        "rocky" => "rockylinux",
        first => first,
    };
    // Every server is a Linux.
    let found = [
        "almalinux",
        "alpinelinux",
        "archlinux",
        "debian",
        "fedora",
        "nixos",
        "opensuse",
        "raspberrypi",
        "redhat",
        "rockylinux",
        "ubuntu",
    ]
    .contains(&name)
    .then(|| logo(name))
    .flatten();
    found.or_else(|| logo("linux")).map(Picture::Logo)
}

impl Picture {
    pub(crate) fn draw(&self) -> Html {
        html! {
            @match self {
                // The colour is an attribute, so that the style of an app that is stopped can take it away.
                Picture::Logo(logo) => svg class="logo" viewBox="0 0 24 24" color=[Some(logo.colour).filter(|c| !c.is_empty())] {
                    path d=(unpack(logo.path)) {}
                },
                Picture::Own(own) => svg class="own" viewBox="0 0 9 9" { path d=(own.path) {} },
                Picture::Letters(letters) => (letters),
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::{KNOWN, LOGOS, OWN, Picture, logo, of_app, of_system, own};
    use crate::strokes::unpack;

    fn named(name: &str, image: &str) -> String {
        let image = (!image.is_empty()).then(|| image.split_once('/').unwrap());
        match of_app(name, image) {
            Picture::Logo(logo) => logo.name.to_owned(),
            Picture::Own(own) => format!("our {}", own.name),
            Picture::Letters(letters) => letters,
        }
    }

    #[test]
    fn every_logo_is_a_plain_path() {
        assert!(LOGOS.len() > 3000, "{}", LOGOS.len());
        let name = |line: &'static str| line.split('\t').next();
        assert!(LOGOS.is_sorted_by(|a, b| name(a) < name(b)));
        for line in LOGOS.iter() {
            let fields: Vec<&str> = line.split('\t').collect();
            let [name, title, colour, _, _] = fields[..] else {
                unreachable!("{line:.60}")
            };
            let held = logo(name).unwrap();
            assert_eq!(held.title, title);
            let path = unpack(held.path);
            assert!(!title.is_empty() && path.starts_with(['M', 'm']));
            assert!(
                colour.is_empty()
                    || colour.len() == 7
                        && colour.starts_with('#')
                        && colour[1..].bytes().all(|b| b.is_ascii_hexdigit()),
                "{name}"
            );
            assert!(
                path.bytes()
                    .all(|b| b"MmLlHhVvCcSsQqTtAaZz0123456789eE ,.+-".contains(&b)),
                "{name}"
            );
        }
        assert!(logo("").is_none() && logo("no-such-logo").is_none());
    }

    #[test]
    fn our_own_icons_are_nine_by_nine() {
        assert_eq!(OWN.len(), 60);
        for part in include_str!("../assets/icons/own.txt").trim().split("\n\n") {
            let rows: Vec<&str> = part.lines().skip(1).collect();
            assert_eq!(rows.len(), 9, "{part}");
            for row in rows {
                assert!(
                    row.len() == 9 && row.bytes().all(|b| b".#".contains(&b)),
                    "{part}"
                );
            }
        }
        for (image, name, picture) in KNOWN {
            assert!(own(picture).is_some(), "{image}: {picture}");
            assert!(name.is_empty() || logo(name).is_some(), "{image}: {name}");
        }
    }

    #[test]
    fn an_app_gets_the_first_icon_that_fits() {
        for (name, image, icon) in [
            ("files", "docker.io/library/nextcloud", "nextcloud"),
            ("files", "ghcr.io/nextcloud-releases/nextcloud", "nextcloud"),
            ("db", "docker.io/library/postgres", "postgresql"),
            // The list counts in a registry of one's own too, a name that only looks like a product does not.
            ("db", "registry.example.com/mirror/postgres", "postgresql"),
            ("chat", "registry.example.com/team/signal", "our chat"),
            ("photos", "ghcr.io/immich-app/immich-server", "immich"),
            ("git", "docker.io/gitea/gitea", "gitea"),
            ("git", "docker.io/gitlab/gitlab-ce", "gitlab"),
            ("logs", "docker.io/grafana/loki", "grafana"),
            ("tv", "lscr.io/linuxserver/jellyfin", "jellyfin"),
            ("notes", "lscr.io/linuxserver/nothing", "our pen"),
            ("cache", "docker.io/valkey/valkey", "our database"),
            // `mypostgres` is not `postgres`.
            ("x", "docker.io/someone/mypostgres", "X"),
            ("shop", "registry.example.com/shop", "our cart"),
            ("photos", "", "our camera"),
            ("team-calendar", "", "our calendar"),
            ("teams", "", "our chat"),
            ("blub", "", "Bl"),
        ] {
            assert_eq!(named(name, image), icon, "{name} {image}");
        }
    }

    #[test]
    fn a_server_has_the_logo_of_its_system() {
        for (system, name) in [
            ("Ubuntu 24.04.3 LTS", "ubuntu"),
            ("Alpine Linux v3.23", "alpinelinux"),
            ("Debian GNU/Linux 13 (trixie)", "debian"),
            ("Rocky Linux 10.1 (Red Quartz)", "rockylinux"),
            ("Something else 1", "linux"),
        ] {
            let Some(Picture::Logo(logo)) = of_system(system) else {
                unreachable!("{system}")
            };
            assert_eq!(logo.name, name);
        }
        assert_eq!(of_system(""), None);
    }

    #[test]
    fn a_logo_brings_its_colour_as_an_attribute() {
        let html = Picture::Logo(logo("ubuntu").unwrap()).draw().into_string();
        assert!(html.contains(" color=\"#"), "{html}");
        assert!(!html.contains("style="));
        let html = Picture::Logo(logo("ghost").unwrap()).draw().into_string();
        assert!(!html.contains("color="), "{html}");
    }
}
