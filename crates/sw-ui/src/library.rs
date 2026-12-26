//! The icons of apps and servers. Nobody has to choose one: the first that fits is taken, a logo by the name of the
//! image, then one of our own icons by the name of the app, then its two letters.
//!
//! An icon is a help for the eye and never a proof. Anybody can give an image the name of a product, so the name of
//! the app always stands beside its icon. Everything ships with Horizon, and no page asks an outside service.
//!
//! `assets/icons/logos.txt` is written by `cargo xtask icons`: name, title, colour and path, one logo a line, sorted
//! by name. Those under share alike licences are in a folder of their own beside it. `symbols.txt` comes from there too:
//! name, words to find it by, and path. `build.rs` packs them. `assets/icons/own.txt` is drawn by hand, nine by nine
//! dots each.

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

/// A symbol, from Lucide. It is drawn with a line, in the colour of the text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Symbol {
    pub name: &'static str,
    /// What else it stands for.
    words: &'static str,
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
    Symbol(Symbol),
    Own(&'static Own),
    Letters(String),
}

/// Where an icon can be chosen from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Library {
    Logos,
    Symbols,
    StarWalk,
    Letters,
}

impl Library {
    pub const ALL: [Library; 4] = [
        Library::Logos,
        Library::Symbols,
        Library::StarWalk,
        Library::Letters,
    ];

    /// How an address and the choice that is kept name it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Library::Logos => "logos",
            Library::Symbols => "symbols",
            Library::StarWalk => "starwalk",
            Library::Letters => "letters",
        }
    }

    #[must_use]
    pub fn of(word: &str) -> Option<Library> {
        Library::ALL.into_iter().find(|l| l.as_str() == word)
    }
}

static LOGOS: LazyLock<Vec<&'static str>> = LazyLock::new(|| {
    include_str!(concat!(env!("OUT_DIR"), "/logos.txt"))
        .lines()
        .collect()
});

static PATHS: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/logos.bin"));

static SYMBOLS: LazyLock<Vec<&'static str>> = LazyLock::new(|| {
    include_str!(concat!(env!("OUT_DIR"), "/symbols.txt"))
        .lines()
        .collect()
});

static LINES: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/symbols.bin"));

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

/// Where a packed path is: its start and its length.
fn packed(paths: &'static [u8], place: &str) -> Option<&'static [u8]> {
    let (start, long) = place.split_once('\t')?;
    let start: usize = start.parse().ok()?;
    paths.get(start..start.checked_add(long.parse().ok()?)?)
}

/// The line of this name in a list that is sorted by name.
fn line_of(list: &[&'static str], name: &str) -> Option<&'static str> {
    let at = list
        .binary_search_by_key(&name, |line| line.split('\t').next().unwrap_or(""))
        .ok()?;
    list.get(at).copied()
}

fn read_logo(line: &'static str) -> Option<Logo> {
    let (name, rest) = line.split_once('\t')?;
    let (title, rest) = rest.split_once('\t')?;
    let (colour, place) = rest.split_once('\t')?;
    Some(Logo {
        name,
        title,
        colour,
        path: packed(PATHS, place)?,
    })
}

fn read_symbol(line: &'static str) -> Option<Symbol> {
    let (name, rest) = line.split_once('\t')?;
    let (words, place) = rest.split_once('\t')?;
    Some(Symbol {
        name,
        words,
        path: packed(LINES, place)?,
    })
}

/// The logo of this name.
#[must_use]
pub fn logo(name: &str) -> Option<Logo> {
    line_of(&LOGOS, name).and_then(read_logo)
}

/// The symbol of this name.
#[must_use]
pub fn symbol(name: &str) -> Option<Symbol> {
    line_of(&SYMBOLS, name).and_then(read_symbol)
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
        .unwrap_or_else(|| Picture::letters(name))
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

/// The icon that somebody chose, by its library and its name there. Nothing for one that is not there (any more).
#[must_use]
pub fn chosen(library: Library, name: &str) -> Option<Picture> {
    match library {
        Library::Logos => logo(name).map(Picture::Logo),
        Library::Symbols => symbol(name).map(Picture::Symbol),
        Library::StarWalk => own(name).map(Picture::Own),
        Library::Letters => (matches!(name.len(), 1 | 2)
            && name.bytes().all(|b| b.is_ascii_alphanumeric()))
        .then(|| Picture::Letters(name.to_owned())),
    }
}

/// How well a name and the words beside it fit what is looked for. Every word of it has to be somewhere.
fn fits(looked: &str, name: &str, words: &str) -> Option<u8> {
    let name = name.to_lowercase();
    if name == looked {
        return Some(4);
    }
    looked
        .split_whitespace()
        .map(|word| {
            if name.split([' ', '-']).any(|part| part == word) {
                Some(3)
            } else if name.starts_with(word) || name.split([' ', '-']).any(|p| p.starts_with(word))
            {
                Some(2)
            } else if name.contains(word) || words.split(' ').any(|part| part.starts_with(word)) {
                Some(1)
            } else {
                None
            }
        })
        .try_fold(3, |least, fit| fit.map(|fit| least.min(fit)))
}

/// The icons of a library that fit what is looked for, the best first. All of them, sorted by name, when that is
/// nothing.
#[must_use]
pub fn find(library: Library, looked: &str) -> Vec<Picture> {
    let looked = looked.trim().to_lowercase();
    let all: Vec<Picture> = match library {
        Library::Logos => LOGOS
            .iter()
            .filter_map(|line| read_logo(line).map(Picture::Logo))
            .collect(),
        Library::Symbols => SYMBOLS
            .iter()
            .filter_map(|line| read_symbol(line).map(Picture::Symbol))
            .collect(),
        Library::StarWalk => OWN.iter().map(Picture::Own).collect(),
        Library::Letters => Vec::new(),
    };
    if looked.is_empty() {
        return all;
    }
    let mut found: Vec<(u8, usize, Picture)> = all
        .into_iter()
        .filter_map(|icon| {
            let fit = match &icon {
                Picture::Logo(logo) => {
                    fits(&looked, logo.title, "").max(fits(&looked, logo.name, ""))
                }
                Picture::Symbol(symbol) => fits(&looked, symbol.name, symbol.words),
                Picture::Own(own) => fits(&looked, own.name, &own.words.join(" ")),
                Picture::Letters(_) => None,
            }?;
            Some((fit, icon.name().len(), icon))
        })
        .collect();
    // The order of the names stays among those that fit as well and are as long.
    found.sort_by_key(|(fit, long, _)| (std::cmp::Reverse(*fit), *long));
    found.into_iter().map(|(_, _, icon)| icon).collect()
}

/// The logos of what many people run, for a page that nothing was typed into yet.
const POPULAR: [&str; 61] = [
    "adguard",
    "appwrite",
    "audiobookshelf",
    "authentik",
    "baserow",
    "bitwarden",
    "bookstack",
    "caddy",
    "clickhouse",
    "directus",
    "discourse",
    "docker",
    "elasticsearch",
    "element",
    "emby",
    "esphome",
    "forgejo",
    "freshrss",
    "ghost",
    "gitea",
    "gitlab",
    "grafana",
    "homeassistant",
    "immich",
    "influxdb",
    "jellyfin",
    "jenkins",
    "joplin",
    "mariadb",
    "matomo",
    "matrix",
    "mattermost",
    "minio",
    "mongodb",
    "mysql",
    "n8n",
    "nextcloud",
    "nginx",
    "nodedotjs",
    "nodered",
    "ollama",
    "paperlessngx",
    "pihole",
    "plausibleanalytics",
    "plex",
    "postgresql",
    "prometheus",
    "python",
    "qbittorrent",
    "rabbitmq",
    "redis",
    "rocketdotchat",
    "sqlite",
    "strapi",
    "supabase",
    "syncthing",
    "traefikproxy",
    "uptimekuma",
    "vaultwarden",
    "wireguard",
    "wordpress",
];

/// The same for servers: systems, and who rents servers out.
const SYSTEMS: [&str; 18] = [
    "almalinux",
    "alpinelinux",
    "archlinux",
    "debian",
    "digitalocean",
    "freebsd",
    "hetzner",
    "linux",
    "nixos",
    "opensuse",
    "ovh",
    "proxmox",
    "raspberrypi",
    "redhat",
    "rockylinux",
    "truenas",
    "ubuntu",
    "vultr",
];

#[must_use]
pub fn popular(server: bool) -> Vec<Picture> {
    let names: &[&str] = if server { &SYSTEMS } else { &POPULAR };
    names
        .iter()
        .filter_map(|name| logo(name).map(Picture::Logo))
        .collect()
}

/// The most logos, icons of our own and symbols that are suggested for an app.
const MOST_SUGGESTED: [usize; 3] = [3, 4, 4];

/// What fits an app: the logos of its images, what its name stands for, and its letters.
#[must_use]
pub fn suggest_app(name: &str, images: &[(&str, &str)]) -> Vec<Picture> {
    let mut words: Vec<&str> = name
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|word| word.len() > 2)
        .collect();
    let first = own_for(name).or_else(|| {
        images
            .first()
            .and_then(|(_, path)| own_for(path.rsplit('/').next().unwrap_or(path)))
    });
    if let Some(first) = first {
        words.push(first.name);
        words.extend(&first.words);
    }
    let one = |word: &str| word.strip_suffix('s').unwrap_or(word).to_owned();
    let logos = images
        .iter()
        .filter_map(|(registry, path)| by_image(registry, path))
        .filter(|icon| matches!(icon, Picture::Logo(_)));
    let ours = first.into_iter().chain(OWN.iter().filter(|own| {
        words
            .iter()
            .any(|word| own.name == one(word) || own.words.contains(word))
    }));
    let symbols = words
        .iter()
        .filter_map(|word| symbol(word).or_else(|| symbol(&one(word))));
    let [a, b, c] = MOST_SUGGESTED;
    let mut list = Vec::new();
    few(&mut list, logos, a);
    few(&mut list, ours.map(Picture::Own), b);
    few(&mut list, symbols.map(Picture::Symbol), c);
    list.push(Picture::letters(name));
    list
}

/// What fits a server: the logo of its system, what a server can be, and its letters.
#[must_use]
pub fn suggest_server(name: &str, system: &str) -> Vec<Picture> {
    let mut list = Vec::new();
    few(&mut list, of_system(system), 1);
    let ours = ["server", "house", "cloud", "network", "globe"];
    few(
        &mut list,
        ours.iter().filter_map(|name| own(name)).map(Picture::Own),
        5,
    );
    let symbols = ["server", "hard-drive", "cpu", "house"];
    few(
        &mut list,
        symbols
            .iter()
            .filter_map(|name| symbol(name))
            .map(Picture::Symbol),
        4,
    );
    list.push(Picture::letters(name));
    list
}

/// Adds the first few that are not there yet.
fn few(list: &mut Vec<Picture>, more: impl IntoIterator<Item = Picture>, most: usize) {
    let full = list.len() + most;
    for icon in more {
        if list.len() < full && !list.contains(&icon) {
            list.push(icon);
        }
    }
}

/// `hard-drive` as people write it.
fn spoken(name: &str) -> String {
    const SHORT: [&str; 13] = [
        "api", "cctv", "cpu", "css", "dna", "gpu", "hd", "html", "id", "nfc", "qr", "tv", "usb",
    ];
    let words: Vec<String> = name
        .split('-')
        .map(|word| {
            if SHORT.contains(&word) {
                word.to_ascii_uppercase()
            } else {
                word.to_owned()
            }
        })
        .collect();
    let words = words.join(" ");
    let mut chars = words.chars();
    chars
        .next()
        .map(|first| first.to_uppercase().chain(chars).collect())
        .unwrap_or_default()
}

impl Picture {
    /// The letters of an app or a server.
    #[must_use]
    pub fn letters(name: &str) -> Picture {
        Picture::Letters(crate::page::letters(name))
    }

    #[must_use]
    pub const fn library(&self) -> Library {
        match self {
            Picture::Logo(_) => Library::Logos,
            Picture::Symbol(_) => Library::Symbols,
            Picture::Own(_) => Library::StarWalk,
            Picture::Letters(_) => Library::Letters,
        }
    }

    /// Its name in its library.
    #[must_use]
    pub fn name(&self) -> &str {
        match self {
            Picture::Logo(logo) => logo.name,
            Picture::Symbol(symbol) => symbol.name,
            Picture::Own(own) => own.name,
            Picture::Letters(letters) => letters,
        }
    }

    /// Its name for people.
    #[must_use]
    pub fn title(&self) -> String {
        match self {
            Picture::Logo(logo) => logo.title.to_owned(),
            Picture::Symbol(symbol) => spoken(symbol.name),
            Picture::Own(own) => spoken(own.name),
            Picture::Letters(letters) => format!("Letters {letters}"),
        }
    }

    /// The same with its library, since two of them can have a camera.
    #[must_use]
    pub fn full_title(&self) -> String {
        let title = self.title();
        match self {
            Picture::Logo(_) => format!("{title} logo"),
            Picture::Symbol(_) => format!("{title} symbol"),
            Picture::Own(_) => format!("{title}, StarWalk icon"),
            Picture::Letters(_) => title,
        }
    }

    pub(crate) fn draw(&self) -> Html {
        html! {
            @match self {
                // The colour is an attribute, so that the style of an app that is stopped can take it away.
                Picture::Logo(logo) => svg class="logo" viewBox="0 0 24 24" color=[Some(logo.colour).filter(|c| !c.is_empty())] {
                    path d=(unpack(logo.path)) {}
                },
                Picture::Symbol(symbol) => svg class="ic" viewBox="0 0 24 24" { path d=(unpack(symbol.path)) {} },
                Picture::Own(own) => svg class="own" viewBox="0 0 9 9" { path d=(own.path) {} },
                Picture::Letters(letters) => (letters),
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::{
        KNOWN, LOGOS, Library, OWN, POPULAR, Picture, SYMBOLS, SYSTEMS, chosen, find, logo, of_app,
        of_system, own, popular, suggest_app, suggest_server, symbol,
    };
    use crate::strokes::unpack;

    fn named(name: &str, image: &str) -> String {
        let image = (!image.is_empty()).then(|| image.split_once('/').unwrap());
        match of_app(name, image) {
            Picture::Logo(logo) => logo.name.to_owned(),
            Picture::Symbol(symbol) => format!("symbol {}", symbol.name),
            Picture::Own(own) => format!("our {}", own.name),
            Picture::Letters(letters) => letters,
        }
    }

    fn names(list: &[Picture]) -> Vec<String> {
        list.iter()
            .map(|icon| format!("{}:{}", icon.library().as_str(), icon.name()))
            .collect()
    }

    #[test]
    fn every_symbol_is_a_plain_path() {
        assert_eq!(SYMBOLS.len(), 2212);
        assert!(SYMBOLS.is_sorted_by(|a, b| a.split('\t').next() < b.split('\t').next()));
        for line in SYMBOLS.iter() {
            let name = line.split('\t').next().unwrap();
            let held = symbol(name).unwrap();
            let path = unpack(held.path);
            assert!(path.starts_with('M'), "{name}");
            assert!(
                path.bytes()
                    .all(|b| b"MmLlHhVvCcSsQqTtAaZz0123456789eE ,.+-".contains(&b)),
                "{name}"
            );
        }
        assert!(symbol("").is_none() && symbol("no-such-symbol").is_none());
    }

    #[test]
    fn a_choice_is_an_icon_that_is_there() {
        for library in Library::ALL {
            assert_eq!(Library::of(library.as_str()), Some(library));
        }
        assert_eq!(Library::of("image"), None);
        for (library, name) in [
            (Library::Logos, "immich"),
            (Library::Symbols, "hard-drive"),
            (Library::StarWalk, "camera"),
            (Library::Letters, "a1"),
        ] {
            let icon = chosen(library, name).unwrap();
            assert_eq!((icon.library(), icon.name()), (library, name));
        }
        for (library, name) in [
            (Library::Logos, "camera"),
            (Library::Symbols, "immich"),
            (Library::StarWalk, ""),
            (Library::Letters, ""),
            (Library::Letters, "abc"),
            (Library::Letters, "<b"),
            (Library::Letters, "é"),
        ] {
            assert_eq!(chosen(library, name), None, "{name}");
        }
        assert_eq!(chosen(Library::Symbols, "cpu").unwrap().title(), "CPU");
        assert_eq!(
            chosen(Library::Symbols, "hard-drive").unwrap().title(),
            "Hard drive"
        );
    }

    #[test]
    fn a_search_gives_the_best_first() {
        let first = |library, text| names(&find(library, text)).into_iter().next();
        for (library, text, icon) in [
            (Library::Logos, "Home Assistant", "logos:homeassistant"),
            (Library::Logos, "homeassistant", "logos:homeassistant"),
            (Library::Logos, "node.js", "logos:nodedotjs"),
            (Library::Logos, " GIT ", "logos:git"),
            (Library::Symbols, "camera", "symbols:camera"),
            (Library::Symbols, "hard drive", "symbols:hard-drive"),
            (Library::StarWalk, "camera", "starwalk:camera"),
        ] {
            assert_eq!(first(library, text).as_deref(), Some(icon), "{text}");
        }
        // By what it stands for, too.
        assert!(names(&find(Library::Symbols, "photo")).contains(&"symbols:camera".to_owned()));
        assert!(find(Library::Symbols, "camera zzz").is_empty());
        assert_eq!(find(Library::Logos, "").len(), LOGOS.len());
        assert!(find(Library::Letters, "a").is_empty());
    }

    #[test]
    fn what_is_suggested_fits() {
        let photos = names(&suggest_app(
            "photos",
            &[
                ("ghcr.io", "immich-app/immich-server"),
                ("docker.io", "library/postgres"),
            ],
        ));
        assert_eq!(
            photos[..3],
            ["logos:immich", "logos:postgresql", "starwalk:camera"]
        );
        assert_eq!(photos.last().unwrap(), "letters:Ph");
        assert!(photos.contains(&"symbols:camera".to_owned()), "{photos:?}");
        let web = names(&suggest_server("web-1", "Debian GNU/Linux 13 (trixie)"));
        assert_eq!(web[..2], ["logos:debian", "starwalk:server"]);
        assert_eq!(names(&suggest_app("x", &[])), ["letters:X"]);
        assert_eq!(popular(false).len(), POPULAR.len());
        assert_eq!(popular(true).len(), SYSTEMS.len());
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
