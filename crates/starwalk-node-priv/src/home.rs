//! The server's address in the home network, and the pages that open there (contracts C2 3 and C9 9.4).
//!
//! It is read from the kernel's own tables at each start of an app and by the monitor, and written down nowhere: a home
//! router gives a server another address when it likes. Podman does not start a container with an address that is gone,
//! so [`publish`] looks first, and an app without such an address runs on `127.0.0.1` only.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Read};
use std::net::{Ipv4Addr, SocketAddrV4, TcpListener};
use std::path::Path;
use std::time::Duration;

use sw_text::Subnet;

use crate::health;

/// The tables of the server's own network, also for a program that has none itself.
pub const TABLES: &str = "/proc/1/net";

/// What the unit of an app that opens at home starts with (C9 9.4). [`publish`] looks for the address, and the same
/// process becomes Podman.
pub const OPEN: &str = "/usr/lib/starwalk-node/starwalk-node-priv open";

/// The most that is read of one table.
const TABLE_MAX: u64 = 4 << 20;

/// After a start of the server its address comes late. An app waits for it until the server has been up this long.
const COMES: Duration = Duration::from_secs(90);

/// Between two looks for it.
const BETWEEN: Duration = Duration::from_secs(1);

/// How often a port is tried that somebody still holds: the version before may be ending.
const TRIES: u32 = 5;

/// One line of `/proc/net/route`.
struct Route<'a> {
    card: &'a str,
    network: u32,
    gateway: bool,
    metric: u32,
    mask: u32,
}

/// The kernel writes the bytes of an address as one number of this machine.
fn number(hex: &str) -> Option<u32> {
    let raw = u32::from_str_radix(hex, 16).ok()?;
    Some(u32::from_be_bytes(raw.to_ne_bytes()))
}

fn routes(table: &str) -> Vec<Route<'_>> {
    const UP: u32 = 1;
    const GATEWAY: u32 = 2;
    const REJECT: u32 = 0x200;
    let route = |line| {
        let mut words = str::split_ascii_whitespace(line);
        let card = words.next()?;
        let network = number(words.next()?)?;
        let flags = u32::from_str_radix(words.nth(1)?, 16).ok()?;
        let metric = words.nth(2)?.parse().ok()?;
        let mask = number(words.next()?)?;
        (flags & UP != 0 && flags & REJECT == 0).then_some(Route {
            card,
            network,
            gateway: flags & GATEWAY != 0,
            metric,
            mask,
        })
    };
    table.lines().skip(1).filter_map(route).collect()
}

/// The card that leads to the internet: that of the default route, and of several the one that Linux takes.
fn way_out<'a>(routes: &[Route<'a>]) -> Option<&'a str> {
    let out = routes.iter().filter(|r| r.network == 0 && r.mask == 0);
    out.min_by_key(|r| r.metric).map(|r| r.card)
}

/// Whether the server has its network: the card of the rules is up, or else there is a way out. Without the address at
/// home it will have none then, and nobody waits for it.
#[must_use]
pub fn settled(route: &str, card: Option<&str>) -> bool {
    let routes = routes(route);
    card.map_or_else(
        || way_out(&routes).is_some(),
        |card| routes.iter().any(|r| r.card == card),
    )
}

/// The addresses that are the server's own, from `/proc/net/fib_trie`.
fn own_addresses(table: &str) -> Vec<Ipv4Addr> {
    let mut last = None;
    let mut own = Vec::new();
    for line in table.lines().map(str::trim) {
        if let Some(address) = line.strip_prefix("|-- ") {
            last = address.parse().ok();
        } else if line == "/32 host LOCAL"
            && let Some(address) = last
            && !own.contains(&address)
        {
            own.push(address);
        }
    }
    own
}

/// The server's private address on `card`, or else on the card that leads to the internet, with the size of its network
/// (C9 9.4). `None` for a public one, and for a network that is not private from end to end.
#[must_use]
pub fn address(route: &str, trie: &str, card: Option<&str>) -> Option<Subnet> {
    let routes = routes(route);
    let card = card.or_else(|| way_out(&routes))?;
    let own = own_addresses(trie);
    routes
        .iter()
        .filter(|r| r.card == card && !r.gateway)
        .find_map(|r| {
            let bits = r.mask.leading_ones();
            // One address alone is no network, and one with holes in its mask is none that anybody has.
            if bits > 31 || bits != r.mask.count_ones() {
                return None;
            }
            let ends = [r.network, r.network | !r.mask].map(Ipv4Addr::from);
            if !ends.iter().all(Ipv4Addr::is_private) {
                return None;
            }
            let inside = |one: &&Ipv4Addr| u32::from(**one) & r.mask == r.network;
            Some(Subnet {
                address: *own.iter().find(inside)?,
                bits: u8::try_from(bits).ok()?,
            })
        })
}

/// The network of an address: `nft` wants its first address, and its size.
#[must_use]
pub(crate) fn network(home: Subnet) -> Subnet {
    let mask = u32::MAX
        .checked_shl(32 - u32::from(home.bits.min(32)))
        .unwrap_or(0);
    Subnet {
        address: Ipv4Addr::from(u32::from(home.address) & mask),
        ..home
    }
}

fn table(folder: &Path, name: &str) -> io::Result<String> {
    let mut text = String::new();
    let file = File::open(folder.join(name))?;
    file.take(TABLE_MAX).read_to_string(&mut text)?;
    Ok(text)
}

/// The same, from the tables in this folder. Nobody can read them: there is no such address, and every page stays
/// closed.
pub(crate) fn find(tables: &Path, card: Option<&str>) -> Option<Subnet> {
    let route = table(tables, "route").ok()?;
    let trie = table(tables, "fib_trie").ok()?;
    address(&route, &trie, card)
}

/// Where the pages open right now: those of `opened`, the ports with the numbers of their users, on which a program of
/// that user listens at this address.
pub(crate) fn open_now(
    tables: &Path,
    home: Subnet,
    opened: &BTreeMap<u16, u32>,
) -> BTreeMap<u16, SocketAddrV4> {
    let listening = table(tables, "tcp").unwrap_or_default();
    let listens = |(port, uid): (&u16, &u32)| {
        let users = health::listeners_at(&listening, home.address, *port);
        users
            .contains(uid)
            .then(|| (*port, SocketAddrV4::new(home.address, *port)))
    };
    opened.iter().filter_map(listens).collect()
}

/// A firewall that people run on the server beside ours. A rule of ours opens nothing that it closes (C9 9.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Firewall {
    /// `ufw`.
    Ufw,
    /// `firewalld`.
    Firewalld,
}

impl Firewall {
    /// The one that is on, by its settings in `etc`, or by its group of programs in `groups`.
    pub(crate) fn find(etc: &Path, groups: &Path) -> Option<Firewall> {
        let ufw = std::fs::read_to_string(etc.join("ufw/ufw.conf")).unwrap_or_default();
        if ufw.lines().any(|line| line.trim() == "ENABLED=yes") {
            return Some(Firewall::Ufw);
        }
        let firewalld = groups.join("system.slice/firewalld.service");
        firewalld.exists().then_some(Firewall::Firewalld)
    }

    /// The one command that opens this port for this network.
    #[must_use]
    pub fn command(self, home: Subnet, port: u16) -> String {
        let near = network(home);
        match self {
            Firewall::Ufw => format!("sudo ufw allow proto tcp from {near} to any port {port}"),
            Firewall::Firewalld => format!(
                "sudo sh -c 'firewall-cmd --permanent --add-rich-rule=\"rule family=ipv4 source address={near} \
                 port port={port} protocol=tcp accept\" && firewall-cmd --reload'"
            ),
        }
    }
}

/// What [`publish`] sees of the server.
pub trait Server {
    /// The address, and whether the network is [`settled`]: then nothing more is waited for.
    fn look(&self) -> (Option<Subnet>, bool);
    /// How long the server is up.
    fn up(&self) -> Duration;
    /// Tries to listen there.
    ///
    /// # Errors
    /// Why nobody can.
    fn listen(&self, at: SocketAddrV4) -> io::Result<()>;
    /// Waits.
    fn wait(&self, time: Duration);
}

/// The server that this runs on, as the user of an app sees it.
#[derive(Debug)]
pub struct Here<'a> {
    /// The card of the server's rules, if they name one.
    pub card: Option<&'a str>,
}

impl Server for Here<'_> {
    fn look(&self) -> (Option<Subnet>, bool) {
        let tables = Path::new("/proc/net");
        let route = table(tables, "route").unwrap_or_default();
        (find(tables, self.card), settled(&route, self.card))
    }

    fn up(&self) -> Duration {
        let text = std::fs::read_to_string("/proc/uptime").unwrap_or_default();
        let whole = text.split('.').next().and_then(|s| s.parse().ok());
        // Nobody can say it: then nothing is waited for.
        whole.map_or(Duration::MAX, Duration::from_secs)
    }

    fn listen(&self, at: SocketAddrV4) -> io::Result<()> {
        TcpListener::bind(at).map(drop)
    }

    fn wait(&self, time: Duration) {
        std::thread::sleep(time);
    }
}

/// Where the page opens at this start of its app: the word for Podman, or why it opens on the server only.
///
/// # Errors
/// There is no address at home, or somebody else holds the port there. The app starts all the same.
pub fn publish(server: &dyn Server, port: u16, inner: u16) -> Result<String, String> {
    let home = loop {
        let (home, settled) = server.look();
        if home.is_some() || settled || server.up() >= COMES {
            break home;
        }
        server.wait(BETWEEN);
    };
    let home = home.ok_or("this server has no address in a home network")?;
    let at = SocketAddrV4::new(home.address, port);
    let mut tries = 1;
    while let Err(error) = server.listen(at) {
        if tries == TRIES || error.kind() != io::ErrorKind::AddrInUse {
            return Err(format!("nobody can listen at {at}: {error}"));
        }
        tries += 1;
        server.wait(BETWEEN);
    }
    Ok(format!("--publish={at}:{inner}"))
}

/// What Podman is started with: the words of the unit, with the one of [`publish`] after `run`.
#[must_use]
pub fn words(given: &[&str], publish: Option<String>) -> Vec<String> {
    let mut words: Vec<String> = given.iter().map(|word| (*word).to_owned()).collect();
    if let Some(publish) = publish {
        words.insert(words.len().min(1), publish);
    }
    words
}
