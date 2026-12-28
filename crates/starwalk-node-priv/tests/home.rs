#![cfg(test)]
//! The address in the home network, read from the kernel's tables as a server prints them, and the start of an app
//! whose page opens there (contracts C2 3 and C9 9.4).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::fmt::Write as _;
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use starwalk_node_priv::health::listeners_at;
use starwalk_node_priv::home::{Firewall, Server, address, publish, settled, words};
use sw_text::Subnet;

const HEAD: &str =
    "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n";

/// A number as the kernel of this machine writes the bytes of an address.
fn hex(address: &str) -> String {
    let address: Ipv4Addr = address.parse().unwrap();
    format!("{:08X}", u32::from_ne_bytes(address.octets()))
}

/// One line for each route: the card, the network, the gateway, the metric and the mask.
fn routes(all: &[(&str, &str, &str, u32, &str)]) -> String {
    let mut text = HEAD.to_owned();
    for (card, network, gateway, metric, mask) in all {
        let flags = if *gateway == "0.0.0.0" { 1 } else { 3 };
        let _ = writeln!(
            text,
            "{card}\t{}\t{}\t{flags:04X}\t0\t0\t{metric}\t{}\t0\t0\t0   ",
            hex(network),
            hex(gateway),
            hex(mask)
        );
    }
    text
}

/// The part of `fib_trie` that tells of these addresses. The kernel prints all of it twice.
fn trie(own: &[&str]) -> String {
    let mut text = String::new();
    for table in ["Main", "Local"] {
        let _ = writeln!(
            text,
            "{table}:\n  +-- 0.0.0.0/0 3 0 5\n     |-- 0.0.0.0\n        /0 universe UNICAST"
        );
        for address in own {
            let _ = writeln!(
                text,
                "           |-- {address}\n              /32 host LOCAL"
            );
        }
        text.push_str("        |-- 192.168.1.255\n           /32 link BROADCAST\n");
    }
    text
}

fn subnet(address: &str, bits: u8) -> Subnet {
    Subnet {
        address: address.parse().unwrap(),
        bits,
    }
}

const ANY: &str = "0.0.0.0";
const OF_24: &str = "255.255.255.0";

/// As Debian 13 printed it on a test machine.
#[test]
fn the_address_of_a_server_is_found() {
    if cfg!(target_endian = "big") {
        return;
    }
    let route = format!(
        "{HEAD}eth0\t00000000\t0205A8C0\t0003\t0\t0\t200\t00000000\t0\t0\t0          \n\
         eth0\t0005A8C0\t00000000\t0001\t0\t0\t200\t00FFFFFF\t0\t0\t0          \n\
         eth0\t0205A8C0\t00000000\t0005\t0\t0\t200\tFFFFFFFF\t0\t0\t0          \n"
    );
    let trie = "Main:
  +-- 0.0.0.0/0 3 0 5
     |-- 0.0.0.0
        /0 universe UNICAST
     +-- 127.0.0.0/8 2 0 2
        +-- 127.0.0.0/31 1 0 0
           |-- 127.0.0.0
              /8 host LOCAL
           |-- 127.0.0.1
              /32 host LOCAL
        |-- 127.255.255.255
           /32 link BROADCAST
     +-- 192.168.5.0/24 2 0 2
        +-- 192.168.5.0/28 2 1 2
           +-- 192.168.5.0/30 2 0 2
              |-- 192.168.5.0
                 /24 link UNICAST
              |-- 192.168.5.2
                 /32 link UNICAST
           |-- 192.168.5.15
              /32 host LOCAL
        |-- 192.168.5.255
           /32 link BROADCAST
";
    let found = address(&route, trie, None);
    assert_eq!(found, Some(subnet("192.168.5.15", 24)));
}

/// The card that leads to the internet, or the one of the rules, and never a public address.
#[test]
fn only_a_private_address_opens_a_page() {
    let home = [
        ("wlan0", ANY, "192.168.1.1", 600, ANY),
        ("eth0", ANY, "10.0.0.1", 100, ANY),
        ("docker0", "172.17.0.0", ANY, 0, "255.255.0.0"),
        ("eth0", "10.0.0.0", ANY, 100, OF_24),
        ("wlan0", "192.168.1.0", ANY, 600, OF_24),
    ];
    let own = trie(&["10.0.0.7", "127.0.0.1", "172.17.0.1", "192.168.1.20"]);
    let table = routes(&home);
    assert_eq!(address(&table, &own, None), Some(subnet("10.0.0.7", 24)));
    let wlan = Some(subnet("192.168.1.20", 24));
    assert_eq!(address(&table, &own, Some("wlan0")), wlan);
    assert_eq!(address(&table, &own, Some("eth9")), None);
    // The network is there and the address is not, or nothing leads anywhere.
    assert_eq!(address(&table, &trie(&["192.168.1.20"]), None), None);
    assert_eq!(address(&routes(&home[2..]), &own, None), None);
    assert_eq!(address("", "", None), None);
    assert_eq!(address(&table, "", None), None);
    assert_eq!(address("a\nb c\n\n", "|-- x\n/32 host LOCAL", None), None);

    let with = |network, mask, own: &str| {
        let out = ("eth0", ANY, "203.0.113.1", 0, ANY);
        let table = routes(&[out, ("eth0", network, ANY, 0, mask)]);
        address(&table, &trie(&[own]), None)
    };
    assert_eq!(with("203.0.113.0", OF_24, "203.0.113.7"), None);
    let wide = Some(subnet("10.9.8.7", 8));
    assert_eq!(with("10.0.0.0", "255.0.0.0", "10.9.8.7"), wide);
    // A network that goes on past the private ones would let strangers in.
    assert_eq!(with("10.0.0.0", "254.0.0.0", "10.9.8.7"), None);
    assert_eq!(with("192.0.0.0", "255.0.0.0", "192.168.1.20"), None);
    assert_eq!(with("172.16.0.0", "255.224.0.0", "172.16.0.1"), None);
    assert_eq!(with("10.0.0.0", "255.0.255.0", "10.9.0.7"), None);
    assert_eq!(with("10.0.0.7", "255.255.255.255", "10.0.0.7"), None);
    // A card with a public address and a private one opens at the private one.
    let both = routes(&[
        ("eth0", ANY, "203.0.113.1", 0, ANY),
        ("eth0", "203.0.113.0", ANY, 0, OF_24),
        ("eth0", "10.0.0.0", ANY, 0, OF_24),
    ]);
    let own = trie(&["10.0.0.7", "203.0.113.7"]);
    assert_eq!(address(&both, &own, None), Some(subnet("10.0.0.7", 24)));
}

/// What a start waits for: the card of the rules, or the way out.
#[test]
fn a_start_waits_for_the_card_of_the_rules() {
    let out = ("eth0", ANY, "10.0.0.1", 0, ANY);
    let near = ("eth1", "192.168.1.0", ANY, 0, OF_24);
    assert!(settled(&routes(&[out]), None) && !settled(&routes(&[near]), None));
    assert!(!settled(&routes(&[out]), Some("eth1")));
    assert!(settled(&routes(&[out, near]), Some("eth1")));
    assert!(!settled("", None) && !settled("", Some("eth1")));
}

/// What a server says, one look after the other, and what happens to somebody who tries to listen.
#[derive(Default)]
struct Told {
    looks: RefCell<VecDeque<(Option<Subnet>, bool)>>,
    listens: RefCell<VecDeque<io::ErrorKind>>,
    up: Cell<u64>,
    waited: Cell<u64>,
    at: RefCell<Vec<SocketAddrV4>>,
}

impl Server for Told {
    fn look(&self) -> (Option<Subnet>, bool) {
        self.looks.borrow_mut().pop_front().unwrap_or((None, false))
    }

    fn up(&self) -> Duration {
        Duration::from_secs(self.up.get())
    }

    fn listen(&self, at: SocketAddrV4) -> io::Result<()> {
        self.at.borrow_mut().push(at);
        let error = self.listens.borrow_mut().pop_front();
        error.map_or(Ok(()), |kind| Err(kind.into()))
    }

    fn wait(&self, time: Duration) {
        self.up.set(self.up.get() + time.as_secs());
        self.waited.set(self.waited.get() + time.as_secs());
    }
}

fn told(up: u64, looks: &[(Option<Subnet>, bool)], listens: &[io::ErrorKind]) -> Told {
    Told {
        looks: RefCell::new(looks.iter().copied().collect()),
        listens: RefCell::new(listens.iter().copied().collect()),
        up: Cell::new(up),
        ..Told::default()
    }
}

/// The address is the one of this start. After a start of the server it is waited for, and never for long.
#[test]
fn the_address_is_read_at_each_start() {
    let home = Some(subnet("192.168.1.20", 24));
    let word = |address: &str| Ok(format!("--publish={address}:20003:80"));
    let first = told(5000, &[(home, true)], &[]);
    assert_eq!(publish(&first, 20_003, 80), word("192.168.1.20"));
    let other = told(5000, &[(Some(subnet("10.0.0.7", 8)), true)], &[]);
    assert_eq!(publish(&other, 20_003, 80), word("10.0.0.7"));
    assert_eq!(first.waited.get() + other.waited.get(), 0);

    let late = told(10, &[(None, false), (None, false), (home, true)], &[]);
    assert_eq!(publish(&late, 20_003, 80), word("192.168.1.20"));
    assert_eq!(late.waited.get(), 2);
    // It has a way out, and that is a public address: no other one will come.
    let public = told(10, &[(None, true)], &[]);
    assert!(publish(&public, 20_003, 80).is_err());
    assert_eq!((public.waited.get(), public.at.borrow().len()), (0, 0));
    // Nothing ever comes, and later no start waits at all.
    for (up, waits) in [(10, 80), (90, 0), (5000, 0)] {
        let none = told(up, &[], &[]);
        assert!(publish(&none, 20_003, 80).is_err());
        assert_eq!(none.waited.get(), waits);
    }
}

/// Podman would not start the app. So somebody who holds the port costs the page at home, and not the app.
#[test]
fn a_port_that_is_taken_does_not_keep_the_app_from_starting() {
    use io::ErrorKind::{AddrInUse, AddrNotAvailable};
    let look = [(Some(subnet("192.168.1.20", 24)), true)];
    let ending = told(5000, &look, &[AddrInUse, AddrInUse]);
    assert!(publish(&ending, 20_003, 80).is_ok());
    assert_eq!(ending.waited.get(), 2);
    assert_eq!(ending.at.borrow()[0].to_string(), "192.168.1.20:20003");
    let taken = told(5000, &look, &[AddrInUse; 9]);
    assert!(publish(&taken, 20_003, 80).unwrap_err().contains("20003"));
    assert_eq!(taken.waited.get(), 4);
    // It went away in this moment.
    let gone = told(5000, &look, &[AddrNotAvailable]);
    assert!(publish(&gone, 20_003, 80).is_err());
    assert_eq!(gone.waited.get(), 0);
}

#[test]
fn podman_gets_one_word_more_or_none() {
    let given = ["run", "--name=web", "image"];
    assert_eq!(words(&given, None), given);
    let with = words(&given, Some("--publish=x".to_owned()));
    assert_eq!(with, ["run", "--publish=x", "--name=web", "image"]);
}

/// The command is for this port and for this network, and for nobody else.
#[test]
fn the_command_for_a_firewall_opens_one_port_for_one_network() {
    let home = subnet("192.168.1.20", 24);
    assert_eq!(
        Firewall::Ufw.command(home, 20_003),
        "sudo ufw allow proto tcp from 192.168.1.0/24 to any port 20003"
    );
    let firewalld = Firewall::Firewalld.command(home, 20_003);
    assert!(
        firewalld.contains("source address=192.168.1.0/24 port port=20003 protocol=tcp accept")
    );
}

#[test]
fn who_listens_at_an_address() {
    let line = |address: &str, port: u16, state: &str, uid: u32| {
        format!(
            "   0: {}:{port:04X} 00000000:0000 {state} 00000000:00000000 00:00000000 00000000 {uid:>5}        0 1 1\n",
            hex(address)
        )
    };
    let table = format!(
        "  sl  local_address\n{}{}{}{}",
        line("127.0.0.1", 20_003, "0A", 981),
        line("192.168.1.20", 20_003, "0A", 982),
        line("192.168.1.20", 20_004, "01", 982),
        line("0.0.0.0", 20_005, "0A", 0),
    );
    let home = Ipv4Addr::new(192, 168, 1, 20);
    assert_eq!(listeners_at(&table, home, 20_003), [982]);
    assert!(listeners_at(&table, home, 20_004).is_empty());
    assert!(listeners_at(&table, home, 20_005).is_empty());
}
