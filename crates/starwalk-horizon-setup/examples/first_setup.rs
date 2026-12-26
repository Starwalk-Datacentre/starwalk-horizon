//! The first setup on a made up machine, to try its pages: `cargo run -p starwalk-horizon-setup --example first_setup`.
//!
//! The setup program and the issuer are the real ones, in a temporary folder that goes when the program ends. The
//! machine is played by this program: its checks, and the start of Horizon, which takes three seconds here. Nothing
//! listens at the address that is chosen, so the first sign-in is reported twelve seconds later by itself.
//!
//! Options: `--port N`, by default 8788. `--lacking` is a machine without Podman.
#![allow(clippy::unwrap_used)]

#[path = "../tests/common/mod.rs"]
mod common;

use std::thread;
use std::time::Duration;

use common::Host;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let port = args
        .iter()
        .position(|a| a == "--port")
        .and_then(|at| args.get(at + 1))
        .map_or(8788, |p| p.parse().unwrap());
    let host = Host::new("made-up");
    if args.iter().any(|a| a == "--lacking") {
        let mut lacks = host.machine.lacks.lock().unwrap();
        lacks.push("Podman 4.9 or newer: the package podman".to_owned());
        lacks.push("newuidmap: the package uidmap".to_owned());
    }
    let (handle, code) = host.setup(port);
    println!("Setup of a made up Horizon: http://localhost:{port}/setup?code={code}");
    println!("End it with Ctrl C.");
    let bootstrap = host.layout.bootstrap();
    while !handle.ended() {
        if bootstrap.join("golive").exists() {
            thread::sleep(Duration::from_secs(3));
            host.machine.go_live(&host.layout);
            let signed = bootstrap.join("first-signin");
            let again = bootstrap.join("golive");
            thread::spawn(move || {
                thread::sleep(Duration::from_secs(12));
                // An answer that was changed since starts all of it again.
                if !again.exists() {
                    let _ = std::fs::write(signed, b"");
                }
            });
        }
        thread::sleep(Duration::from_millis(100));
    }
    println!("Setup ended: {:?}.", handle.wait());
}
