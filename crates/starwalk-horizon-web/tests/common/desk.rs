//! What a person has on their own computer: a key that OpenSSH made, and their access package from the real issuer.

use std::path::{Path, PathBuf};
use std::process::Command;

use sw_docs::{Icall, Op};
use sw_store::{Role, State};
use sw_text::PublicKey;

use super::{World, now, sha256};

pub(crate) fn ssh_keygen() -> PathBuf {
    [
        "/usr/bin/ssh-keygen",
        "/opt/homebrew/opt/openssh/bin/ssh-keygen",
        "/usr/local/bin/ssh-keygen",
    ]
    .map(PathBuf::from)
    .into_iter()
    .find(|p| p.is_file())
    .expect("an ssh-keygen")
}

/// A software key made by OpenSSH: its file, and its public key without the comment.
pub(crate) fn make_key(dir: &Path) -> (String, PublicKey) {
    let file = dir.join("id_ed25519");
    let made = Command::new(ssh_keygen())
        .args(["-q", "-t", "ed25519", "-N", "", "-C", "", "-f"])
        .arg(&file)
        .status()
        .unwrap();
    assert!(made.success());
    let line = std::fs::read_to_string(file.with_extension("pub")).unwrap();
    let mut words = line.split_ascii_whitespace();
    let key = PublicKey::parse(&format!(
        "{} {}",
        words.next().unwrap(),
        words.next().unwrap()
    ))
    .unwrap();
    (file.to_str().unwrap().to_owned(), key)
}

/// A person's package and its passphrase, from the real issuer, and the person recorded with a role.
pub(crate) fn package_for(world: &World, name: &str, role: Role) -> (Vec<u8>, String) {
    let reply = world.root(
        starwalk_horizon_issuer::Door::Root,
        starwalk_horizon_issuer::Who::Root,
        Op::IssuePerson,
        &Icall {
            name: Some(name.to_owned()),
            ..Icall::default()
        },
    );
    let passphrase = reply
        .call
        .passphrase
        .as_ref()
        .unwrap()
        .expose_str()
        .unwrap()
        .to_owned();
    let opened = sw_pkcs12::read(&reply.parts[0], &passphrase).unwrap();
    let mut people = world.people();
    people.add(name, role, State::Active, now()).unwrap();
    people
        .record(
            reply.call.serial.as_ref().unwrap(),
            &sha256(&opened.leaf_cert),
            name,
            None,
            now(),
        )
        .unwrap();
    (reply.parts[0].clone(), passphrase)
}
