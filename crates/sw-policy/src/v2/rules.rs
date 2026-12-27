//! What `swn rules` changes in a policy (contracts C3 3.4 and C10 4.6). The command and the helper both use this: the
//! command to say what a change does before it is made, and the helper to make it.

use sw_docs::policy::Star;
use sw_docs::v2::policy::{Access, Click, Environment, Policy, Set};
use sw_text::{Scalar, Type};

use crate::Code;

/// The two accesses that give away the server. Each needs root's switch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Switch {
    /// The server's own Docker.
    ServerDocker,
    /// The server's own network.
    ServerNetwork,
}

impl Switch {
    /// The access that needs this switch.
    #[must_use]
    pub const fn access(self) -> Access {
        match self {
            Switch::ServerDocker => Access::ServerDocker,
            Switch::ServerNetwork => Access::ServerNetwork,
        }
    }
}

/// One click or one access.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Allowed {
    /// What a click may do.
    Click(Click),
    /// What a person may allow.
    Access(Access),
}

/// A change of the rules, as the words after `swn rules` say it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Change {
    /// `set <environment> <set>`.
    Set(String, Set),
    /// `allow <environment> <word>`.
    Allow(String, Allowed),
    /// `deny <environment> <word>`.
    Deny(String, Allowed),
    /// `lend <environment> <folder>`.
    Lend(String, String),
    /// `registry <name>`.
    Registry(String),
    /// `log <MB>`.
    Log(u32),
    /// `docker <environment>` or `none`.
    Docker(Option<String>),
    /// `server-docker on` and the like.
    Switch(Switch, bool),
}

/// Why a change is not made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum No {
    /// The policy has no such environment.
    NoEnvironment,
    /// `strict` wants two people who may deploy.
    TooFewPeople,
    /// It is so already.
    Nothing,
    /// A rule of C3 would be broken, in fixed words.
    Breaks(&'static str),
}

impl No {
    /// The code that the helper answers with.
    #[must_use]
    pub const fn code(self) -> Code {
        match self {
            No::NoEnvironment | No::Breaks(_) => Code::BadFormat,
            No::TooFewPeople => Code::NotEnoughSigners,
            No::Nothing => Code::NothingToDo,
        }
    }
}

/// How many different people the set `strict` asks for.
const STRICT_PEOPLE: usize = 2;

impl Change {
    /// Reads the words after `swn rules`, one space between them. `None` for words that C10 4.6 does not have.
    #[must_use]
    pub fn parse(words: &str) -> Option<Change> {
        let words: Vec<&str> = words.split(' ').collect();
        let name = |word: &str| Type::NAME.check(word).ok().map(|()| word.to_owned());
        Some(match words.as_slice() {
            ["set", environment, set] => Change::Set(name(environment)?, set_of(set)?),
            ["allow", environment, word] => Change::Allow(name(environment)?, allowed(word)?),
            ["deny", environment, word] => Change::Deny(name(environment)?, allowed(word)?),
            ["lend", environment, folder] => {
                Scalar::Folder.parse(folder).ok()?;
                Change::Lend(name(environment)?, (*folder).to_owned())
            }
            ["registry", registry] => {
                Scalar::Registry.parse(registry).ok()?;
                Change::Registry((*registry).to_owned())
            }
            ["log", megabytes] => {
                Type::UINT.check(megabytes).ok()?;
                Change::Log(megabytes.parse().ok()?)
            }
            ["docker", "none"] => Change::Docker(None),
            ["docker", environment] => Change::Docker(Some(name(environment)?)),
            ["server-docker", word] => Change::Switch(Switch::ServerDocker, on(word)?),
            ["server-network", word] => Change::Switch(Switch::ServerNetwork, on(word)?),
            _ => return None,
        })
    }

    /// The policy with this change, and its version one higher.
    ///
    /// # Errors
    /// The change cannot be made, or changes nothing.
    pub fn apply(&self, policy: &Policy) -> Result<Policy, No> {
        let mut new = policy.clone();
        match self {
            Change::Set(name, set) => {
                if *set == Set::Strict && who_may_deploy(policy) < STRICT_PEOPLE {
                    return Err(No::TooFewPeople);
                }
                let environment = find(&mut new, name)?;
                let verify_required = environment.verify_required;
                *environment = Environment {
                    verify_required,
                    ..Environment::new(name, *set)
                };
            }
            Change::Allow(name, Allowed::Click(click)) => {
                put(&mut find(&mut new, name)?.clicks, *click);
            }
            Change::Allow(name, Allowed::Access(access)) => {
                put(&mut find(&mut new, name)?.accesses, *access);
            }
            Change::Deny(name, Allowed::Click(click)) => {
                find(&mut new, name)?.clicks.retain(|c| c != click);
            }
            Change::Deny(name, Allowed::Access(access)) => {
                find(&mut new, name)?.accesses.retain(|a| a != access);
            }
            Change::Lend(name, folder) => {
                let lend = &mut find(&mut new, name)?.lend;
                if !lend.iter().any(|lent| is_in(folder, lent)) {
                    lend.push(folder.clone());
                    lend.sort();
                }
            }
            Change::Registry(registry) => {
                if !new.registries.contains(registry) {
                    new.registries.push(registry.clone());
                    new.registries.sort();
                }
            }
            Change::Log(megabytes) => new.log_mb = Some(*megabytes),
            Change::Docker(environment) => {
                if let Some(name) = environment {
                    find(&mut new, name)?;
                }
                new.docker.clone_from(environment);
            }
            Change::Switch(switch, on) => {
                match switch {
                    Switch::ServerDocker => new.power_server_docker = *on,
                    Switch::ServerNetwork => new.power_server_network = *on,
                }
                // Without the switch no environment may have the access, so it goes with it.
                if !on {
                    for environment in &mut new.environments {
                        environment.accesses.retain(|a| *a != switch.access());
                    }
                }
            }
        }
        if new == *policy {
            return Err(No::Nothing);
        }
        new.policy_version = policy
            .policy_version
            .checked_add(1)
            .ok_or(No::Breaks("policy_version cannot go higher"))?;
        match new.broken_rule() {
            Some(rule) => Err(No::Breaks(rule)),
            // The format has limits of its own, such as the length of a list.
            None if new.to_bytes().is_err() => Err(No::Breaks("a list has more than 64 words")),
            None => Ok(new),
        }
    }
}

fn set_of(word: &str) -> Option<Set> {
    Some(match word {
        "normal" => Set::Normal,
        "careful" => Set::Careful,
        "strict" => Set::Strict,
        _ => return None,
    })
}

fn allowed(word: &str) -> Option<Allowed> {
    Click::from_word(word)
        .map(Allowed::Click)
        .or_else(|| Access::from_word(word).map(Allowed::Access))
}

fn on(word: &str) -> Option<bool> {
    match word {
        "on" => Some(true),
        "off" => Some(false),
        _ => None,
    }
}

fn find<'a>(policy: &'a mut Policy, name: &str) -> Result<&'a mut Environment, No> {
    let mut environments = policy.environments.iter_mut();
    environments
        .find(|environment| environment.name == name)
        .ok_or(No::NoEnvironment)
}

/// Puts a word into a set, in the order of its format.
fn put<W: Ord>(set: &mut Vec<W>, word: W) {
    if !set.contains(&word) {
        set.push(word);
        set.sort_unstable();
    }
}

/// A folder is this one or inside it.
pub(super) fn is_in(folder: &str, lent: &str) -> bool {
    folder
        .strip_prefix(lent)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// How many people have a key and may allow a deploy.
fn who_may_deploy(policy: &Policy) -> usize {
    let deploys = |actions: &Star| actions.contains("deploy");
    let people = policy.signers.iter();
    people
        .filter(|signer| !signer.keys.is_empty() && deploys(&signer.actions))
        .count()
}

#[cfg(test)]
mod tests {
    use sw_docs::policy::{Signer, Star};
    use sw_docs::v2::policy::{Access, Click, Policy, Set};

    use super::{Change, No};
    use crate::Code;

    fn key(seed: u8) -> sw_text::PublicKey {
        let key = sw_testkit::TestKey::new(seed).unwrap();
        key.hardware().unwrap()
    }

    fn first() -> Policy {
        Policy::first("web-1", "admin-ops", Some(&key(1)))
    }

    fn with(policy: &Policy, words: &str) -> Result<Policy, No> {
        Change::parse(words).unwrap().apply(policy)
    }

    /// Every change gives a file that reads back as it is, and a version one higher.
    fn made(policy: &Policy, words: &str) -> Policy {
        let new = with(policy, words).unwrap_or_else(|no| panic!("{words}: {no:?}"));
        assert_eq!(new.policy_version, policy.policy_version + 1, "{words}");
        assert_eq!(
            Policy::parse(&new.to_bytes().unwrap()),
            Ok(new.clone()),
            "{words}"
        );
        assert_eq!(with(&new, words), Err(No::Nothing), "{words} again");
        new
    }

    #[test]
    fn words_that_are_none() {
        for words in [
            "",
            "set",
            "set production",
            "set production Normal",
            "set production normal now",
            "set  production normal",
            " set production normal",
            "set Production normal",
            "allow production self-off",
            "allow production lock",
            "allow production everything",
            "lend production srv",
            "lend production /srv/../etc",
            "registry",
            "registry https://docker.io",
            "log",
            "log -1",
            "log 010",
            "log 99999999999",
            "docker",
            "server-docker",
            "server-docker yes",
            "server-network true",
            "show",
        ] {
            assert_eq!(Change::parse(words), None, "{words:?}");
        }
    }

    #[test]
    fn a_set_changes_its_own_lines_only() {
        let mut policy = first();
        policy.signers.push(Signer {
            person: "admin-two".to_owned(),
            keys: vec![key(2)],
            apps: Star::All,
            actions: Star::All,
        });
        policy.environments[0].verify_required = true;
        policy.environments[0].signers = 4;
        policy.log_mb = Some(50);
        for (word, set) in [
            ("careful", Set::Careful),
            ("strict", Set::Strict),
            ("normal", Set::Normal),
        ] {
            let new = made(&policy, &format!("set production {word}"));
            assert_eq!(new.environments[0].set(), Some(set));
            assert!(new.environments[0].verify_required);
            let mut same = new.clone();
            same.policy_version = policy.policy_version;
            same.environments[0] = policy.environments[0].clone();
            assert_eq!(same, policy, "{word}");
        }
    }

    /// Two different people who may deploy, or nobody could any more.
    #[test]
    fn strict_wants_two_people() {
        let mut policy = first();
        assert_eq!(
            with(&policy, "set production strict"),
            Err(No::TooFewPeople)
        );
        // A second key of one person is no second person, and one who may only remove does not count.
        policy.signers[0].keys.push(key(2));
        assert_eq!(
            with(&policy, "set production strict"),
            Err(No::TooFewPeople)
        );
        policy.signers.push(Signer {
            person: "admin-two".to_owned(),
            keys: vec![key(3)],
            apps: Star::All,
            actions: Star::Only(vec!["remove".to_owned()]),
        });
        assert_eq!(
            with(&policy, "set production strict"),
            Err(No::TooFewPeople)
        );
        policy.signers[1].actions = Star::All;
        made(&policy, "set production strict");
    }

    #[test]
    fn one_word_at_a_time() {
        let policy = first();
        let less = made(&policy, "deny production update");
        assert!(!less.environments[0].clicks.contains(&Click::Update));
        assert!(less.environments[1].clicks.contains(&Click::Update));
        let mut again = made(&less, "allow production update");
        again.policy_version = policy.policy_version;
        assert_eq!(again, policy);
        let less = made(&policy, "deny staging home");
        assert!(!less.environments[1].accesses.contains(&Access::Home));
        made(&less, "allow staging home");
        assert_eq!(with(&policy, "deny shop update"), Err(No::NoEnvironment));
        assert_eq!(with(&policy, "docker shop"), Err(No::NoEnvironment));
        assert_eq!(with(&policy, "docker none"), Err(No::Nothing));
        let shown = made(&policy, "docker production");
        assert_eq!(made(&shown, "docker none").docker, None);
    }

    /// An access that gives away the server needs the switch first, and goes with it.
    #[test]
    fn root_switches() {
        for word in ["server-docker", "server-network"] {
            let policy = first();
            let allow = format!("allow production {word}");
            assert!(
                matches!(with(&policy, &allow), Err(No::Breaks(_))),
                "{word}"
            );
            let on = made(&policy, &format!("{word} on"));
            assert_eq!(on.environments, policy.environments);
            let allowed = made(&on, &allow);
            let mut off = made(&allowed, &format!("{word} off"));
            off.policy_version = policy.policy_version;
            assert_eq!(off, policy);
            // A set takes it out too: it is in none of the three.
            let set = made(&allowed, "set production normal");
            assert_eq!(set.environments, policy.environments);
        }
    }

    #[test]
    fn folders_registries_and_the_log() {
        let policy = first();
        let more = made(&policy, "lend production /data/films");
        assert_eq!(
            more.environments[0].lend,
            ["/data/films", "/media", "/mnt", "/srv"]
        );
        // One that is inside a lent one is lent already. One that only begins the same is not.
        assert_eq!(
            with(&policy, "lend production /srv/films"),
            Err(No::Nothing)
        );
        made(&policy, "lend production /srv-two");
        for never in ["/", "/etc", "/var/lib/starwalk-node", "/var/lib"] {
            let Some(change) = Change::parse(&format!("lend production {never}")) else {
                continue;
            };
            assert!(
                matches!(change.apply(&policy), Err(No::Breaks(_))),
                "{never}"
            );
        }
        let more = made(&policy, "registry registry.example.com");
        assert_eq!(more.registries.len(), policy.registries.len() + 1);
        let mut full = policy.clone();
        full.registries = (10..74).map(|n| format!("r{n}.example.com")).collect();
        assert!(matches!(
            with(&full, "registry quay.io"),
            Err(No::Breaks(_))
        ));
        assert_eq!(made(&policy, "log 200").log_mb, Some(200));
        for outside in ["log 0", "log 1025"] {
            assert!(matches!(with(&policy, outside), Err(No::Breaks(_))));
        }
    }

    /// `sudo swn rules set production normal` on a server from 0.1.0 (C3 3.5): the clicks come, and its limits, people
    /// and registries stay.
    #[test]
    fn a_policy_of_version_1_is_written_in_the_form_of_today() {
        let old = "format = starwalk-policy\nversion = 1\npolicy_version = 7\napplies_to = web-1\n\
                   max_validity = 3600\nregistries = registry.example.com\nmemory_mb_per_app = 512\n\
                   apps_max = 20\npower_config = no\npower_self_update = no\npower_software_keys = no\n\n\
                   [environment production]\nsigners = 1\n";
        let old = Policy::read(old.as_bytes()).unwrap();
        assert!(old.opens_nothing_new());
        let new = made(&old, "set production normal");
        assert_eq!(new.environments[0].set(), Some(Set::Normal));
        assert_eq!(new.registries, ["registry.example.com"]);
        assert_eq!((new.memory_mb_per_app, new.apps_max), (Some(512), Some(20)));
    }

    #[test]
    fn the_last_version_there_is() {
        let mut policy = first();
        policy.policy_version = u32::MAX;
        assert!(matches!(with(&policy, "log 5"), Err(No::Breaks(_))));
    }

    #[test]
    fn codes() {
        assert_eq!(No::NoEnvironment.code(), Code::BadFormat);
        assert_eq!(No::Breaks("").code(), Code::BadFormat);
        assert_eq!(No::TooFewPeople.code(), Code::NotEnoughSigners);
        assert_eq!(No::Nothing.code(), Code::NothingToDo);
    }
}
