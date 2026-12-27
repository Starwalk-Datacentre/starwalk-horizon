//! What an app stands on, laid down before a container of it can start (contract C9 9.2 and 9.3): its user, root's
//! limits for that user, its network, its settings as Podman's secrets, and its images.
//!
//! Each step can be run again and then changes nothing, so an action that was interrupted begins anew. What is inside
//! the home of an app belongs to the app's user, who could put a link in its place. So nothing here writes or deletes
//! there as root: the app's user does it, through its own manager.
//!
//! [`crate::deploy`] takes these steps.

use std::collections::BTreeSet;
use std::os::unix::fs::PermissionsExt;
use std::time::{Duration, Instant};

use sw_docs::v2::approval::Deploy;
use sw_docs::v2::policy::Policy;
use sw_text::Source;

use crate::actions::Outcome;
use crate::apps::{Apps, SHORT, Stop, brief, internal};
use crate::bounds::{self, Bound};
use crate::commands::{Commands, Failed};
use crate::container::{self, NETWORK, TRIAL_NETWORK};

/// The time that an action has for its downloads (C10 4.5).
pub(crate) const DOWNLOADS: Duration = Duration::from_secs(3600);

/// The most names in one command.
const AT_ONCE: usize = 100;

/// An image to fetch.
#[derive(Clone, Copy, Debug)]
pub struct Wanted<'a> {
    /// Where it comes from.
    pub source: &'a Source,
    /// Its name there, for a new version that was found under it. Without one it is fetched by its content.
    pub tag: Option<&'a str>,
    /// What has to come.
    pub digest: &'a [u8; 32],
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Whether one of the digests that Podman names for an image is this one.
pub(crate) fn is_among(said: &str, digest: &str) -> bool {
    let mut words = said.split(|c: char| c.is_whitespace() || "[]".contains(c));
    words.any(|word| word.rsplit('@').next() == Some(digest))
}

/// Why a fetch failed, from what Podman printed. A registry can write into that, so it only picks the word that people
/// read.
fn not_fetched(failed: &Failed) -> Outcome {
    let said = failed.said.to_ascii_lowercase();
    let says = |words: &[&str]| words.iter().any(|word| said.contains(word));
    if says(&["no space left on device", "disk quota exceeded"]) {
        Outcome::NO_SPACE
    } else if says(&["toomanyrequests", "too many requests"]) {
        Outcome::REGISTRY_LIMIT
    } else {
        Outcome::PULL_FAILED
    }
}

/// Whether a name is one of [`container::secrets`]. The list of names comes from the app's user, and what is not ours
/// is left alone.
fn is_ours(name: &str) -> bool {
    let number = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    let mut parts = name.rsplitn(3, '.');
    let numbers = parts.next().is_some_and(number) && parts.next().is_some_and(number);
    numbers
        && parts.next().is_some_and(|container| {
            let good = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-';
            !container.starts_with('-') && !container.is_empty() && container.bytes().all(good)
        })
}

impl<C: Commands> Apps<C> {
    /// The app's user, with its home and its manager, below root's limits and behind the filter (C9 9.2 to 9.4). It
    /// gives the user's number. `let_through` are the users that the filter lets through.
    ///
    /// # Errors
    /// A step failed. Nothing of the app was started.
    pub fn make_user(
        &self,
        until: Instant,
        user: &str,
        bound: Bound,
        let_through: &[String],
    ) -> Result<u32, Stop> {
        let uid = self.own_account(until, user)?;
        // Before its manager starts for the first time: it would start without them.
        self.limit(until, uid, bound)?;
        if !self.keep_filter(let_through) {
            return Err(Stop {
                outcome: Outcome::NO_FILTER,
                why: "the filter between the apps and this server is not there".to_owned(),
            });
        }
        self.start_manager(until, user)?;
        let logs = self.folders.homes.join(user).join("logs");
        let logs = logs.display().to_string();
        self.as_user(
            until,
            SHORT,
            user,
            &["/usr/bin/mkdir", "-p", "-m", "0700", &logs],
        )
        .map_err(|failed| internal(brief("mkdir", &failed)))?;
        Ok(uid)
    }

    /// Root's limits for the manager of an app's user, which the app cannot raise (C9 9.3): in a file, for each start
    /// of that manager, and in the kernel, when it runs.
    ///
    /// # Errors
    /// They could not be set. What held before may still hold.
    pub fn limit(&self, until: Instant, uid: u32, bound: Bound) -> Result<(), Stop> {
        let path = self.folders.system.join(bounds::manager_file(uid));
        let text = bounds::manager(bound);
        let there = sw_files::read(&path, 16 * 1024).ok().flatten();
        let reload = || {
            self.run_program(until, SHORT, "/usr/bin/systemctl", &["daemon-reload"])
                .map_err(|failed| internal(brief("daemon-reload", &failed)))
        };
        let changed = there.as_deref() != Some(text.as_bytes());
        if changed {
            let cannot = |error: std::io::Error| {
                internal(format!("cannot write the limits of user {uid}: {error}"))
            };
            if let Some(folder) = path.parent().filter(|folder| !folder.is_dir()) {
                std::fs::create_dir(folder).map_err(cannot)?;
                let open = std::fs::Permissions::from_mode(0o755);
                std::fs::set_permissions(folder, open).map_err(cannot)?;
            }
            sw_files::replace(&path, None, text.as_bytes(), 0o644, self.root).map_err(cannot)?;
            reload()?;
        }
        let service = format!("user@{uid}.service");
        let active = ["is-active", "--quiet", &service];
        if self
            .run_program(until, SHORT, "/usr/bin/systemctl", &active)
            .is_err()
        {
            // An earlier run may have ended between the file and this, and nobody would see it: the manager would start
            // without its limits.
            if !changed {
                reload()?;
            }
            return Ok(());
        }
        // Newer versions of systemd do not hand a changed file on to what runs. This does, until the server restarts,
        // and then the file holds.
        let mut args = vec!["set-property", "--runtime", &service];
        let values = bounds::now(bound);
        args.extend(values.iter().map(String::as_str));
        self.run_program(until, SHORT, "/usr/bin/systemctl", &args)
            .map_err(|failed| internal(brief("set-property", &failed)))?;
        Ok(())
    }

    /// The network that the containers of an app share, or the one of a first check.
    ///
    /// # Errors
    /// Podman could not make it.
    pub fn make_network(&self, until: Instant, user: &str, trial: bool) -> Result<(), Stop> {
        let name = if trial { TRIAL_NETWORK } else { NETWORK };
        if self
            .podman(until, SHORT, user, &["network", "exists", name])
            .is_ok()
        {
            return Ok(());
        }
        self.podman(until, SHORT, user, &["network", "create", name])
            .map_err(|failed| internal(brief("podman network create", &failed)))?;
        Ok(())
    }

    /// Takes the network of a first check away, with what may still be in it.
    pub fn drop_trial_network(&self, until: Instant, user: &str) {
        let args = ["network", "rm", "--force", TRIAL_NETWORK];
        if let Err(failed) = self.podman(until, SHORT, user, &args) {
            (self.log)(&brief("podman network rm", &failed));
        }
    }

    /// Hands the settings of an approval to Podman as its secrets (C9 9.2 point 4). A value goes through a pipe. It
    /// stands in no unit and in no list of processes. Those of another approval stay.
    ///
    /// # Errors
    /// Podman did not take one.
    pub fn hand_settings(
        &self,
        until: Instant,
        user: &str,
        generation: u32,
        deploy: &Deploy,
    ) -> Result<(), Stop> {
        let wanted: Vec<(String, &str)> = deploy
            .containers
            .iter()
            .flat_map(|one| container::secrets(generation, one))
            .map(|(name, _, value)| (name, value))
            .collect();
        if wanted.is_empty() {
            return Ok(());
        }
        // From a try that was interrupted. Podman makes none twice.
        let names: BTreeSet<&str> = wanted.iter().map(|(name, _)| name.as_str()).collect();
        self.drop_secrets(until, user, |name| names.contains(name))?;
        for (name, value) in &wanted {
            let args = ["secret", "create", name.as_str(), "-"];
            self.podman_with(until, SHORT, user, &[], &args, value.as_bytes())
                .map_err(|failed| internal(brief("podman secret create", &failed)))?;
        }
        Ok(())
    }

    /// Takes the settings of all approvals away, but for those of these generations.
    ///
    /// # Errors
    /// Podman did not answer, or did not do it.
    pub fn drop_settings(&self, until: Instant, user: &str, keep: &[u32]) -> Result<(), Stop> {
        self.drop_secrets(until, user, |name| {
            let generation = name.rsplit('.').nth(1).and_then(|n| n.parse().ok());
            !generation.is_some_and(|generation| keep.contains(&generation))
        })
    }

    fn drop_secrets(
        &self,
        until: Instant,
        user: &str,
        which: impl Fn(&str) -> bool,
    ) -> Result<(), Stop> {
        let failed = |failed: Failed| internal(brief("podman secret", &failed));
        let list = ["secret", "ls", "--format", "{{.Name}}"];
        let said = self.podman(until, SHORT, user, &list).map_err(failed)?;
        let said = String::from_utf8_lossy(&said);
        let names = said.lines().map(str::trim);
        let names: Vec<&str> = names.filter(|name| is_ours(name) && which(name)).collect();
        for names in names.chunks(AT_ONCE) {
            let mut args = vec!["secret", "rm"];
            args.extend_from_slice(names);
            self.podman(until, SHORT, user, &args).map_err(failed)?;
        }
        Ok(())
    }

    /// Fetches an image, and checks that what came is what was wanted (C9 9.2 point 5, C2 3.8). What comes in has a
    /// folder of its own, which is gone afterwards, also after a fetch that was cut off.
    ///
    /// # Errors
    /// It is not here, or something else came. Nothing was started.
    pub fn fetch(
        &self,
        until: Instant,
        user: &str,
        policy: &Policy,
        wanted: Wanted<'_>,
    ) -> Result<(), Stop> {
        let Wanted {
            source,
            tag,
            digest,
        } = wanted;
        // The decision checked this. It is checked again before anything is asked.
        if !policy.registries.contains(&source.registry) {
            return Err(Stop {
                outcome: Outcome::NOT_ALLOWED,
                why: "the registry is not in the rules of this server".to_owned(),
            });
        }
        self.settings(&policy.registries, &policy.mirrors)?;
        let digest = format!("sha256:{}", hex(digest));
        let reference = match tag {
            Some(tag) => format!("{source}:{tag}"),
            None => format!("{source}@{digest}"),
        };
        let rules = self.folders.lib.join("containers-policy.json");
        let rules = rules.display().to_string();
        let folder = self.folders.homes.join(user).join("fetch");
        let folder = folder.display().to_string();
        let gone = format!("/usr/bin/rm -rf --one-file-system {folder}");
        // The one before is what a server that lost its power left behind.
        let around = [
            format!("--property=ExecStartPre={gone}"),
            format!("--property=ExecStartPre=/usr/bin/mkdir -m 0700 {folder}"),
            format!("--property=ExecStopPost={gone}"),
            format!("--setenv=TMPDIR={folder}"),
        ];
        let around: Vec<&str> = around.iter().map(String::as_str).collect();
        let pull = ["pull", "--quiet", "--signature-policy", &rules, &reference];
        self.podman_with(until, DOWNLOADS, user, &around, &pull, b"")
            .map_err(|failed| Stop {
                outcome: not_fetched(&failed),
                why: brief("podman pull", &failed),
            })?;
        let other = |why: String| Stop {
            outcome: Outcome::DIGEST_MISMATCH,
            why,
        };
        let format = "{{.Digest}} {{.RepoDigests}}";
        let look = ["image", "inspect", "--format", format, &reference];
        let said = self
            .podman(until, SHORT, user, &look)
            .map_err(|failed| other(brief("podman image inspect", &failed)))?;
        if is_among(&String::from_utf8_lossy(&said), &digest) {
            Ok(())
        } else {
            Err(other(
                "what came is not the image that was wanted".to_owned(),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{is_among, is_ours, not_fetched};
    use crate::commands::Failed;

    #[test]
    fn a_digest_is_a_whole_word() {
        let one = format!("sha256:{}", "ab".repeat(32));
        let said = format!("sha256:00 [docker.io/library/a@sha256:11 docker.io/library/a@{one}]\n");
        assert!(is_among(&said, &one));
        assert!(is_among(&one, &one));
        assert!(!is_among(&format!("{one}00"), &one));
        assert!(!is_among(&format!("x{one}"), &one));
        assert!(!is_among("[]", &one));
        assert!(!is_among("", &one));
    }

    #[test]
    fn only_our_secrets_are_ours() {
        for name in ["web.7.0", "a-b-3.4294967295.1023", "0.1.2"] {
            assert!(is_ours(name), "{name}");
        }
        for name in [
            "",
            "web",
            "web.7",
            "7.0",
            ".7.0",
            "web.7.",
            "web..0",
            "web.7.x",
            "web.x.0",
            "-a.7.0",
            "--all",
            "Web.7.0",
            "a b.7.0",
            "a.web.7.0",
        ] {
            assert!(!is_ours(name), "{name}");
        }
    }

    #[test]
    fn a_failed_fetch_says_why() {
        let code = |said: &str| {
            let said = said.to_owned();
            let status = Some(125);
            not_fetched(&Failed { status, said }).code
        };
        assert_eq!(code("write /x: no space left on device"), "no_space");
        assert_eq!(
            code("toomanyrequests: You have reached your limit"),
            "registry_limit"
        );
        assert_eq!(code("status 429 (Too Many Requests)"), "registry_limit");
        assert_eq!(code("manifest unknown"), "pull_failed");
        assert_eq!(code(""), "pull_failed");
    }
}
