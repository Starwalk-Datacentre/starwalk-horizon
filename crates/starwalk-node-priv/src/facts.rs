//! What an image is today (contracts C6 7.2 and C1 3.4.2), for a person who is about to approve it.
//!
//! A reader does this, not the writer: it asks a registry several questions, and each takes seconds. The writer says
//! where to ask, and signs what was found. Everything but the times by this server's own clock is what a registry or
//! an image claims, and each of it has a narrow form by the time it arrives here.
//!
//! What has to be known comes first. When the time runs out, the rest is left out.

use std::thread;
use std::time::{Duration, Instant};

use sw_docs::v2::facts::{Before, Image};
use sw_docs::v2::lookup::{About, Ask, Lookup, Outcome, Said};
use sw_policy::v2::versions::{behind, below, line_for};
use sw_text::{Source, VersionLine};

use crate::layout::Layout;
use crate::store;
use crate::versions::Registry;

/// All questions about one image together. The answer has to be there within 30 seconds (C10 4.5), signed.
pub(crate) const WITHIN: Duration = Duration::from_secs(26);

/// The list of versions may take this much of it. A few registries have so many that it takes longer.
const LIST: Duration = Duration::from_secs(16);

/// With less time than this left, nothing more is asked.
const LEAST: Duration = Duration::from_secs(1);

/// No version waits longer than 30 days (C2 3). The version before an older one helps nobody.
const LONGEST_WAIT: u64 = 30 * 86_400;

/// How many versions below are looked at for one with another content.
const BELOW: usize = 2;

/// Asks about one image.
pub(crate) struct Asker<'a> {
    pub(crate) registry: &'a dyn Registry,
    /// Where it is asked for: at the mirror, when the rules name one.
    pub(crate) from: &'a Source,
    /// When all of it has to be over.
    pub(crate) until: Instant,
}

/// What stands behind a name.
struct Behind {
    line: VersionLine,
    tag: String,
}

impl Asker<'_> {
    fn ask(&self, ask: Ask, most: Duration) -> Result<Said, Outcome> {
        let left = self.until.saturating_duration_since(Instant::now());
        if left < LEAST {
            return Err(Outcome::Unreachable);
        }
        let kind = ask.kind();
        let question = Lookup {
            ask,
            source: self.from.clone(),
            // As in the look for versions: nothing in the rules says that a registry has a private address.
            private: false,
        };
        match self.registry.ask(&question, left.min(most)) {
            Ok(said) if said.kind() == kind => Ok(said),
            Ok(_) => Err(Outcome::BadAnswer),
            Err(miss) => Err(miss.outcome),
        }
    }

    fn digest(&self, tag: &str) -> Result<[u8; 32], Outcome> {
        match self.ask(Ask::Digest(tag.to_owned()), WITHIN)? {
            Said::Digest(digest) => Ok(digest),
            _ => Err(Outcome::BadAnswer),
        }
    }

    fn about(&self, digest: [u8; 32]) -> Result<Box<About>, Outcome> {
        match self.ask(Ask::About(digest), WITHIN)? {
            Said::About(about) => Ok(about),
            _ => Err(Outcome::BadAnswer),
        }
    }

    /// Which versions there are. A list that is not sorted by name starts at the one that somebody typed.
    fn tags(&self, typed: &str) -> Result<Vec<String>, Outcome> {
        let from = typed.trim_start_matches('v');
        let from = from.starts_with(|c: char| c.is_ascii_digit());
        match self.ask(Ask::Tags(from.then(|| typed.to_owned())), LIST)? {
            Said::Tags { tags, .. } => Ok(tags),
            _ => Err(Outcome::BadAnswer),
        }
    }

    /// Which version a typed name is today: the one that has the same content. `None` when nobody can say it now.
    /// When every likely version has another content, it is just that name.
    fn version(&self, typed: &str, digest: [u8; 32], tags: &[String]) -> Option<Behind> {
        let likely = behind(typed, tags);
        for tag in &likely {
            match self.digest(tag) {
                Ok(other) if other == digest => {
                    return Some(Behind {
                        line: line_for(typed, tag)?,
                        tag: (*tag).to_owned(),
                    });
                }
                Ok(_) | Err(Outcome::NotFound) => {}
                Err(_) => return None,
            }
        }
        // Only a whole version names its line by itself. A name that moves has none but itself.
        let line = if likely.is_empty() {
            line_for(typed, typed)?
        } else {
            VersionLine::parse(typed)?
        };
        Some(Behind {
            line,
            tag: typed.to_owned(),
        })
    }

    /// The version before this one. Without an answer it is left out.
    fn before(&self, version: &Behind, digest: [u8; 32], tags: &[String]) -> Option<Before> {
        for tag in below(&version.line, &version.tag, tags)
            .into_iter()
            .take(BELOW)
        {
            let other = self.digest(tag).ok()?;
            if other != digest {
                return Some(Before {
                    tag: tag.to_owned(),
                    digest: other,
                    made: self.about(other).ok()?.made?,
                });
            }
        }
        None
    }

    /// What `typed` is today. `now` is the time by this server's clock.
    ///
    /// # Errors
    /// Why nothing was found. What it is and what it says about itself have to be known. The rest is left out.
    pub(crate) fn image(&self, typed: &str, now: u64) -> Result<Image, Outcome> {
        let digest = self.digest(typed)?;
        // These two take the longest, and neither needs the other.
        let (about, tags) = thread::scope(|scope| {
            let list = thread::Builder::new()
                .name("starwalk-facts".to_owned())
                .spawn_scoped(scope, || self.tags(typed).ok());
            let about = self.about(digest);
            let tags = list.ok().and_then(|list| list.join().ok()).flatten();
            (about, tags)
        });
        let about = *about?;
        let version = tags
            .as_ref()
            .and_then(|tags| self.version(typed, digest, tags));
        let young = about
            .made
            .is_some_and(|made| now.saturating_sub(made) < LONGEST_WAIT);
        let before = match (&version, &tags) {
            (Some(version), Some(tags)) if young => self.before(version, digest, tags),
            _ => None,
        };
        let (line, version) = version.map_or_else(
            || (None, typed.to_owned()),
            |behind| (Some(behind.line), behind.tag),
        );
        Ok(Image {
            line,
            version,
            digest,
            made: about.made,
            first_seen: now,
            size_mb: about.size_mb,
            ports: about.ports,
            folders: about.folders,
            user: about.user,
            health: about.health,
            link: about.link,
            before,
        })
    }
}

/// When this server first saw this content under this tag, by what it wrote down (C2 3.8). It did not write anything
/// about an image that no app here has. Then it is now.
pub(crate) fn first_seen(
    layout: &Layout,
    source: &Source,
    image: &Image,
    now: u64,
    log: fn(&str),
) -> u64 {
    let known = store::read_versions(layout, source, log);
    let mut seen = known.iter().flat_map(|versions| &versions.seen);
    seen.find(|seen| seen.tag == image.version && seen.digest == image.digest)
        .map_or(now, |seen| seen.first.min(now))
}
