//! The load and the memory of a container (contract C6 6), from the kernel's own counters of its group. The helper reads
//! them itself, so that a taken agent cannot put false ones in a signed report.

use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use std::time::Instant;

/// What Podman calls the group with the container's own programs. Its helper programs are in a group beside it, and
/// are no part of the app.
const PAYLOAD: &str = "libpod-payload-";

/// The most names that are read in an app's group. Podman makes two. The app's user could make more.
const MOST_GROUPS: usize = 64;

/// The most bytes of one of the kernel's files.
const MOST_BYTES: u64 = 16 * 1024;

/// The counters of one container at one moment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reading {
    /// Which run of the container it is: the name of its group. Another run counts from zero again.
    pub group: String,
    /// The time on a processor since it started, in millionths of a second.
    pub cpu_usec: u64,
    /// The memory in bytes, without what the kernel only keeps from files and can drop at any time.
    pub memory: u64,
    /// When it was read.
    pub at: Instant,
}

/// What a report says of a container that stands still, or that cannot be seen.
pub(crate) const NOTHING: (u32, u32) = (0, 0);

impl Reading {
    /// The counters below the group of an app's unit, or `None` when no container runs in it.
    #[must_use]
    pub fn of(unit: &Path) -> Option<Reading> {
        let mut names: Vec<String> = fs::read_dir(unit)
            .ok()?
            .take(MOST_GROUPS)
            .filter_map(|entry| entry.ok()?.file_name().into_string().ok())
            .filter(|name| name.starts_with(PAYLOAD))
            .collect();
        // While a container is replaced there may be two for a moment. One of them is the app then, not both.
        names.sort_unstable();
        names
            .into_iter()
            .find_map(|name| Reading::of_group(&unit.join(&name), name))
    }

    fn of_group(folder: &Path, group: String) -> Option<Reading> {
        let cpu_usec = value(&read(&folder.join("cpu.stat"))?, "usage_usec")?;
        let used: u64 = read(&folder.join("memory.current"))?.trim().parse().ok()?;
        let droppable = value(&read(&folder.join("memory.stat"))?, "inactive_file")?;
        Some(Reading {
            group,
            cpu_usec,
            memory: used.saturating_sub(droppable),
            at: Instant::now(),
        })
    }

    /// The load since the reading before, in thousandths of one core, and the memory in MB. The load is 0 when there
    /// is nothing to compare with: the first reading, or another run of the container.
    #[must_use]
    pub fn since(&self, before: Option<&Reading>) -> (u32, u32) {
        let load = before.filter(|b| b.group == self.group).and_then(|before| {
            let spent = self.cpu_usec.checked_sub(before.cpu_usec)?;
            let passed = self.at.checked_duration_since(before.at)?.as_micros();
            u128::from(spent)
                .checked_mul(1000)?
                .checked_add(passed / 2)?
                .checked_div(passed)
        });
        (
            load.map_or(0, |load| u32::try_from(load).unwrap_or(u32::MAX)),
            u32::try_from(self.memory / (1024 * 1024)).unwrap_or(u32::MAX),
        )
    }
}

fn read(path: &Path) -> Option<String> {
    let mut text = String::new();
    File::open(path)
        .ok()?
        .take(MOST_BYTES)
        .read_to_string(&mut text)
        .ok()?;
    Some(text)
}

/// The number of a line `<key> <number>`.
fn value(text: &str, key: &str) -> Option<u64> {
    text.lines()
        .find_map(|line| line.strip_prefix(key)?.strip_prefix(' '))
        .and_then(|number| number.trim().parse().ok())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::time::{Duration, Instant};

    use super::Reading;

    fn reading(group: &str, cpu_usec: u64, at: Instant) -> Reading {
        Reading {
            group: group.to_owned(),
            cpu_usec,
            memory: 200 * 1024 * 1024 + 7,
            at,
        }
    }

    #[test]
    fn the_load_is_the_average_since_the_last_time() {
        let start = Instant::now();
        let before = reading("a", 5_000_000, start);
        let after = |cpu, seconds| reading("a", cpu, start + Duration::from_secs(seconds));
        // Half a core for ten seconds, two cores for ten, and nothing at all.
        assert_eq!(after(10_000_000, 10).since(Some(&before)), (500, 200));
        assert_eq!(after(25_000_000, 10).since(Some(&before)), (2000, 200));
        assert_eq!(after(5_000_000, 10).since(Some(&before)), (0, 200));
        // Rounded, not cut.
        assert_eq!(after(5_000_006, 10).since(Some(&before)).0, 0);
        assert_eq!(after(5_006_000, 10).since(Some(&before)).0, 1);
    }

    #[test]
    fn nothing_to_compare_with_is_no_load() {
        let start = Instant::now();
        let later = start + Duration::from_secs(10);
        let now = reading("b", 9_000_000, later);
        assert_eq!(now.since(None), (0, 200));
        // Another run of the container, a counter that went back, and no time in between.
        assert_eq!(now.since(Some(&reading("a", 0, start))), (0, 200));
        assert_eq!(now.since(Some(&reading("b", 9_000_001, start))), (0, 200));
        assert_eq!(now.since(Some(&reading("b", 1, later))), (0, 200));
        assert_eq!(
            reading("b", 1, start).since(Some(&reading("b", 0, later))),
            (0, 200)
        );
    }

    /// A folder with files as the kernel writes them.
    struct Group(PathBuf);

    impl Group {
        fn new(name: &str) -> Group {
            let path = std::env::temp_dir().join(format!("sw-load-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&path);
            fs::create_dir_all(&path).unwrap();
            Group(path)
        }

        fn holds(&self, group: &str, file: &str, text: &str) {
            let folder = self.0.join(group);
            fs::create_dir_all(&folder).unwrap();
            fs::write(folder.join(file), text).unwrap();
        }
    }

    impl Drop for Group {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn only_the_programs_of_the_app_count() {
        let unit = Group::new("own");
        assert_eq!(Reading::of(&unit.0), None);
        assert_eq!(Reading::of(&unit.0.join("gone")), None);
        for (group, cpu, memory) in [("runtime", 77, 99_999), ("libpod-payload-3f", 4_000, 5_000)] {
            unit.holds(
                group,
                "cpu.stat",
                &format!("usage_usec {cpu}\nuser_usec 1\nsystem_usec 2\n"),
            );
            unit.holds(group, "memory.current", &format!("{memory}\n"));
            unit.holds(
                group,
                "memory.stat",
                "anon 100\nfile 900\ninactive_file_x 1\ninactive_file 800\nactive_file 100\n",
            );
        }
        let read = Reading::of(&unit.0).unwrap();
        assert_eq!(
            (read.group.as_str(), read.cpu_usec, read.memory),
            ("libpod-payload-3f", 4_000, 4_200)
        );
        // The kernel counts the two files at different moments, so one may be a little ahead of the other.
        unit.holds("libpod-payload-3f", "memory.current", "500\n");
        assert_eq!(Reading::of(&unit.0).unwrap().memory, 0);
        // A file that says something else is no reading, and never a wrong number.
        for (file, text) in [("memory.current", "max\n"), ("cpu.stat", "nr_periods 3\n")] {
            unit.holds("libpod-payload-3f", file, text);
            assert_eq!(Reading::of(&unit.0), None, "{file}");
        }
    }
}
