//! `/sys/devices/system/cpu`: which CPUs there are, how fast each gets, and
//! which of them belong together.
//!
//! Games and libraries for computing look there for how many threads to start,
//! and which CPUs to have them on.

use crate::platform;
use crate::procfs::cpu_count;

/// How fast the slower CPUs and the others get, in kHz: what the first Apple
/// Silicon's do, which later ones exceed. macOS does not say.
const SPEEDS: [u32; 2] = [2_064_000, 3_204_000];
/// How slow any of them gets.
const LEAST_SPEED: u32 = 600_000;

/// The directory, without its first slash.
const DIRECTORY: &[u8] = b"sys/devices/system/cpu";

/// The Mac's CPUs: the first `slow` of `count` are the slower ones.
#[derive(Debug, Clone, Copy)]
struct Cpus {
    count: usize,
    slow: usize,
}

/// One of the directories.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpuListing {
    /// That of them all.
    All,
    /// That of a CPU.
    One(usize),
    /// `cpufreq` or `topology` of a CPU, by its place in `PARTS`.
    Part(usize, usize),
}

/// The directories that each CPU has.
const PARTS: [&str; 2] = ["cpufreq", "topology"];

/// Those from `first` to `last`, as Linux lists CPUs.
fn range(first: usize, last: usize) -> String {
    if first == last {
        first.to_string()
    } else {
        format!("{first}-{last}")
    }
}

impl Cpus {
    fn of_the_mac() -> Self {
        let count = cpu_count();
        let slow = platform::slow_cpus();
        Self { count, slow }
    }

    /// The first and the last CPU as fast as `cpu`.
    fn alike(self, cpu: usize) -> (usize, usize) {
        if cpu < self.slow {
            (0, self.slow.min(self.count) - 1)
        } else {
            (self.slow, self.count - 1)
        }
    }

    /// The names and contents of the files in `listing`.
    fn files(self, listing: CpuListing) -> Vec<(&'static str, String)> {
        let all = range(0, self.count - 1);
        match listing {
            CpuListing::All => vec![
                ("offline", String::new()),
                ("online", all.clone()),
                ("possible", all.clone()),
                ("present", all),
            ],
            CpuListing::One(_) => vec![("online", "1".into())],
            CpuListing::Part(cpu, 0) => {
                let speed = SPEEDS[usize::from(cpu >= self.slow)].to_string();
                let (first, last) = self.alike(cpu);
                let alike: Vec<_> = (first..=last).map(|cpu| cpu.to_string()).collect();
                let alike = alike.join(" ");
                vec![
                    ("affected_cpus", alike.clone()),
                    ("cpuinfo_max_freq", speed.clone()),
                    ("cpuinfo_min_freq", LEAST_SPEED.to_string()),
                    ("related_cpus", alike),
                    // A program that is busy has it at full speed.
                    ("scaling_cur_freq", speed.clone()),
                    ("scaling_max_freq", speed),
                    ("scaling_min_freq", LEAST_SPEED.to_string()),
                ]
            }
            CpuListing::Part(cpu, _) => {
                let (first, last) = self.alike(cpu);
                vec![
                    ("cluster_cpus_list", range(first, last)),
                    ("cluster_id", usize::from(cpu >= self.slow).to_string()),
                    ("core_cpus_list", cpu.to_string()),
                    ("core_id", cpu.to_string()),
                    ("core_siblings_list", all.clone()),
                    ("package_cpus_list", all),
                    ("physical_package_id", "0".into()),
                    ("thread_siblings_list", cpu.to_string()),
                ]
            }
        }
    }

    /// The directory at `path` in that of them all.
    fn listing(self, path: &str) -> Option<CpuListing> {
        if path.is_empty() {
            return Some(CpuListing::All);
        }
        let (name, part) = match path.split_once('/') {
            Some((name, part)) => (name, Some(part)),
            None => (path, None),
        };
        let cpu = (0..self.count).find(|cpu| name.strip_prefix("cpu") == Some(&cpu.to_string()))?;
        let Some(part) = part else {
            return Some(CpuListing::One(cpu));
        };
        let part = PARTS.iter().position(|&name| name == part)?;
        Some(CpuListing::Part(cpu, part))
    }

    /// The contents of the file at `path` in it.
    fn file(self, path: &str) -> Option<String> {
        let (directory, name) = path.rsplit_once('/').unwrap_or(("", path));
        let files = self.files(self.listing(directory)?);
        let (_, contents) = files.into_iter().find(|(file, _)| *file == name)?;
        Some(contents + "\n")
    }

    /// The names of the directories in `listing`.
    fn directories(self, listing: CpuListing) -> Vec<String> {
        match listing {
            CpuListing::All => (0..self.count).map(|cpu| format!("cpu{cpu}")).collect(),
            CpuListing::One(_) => PARTS.map(str::to_owned).to_vec(),
            CpuListing::Part(..) => Vec::new(),
        }
    }
}

/// What `path` is in the directory, if it is there: empty for itself.
fn inside(path: &[u8]) -> Option<&str> {
    let rest = path.strip_prefix(b"/")?.strip_prefix(DIRECTORY)?;
    let rest = std::str::from_utf8(rest).ok()?;
    if rest.is_empty() {
        Some(rest)
    } else {
        rest.strip_prefix('/')
    }
}

/// The contents of the file at guest path `path`, if it is one of these.
pub(crate) fn file(path: &[u8]) -> Option<String> {
    Cpus::of_the_mac().file(inside(path)?)
}

/// The directory at guest path `path`, which ends without a slash, if it is
/// one of these.
pub(crate) fn listing(path: &[u8]) -> Option<CpuListing> {
    Cpus::of_the_mac().listing(inside(path)?)
}

/// The names in `listing`, and whether each is a directory.
pub(crate) fn names(listing: CpuListing) -> impl Iterator<Item = (String, bool)> {
    let cpus = Cpus::of_the_mac();
    let files = cpus.files(listing).into_iter();
    let files = files.map(|(name, _)| (name.to_owned(), false));
    let directories = cpus.directories(listing).into_iter();
    files.chain(directories.map(|name| (name, true)))
}

#[cfg(test)]
mod tests {
    use super::*;

    const CPUS: Cpus = Cpus { count: 6, slow: 2 };

    #[test]
    fn each_cpu_is_told_of() {
        for (path, expected) in [
            ("possible", "0-5"),
            ("present", "0-5"),
            ("online", "0-5"),
            ("offline", ""),
            ("cpu5/online", "1"),
            ("cpu1/cpufreq/cpuinfo_max_freq", "2064000"),
            ("cpu2/cpufreq/cpuinfo_max_freq", "3204000"),
            ("cpu2/cpufreq/scaling_max_freq", "3204000"),
            ("cpu2/cpufreq/scaling_cur_freq", "3204000"),
            ("cpu2/cpufreq/scaling_min_freq", "600000"),
            ("cpu2/cpufreq/cpuinfo_min_freq", "600000"),
            ("cpu1/cpufreq/related_cpus", "0 1"),
            ("cpu2/cpufreq/affected_cpus", "2 3 4 5"),
            ("cpu3/topology/core_id", "3"),
            ("cpu3/topology/physical_package_id", "0"),
            ("cpu3/topology/core_siblings_list", "0-5"),
            ("cpu3/topology/package_cpus_list", "0-5"),
            ("cpu3/topology/thread_siblings_list", "3"),
            ("cpu3/topology/core_cpus_list", "3"),
            ("cpu1/topology/cluster_id", "0"),
            ("cpu2/topology/cluster_id", "1"),
            ("cpu1/topology/cluster_cpus_list", "0-1"),
            ("cpu2/topology/cluster_cpus_list", "2-5"),
        ] {
            let expected = Some(format!("{expected}\n"));
            assert_eq!(CPUS.file(path), expected, "{path}");
        }
        for none in [
            "",
            "cpu0",
            "cpu0/x",
            "cpu6/online",
            "cpu/online",
            "cpu+1/online",
            "cpu01/online",
            "cpu0/cpufreq",
            "cpu0/cpufreq/core_id",
            "cpu0/topology/x/core_id",
        ] {
            assert_eq!(CPUS.file(none), None, "{none}");
        }
        // All may be as fast, and there may be only one.
        let one = Cpus { count: 1, slow: 0 };
        assert_eq!(one.file("possible"), Some("0\n".into()));
        let list = "cpu0/topology/cluster_cpus_list";
        assert_eq!(one.file(list), Some("0\n".into()));
    }

    #[test]
    fn all_that_is_listed_is_there() {
        let all = b"/sys/devices/system/cpu";
        assert_eq!(listing(all), Some(CpuListing::All));
        for other in ["/sys/devices/system/cpus", "/sys/devices/system", "cpu"] {
            assert_eq!(listing(other.as_bytes()), None, "{other}");
        }
        let (mut files, mut directories) = (0, vec!["/sys/devices/system/cpu".to_owned()]);
        while let Some(directory) = directories.pop() {
            for (name, is_directory) in names(listing(directory.as_bytes()).unwrap()) {
                let path = format!("{directory}/{name}");
                assert_eq!(file(path.as_bytes()).is_none(), is_directory, "{path}");
                if is_directory {
                    directories.push(path);
                } else {
                    files += 1;
                }
            }
        }
        assert_eq!(files, 4 + 16 * cpu_count());
    }
}
