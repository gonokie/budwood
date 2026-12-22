//! The files under `/proc` and `/sys` that programs read to learn about
//! themselves and the machine, generated from the process's state, and
//! files the runtime provides.

use crate::creds::Ids;
use crate::errno::Errno;
use crate::fs::{DirEntry, Listing, OpenFile};
use crate::layout::PAGE_SIZE;
use crate::mem::GuestRam;
use crate::process::{Process, Tid};
use crate::selinux::{AttrFile, AttrName};
use crate::vma::{Backing, Vma, VmaKind};

/// Where the name column starts in `/proc/self/maps` (Linux pads the
/// fields before it to 72 characters, then adds a space).
const MAPS_NAME_COLUMN: usize = 72;

/// The number of CPUs the guest sees: as many as the host has, up to 64.
pub fn cpu_count() -> usize {
    std::thread::available_parallelism()
        .map_or(1, usize::from)
        .min(64)
}

/// One `/proc/self/maps` line, without the newline. `None` for ranges that
/// Linux would not list.
fn maps_line(vma: &Vma) -> Option<String> {
    let (offset, name): (u64, Option<String>) = match (&vma.kind, &vma.backing) {
        (VmaKind::Reserved, _) => return None,
        (_, Backing::File { file, offset }) => (
            *offset,
            Some(String::from_utf8_lossy(file.name()).into_owned()),
        ),
        (_, Backing::Shared { window, offset, .. }) => (
            *offset,
            Some(String::from_utf8_lossy(window.file().name()).into_owned()),
        ),
        (VmaKind::Heap, _) => (0, Some("[heap]".into())),
        (VmaKind::Stack, _) => (0, Some("[stack]".into())),
        (VmaKind::SigPage, _) => (0, Some("[sigpage]".into())),
        _ => (0, vma.name.as_ref().map(|name| format!("[anon:{name}]"))),
    };
    let flag = |on: bool, c: char| if on { c } else { '-' };
    // Device and inode are not tracked; Linux shows 00:00 and 0 for
    // anonymous memory.
    let shared = matches!(vma.backing, Backing::Shared { .. });
    let header = format!(
        "{:08x}-{:08x} {}{}{}{} {offset:08x} 00:00 0 ",
        vma.start,
        vma.end,
        flag(vma.prot.read, 'r'),
        flag(vma.prot.write, 'w'),
        flag(vma.prot.exec, 'x'),
        if shared { 's' } else { 'p' },
    );
    Some(match name {
        Some(name) => format!("{header:<MAPS_NAME_COLUMN$} {name}"),
        None => header,
    })
}

/// `ARM64`'s vmalloc area, in KiB, as Linux reports it for 4 KiB pages
/// and 48-bit addresses.
const VMALLOC_TOTAL_KB: u64 = 133_141_626_880;

/// `/proc/meminfo` for the guest's RAM `ram`: every line Linux has, so
/// that parsers find what they look for. The frames handed out are the
/// programs' anonymous memory; host files are mapped as windows, outside
/// RAM, so there is no page cache, and there is no swap.
///
/// No more is free than the host has `available`, if it says: guest RAM is
/// taken from it page by page.
fn meminfo(ram: &GuestRam, available: Option<u64>) -> String {
    let kb = |bytes: u64| bytes / 1024;
    let total = kb(ram.len());
    let used = kb(ram.allocated_frames() * PAGE_SIZE).min(total);
    let free = (total - used).min(available.map_or(u64::MAX, kb));
    let mut text = String::new();
    let mut line = |label: &str, value: u64, unit: &str| {
        text.push_str(&format!("{:<16}{value:>8}{unit}\n", format!("{label}:")));
    };
    for (label, value) in [
        ("MemTotal", total),
        ("MemFree", free),
        ("MemAvailable", free),
        ("Buffers", 0),
        ("Cached", 0),
        ("SwapCached", 0),
        ("Active", used),
        ("Inactive", 0),
        ("Active(anon)", used),
        ("Inactive(anon)", 0),
        ("Active(file)", 0),
        ("Inactive(file)", 0),
        ("Unevictable", 0),
        ("Mlocked", 0),
        ("SwapTotal", 0),
        ("SwapFree", 0),
        ("Zswap", 0),
        ("Zswapped", 0),
        ("Dirty", 0),
        ("Writeback", 0),
        ("AnonPages", used),
        ("Mapped", 0),
        ("Shmem", 0),
        ("KReclaimable", 0),
        ("Slab", 0),
        ("SReclaimable", 0),
        ("SUnreclaim", 0),
        ("KernelStack", 0),
        ("ShadowCallStack", 0),
        ("PageTables", 0),
        ("SecPageTables", 0),
        ("NFS_Unstable", 0),
        ("Bounce", 0),
        ("WritebackTmp", 0),
        // Linux's default overcommit ratio, 50%, with no swap.
        ("CommitLimit", total / 2),
        ("Committed_AS", used),
        ("VmallocTotal", VMALLOC_TOTAL_KB),
        ("VmallocUsed", 0),
        ("VmallocChunk", 0),
        ("Percpu", 0),
        ("AnonHugePages", 0),
        ("ShmemHugePages", 0),
        ("ShmemPmdMapped", 0),
        ("FileHugePages", 0),
        ("FilePmdMapped", 0),
        ("CmaTotal", 0),
        ("CmaFree", 0),
        ("Unaccepted", 0),
    ] {
        line(label, value, " kB");
    }
    for label in [
        "HugePages_Total",
        "HugePages_Free",
        "HugePages_Rsvd",
        "HugePages_Surp",
    ] {
        line(label, 0, "");
    }
    line("Hugepagesize", 2048, " kB");
    line("Hugetlb", 0, " kB");
    text
}

/// A thread's name as `status` shows it: up to its NUL, with newlines and
/// backslashes escaped, so that it stays on its line.
fn status_name(name: &[u8; 16]) -> String {
    let len = name.iter().position(|&b| b == 0).unwrap_or(name.len());
    String::from_utf8_lossy(&name[..len])
        .replace('\\', "\\\\")
        .replace('\n', "\\n")
}

/// A `task/<tid>/<file>` path below `/proc/<pid>/`, as the tid and file.
fn task_file(rest: &[u8]) -> Option<(Tid, &[u8])> {
    let task = rest.strip_prefix(b"task/")?;
    let digits = task.iter().take_while(|b| b.is_ascii_digit()).count();
    let tid = std::str::from_utf8(&task[..digits]).ok()?.parse().ok()?;
    Some((tid, task[digits..].strip_prefix(b"/")?))
}

impl Process {
    /// The SELinux attribute file at canonical guest path `path`, if it is
    /// one: `attr/<name>` below `/proc/thread-self/`, `/proc/self/`,
    /// `/proc/<pid>/` or one of its `task/<tid>/`. `/proc/self` is the
    /// main thread, as on Linux.
    pub(crate) fn attr_file(&self, path: &[u8]) -> Option<AttrFile> {
        let pid = format!("/proc/{}/", self.ids().pid);
        let (tid, file) = if let Some(file) = path.strip_prefix(b"/proc/thread-self/") {
            (self.current_tid(), file)
        } else {
            let rest = path
                .strip_prefix(b"/proc/self/")
                .or_else(|| path.strip_prefix(pid.as_bytes()))?;
            match task_file(rest) {
                Some((tid, file)) if self.has_thread(tid) => (tid, file),
                Some(_) => return None,
                None => (self.ids().pid, rest),
            }
        };
        let name = AttrName::from_name(file.strip_prefix(b"attr/")?)?;
        let thread = if self.has_thread(tid) {
            self.thread_by_tid(tid)
        } else {
            self.leader()
        };
        let own = tid == self.current_tid();
        Some(AttrFile::new(path, thread.security.clone(), name, own))
    }

    /// The generated or runtime-provided file at canonical guest path
    /// `path`, opened read-only, or `None` if it is not one.
    pub(crate) fn open_generated(&self, path: &[u8]) -> Option<Result<OpenFile, Errno>> {
        if let Some(host) = self.kernel().live_file(path) {
            return Some(OpenFile::from_host_path(path, &host));
        }
        if let Some(listing) = self.generated_listing(path) {
            return Some(OpenFile::listing(path, listing));
        }
        let contents = self.generated_file(path)?;
        Some(OpenFile::from_contents(path, &contents))
    }

    /// Whether canonical guest path `path` is a generated or
    /// runtime-provided file.
    pub(crate) fn is_generated(&self, path: &[u8]) -> bool {
        self.kernel().live_file(path).is_some()
            || self.generated_listing(path).is_some()
            || self.generated_file(path).is_some()
    }

    /// The directory the runtime lists at canonical guest path `path`, or
    /// `None` if it is not one.
    pub(crate) fn generated_listing(&self, path: &[u8]) -> Option<Listing> {
        let own = format!("/proc/{}/fd", self.ids().pid);
        (path == b"/proc/self/fd" || path == own.as_bytes()).then_some(Listing::Fds)
    }

    /// The entries of `listing` as this process sees it now: for
    /// `/proc/self/fd`, a link for each open descriptor.
    pub(crate) fn list(&self, listing: Listing) -> Vec<DirEntry> {
        let Listing::Fds = listing;
        // Linux's procfs makes up inode numbers too; these only differ.
        let dir = |ino: u64, name: &[u8]| DirEntry {
            ino,
            kind: libc::DT_DIR,
            name: name.to_vec(),
        };
        let mut entries = vec![dir(1, b"."), dir(2, b"..")];
        entries.extend(self.fds.open_fds().map(|fd| DirEntry {
            ino: 3 + fd as u64,
            kind: libc::DT_LNK,
            name: fd.to_string().into_bytes(),
        }));
        entries
    }

    /// The contents of a generated file at canonical guest path `path`, or
    /// `None` if it is not one.
    pub(crate) fn generated_file(&self, path: &[u8]) -> Option<Vec<u8>> {
        if let Some(contents) = self.kernel().provided_file(path) {
            return Some(contents.to_vec());
        }
        if let Some(attr) = self.attr_file(path) {
            return Some(attr.contents());
        }
        let pid = self.ids().pid.to_string();
        if let Some(rest) = path
            .strip_prefix(b"/proc/self/")
            .or_else(|| path.strip_prefix(format!("/proc/{pid}/").as_bytes()))
        {
            return match rest {
                b"maps" => Some(self.maps()),
                b"stat" => Some(self.stat_line(None).into_bytes()),
                b"status" => Some(self.status(self.ids().pid).into_bytes()),
                b"cmdline" => Some(self.cmdline().to_vec()),
                b"cgroup" => self.kernel().cgroups().membership(self.ids().pid),
                b"mounts" => Some(self.root().list_mounts()),
                _ => match task_file(rest) {
                    Some((tid, b"stat")) if self.has_thread(tid) => {
                        Some(self.stat_line(Some(tid)).into_bytes())
                    }
                    Some((tid, b"status")) if self.has_thread(tid) => {
                        Some(self.status(tid).into_bytes())
                    }
                    _ => None,
                },
            };
        }
        if let Some(contents) = crate::selinux::selinuxfs_file(path) {
            return Some(contents);
        }
        // Any process's: the kernel knows it without asking the process.
        if let Some(pid) = path
            .strip_prefix(b"/proc/")
            .and_then(|rest| rest.strip_suffix(b"/cgroup"))
            .and_then(|pid| std::str::from_utf8(pid).ok()?.parse().ok())
        {
            // A thread is in its process's.
            let pid = if self.has_thread(pid) {
                self.ids().pid
            } else {
                pid
            };
            return self.kernel().cgroups().membership(pid);
        }
        match path {
            b"/proc/mounts" => Some(self.root().list_mounts()),
            b"/proc/config.gz" => Some(crate::kconfig::config_gz()),
            // One line for each controller.
            b"/proc/cgroups" => Some(b"#subsys_name\thierarchy\tnum_cgroups\tenabled\n".to_vec()),
            b"/proc/meminfo" => {
                let available = crate::platform::available_memory();
                Some(meminfo(self.mm.ram(), available).into_bytes())
            }
            b"/sys/devices/system/cpu/possible"
            | b"/sys/devices/system/cpu/present"
            | b"/sys/devices/system/cpu/online" => {
                Some(format!("0-{}\n", cpu_count() - 1).into_bytes())
            }
            _ => None,
        }
    }

    /// The message Bionic's `android_set_abort_message` left before the
    /// program aborted, as a tombstone would show it. Bionic keeps it in an
    /// anonymous mapping named `abort message`: two magic words, the
    /// structure's total size, then the NUL-terminated text.
    pub fn abort_message(&mut self) -> Option<String> {
        const HEADER: u64 = 24;
        let start = self
            .mm
            .vmas()
            .find(|v| v.name.as_deref() == Some("abort message"))?
            .start;
        let mut size = [0u8; 8];
        self.mm.read_user(start + 16, &mut size).ok()?;
        let len = u64::from_le_bytes(size).checked_sub(HEADER + 1)?;
        let mut text = vec![0u8; usize::try_from(len).ok()?];
        self.mm.read_user(start + HEADER, &mut text).ok()?;
        Some(String::from_utf8_lossy(&text).into_owned())
    }

    /// `/proc/self/stat`, or with `task`, `/proc/self/task/<task>/stat`:
    /// 52 fields after the name. What the runtime does not track (CPU
    /// times, fault counts, the code and data bounds) is 0, as Linux shows
    /// fields a reader may not see. A thread's line has its own ID, name,
    /// nice value, mask and pending signals, without the process's.
    fn stat_line(&self, task: Option<Tid>) -> String {
        let ids = self.ids();
        let (id, named, signalled) = match task {
            Some(tid) => (tid, self.thread_by_tid(tid), self.thread_by_tid(tid)),
            None => (ids.pid, self.leader(), self.thread()),
        };
        let name = named.name;
        let comm_len = name.iter().position(|&b| b == 0).unwrap_or(name.len());
        let comm = String::from_utf8_lossy(&name[..comm_len]);
        let vsize = self.mm.mapped_bytes();
        let rss = self.mm.resident_bytes() / PAGE_SIZE;
        let nice = named.nice;
        let signals = &self.signals;
        let shared = if task.is_some() {
            0
        } else {
            signals.pending.set()
        };
        let pending = signalled.signals.pending.set() | shared;
        let fields: [String; 50] = [
            "R".into(),           // 3 state
            ids.ppid.to_string(), // 4 ppid
            ids.pid.to_string(),  // 5 pgrp: leads its own group
            ids.pid.to_string(),  // 6 session
            "0".into(),           // 7 tty_nr
            "-1".into(),          // 8 tpgid
            "0".into(),           // 9 flags
            "0".into(),
            "0".into(),
            "0".into(),
            "0".into(), // 10-13 fault counts
            "0".into(),
            "0".into(),
            "0".into(),
            "0".into(),                      // 14-17 CPU times
            (20 + nice).to_string(),         // 18 priority
            nice.to_string(),                // 19 nice
            self.thread_count().to_string(), // 20 num_threads
            "0".into(),                      // 21 itrealvalue
            "0".into(),                      // 22 starttime
            vsize.to_string(),               // 23 vsize
            rss.to_string(),                 // 24 rss
            u64::MAX.to_string(),            // 25 rsslim
            "0".into(),
            "0".into(),                     // 26-27 startcode, endcode
            self.start_stack().to_string(), // 28 startstack
            "0".into(),
            "0".into(),                                // 29-30 kstkesp, kstkeip
            pending.to_string(),                       // 31 pending signals
            signalled.signals.mask.to_string(),        // 32 blocked
            signals.with_handler(Some(1)).to_string(), // 33 sigignore
            signals.with_handler(None).to_string(),    // 34 sigcatch
            "0".into(),
            "0".into(),
            "0".into(),  // 35-37 wchan, nswap, cnswap
            "17".into(), // 38 exit_signal: SIGCHLD
            "0".into(),
            "0".into(),
            "0".into(), // 39-41 processor, rt_priority, policy
            "0".into(),
            "0".into(),
            "0".into(), // 42-44 I/O delay, guest times
            "0".into(),
            "0".into(),
            "0".into(), // 45-47 data and brk bounds
            "0".into(),
            "0".into(), // 48-49 argument bounds
            "0".into(), // 50 env_start
            "0".into(),
            "0".into(), // 51-52 env_end, exit_code
        ];
        format!("{id} ({comm}) {}\n", fields.join(" "))
    }

    /// `/proc/self/task/<tid>/status`, or `/proc/self/status` for the main
    /// thread: Linux's lines, in its order, leaving out those for what lx
    /// does not track.
    fn status(&self, tid: Tid) -> String {
        let ids = self.ids();
        // The main thread's outlives it, as `/proc/self` does.
        let (thread, state) = if !self.has_thread(tid) {
            (self.leader(), "Z (zombie)")
        } else if self.is_blocked(tid) {
            (self.thread_by_tid(tid), "S (sleeping)")
        } else {
            (self.thread_by_tid(tid), "R (running)")
        };
        let creds = self.credentials();
        let four = |ids: Ids| format!("{}\t{}\t{}\t{}", ids.real, ids.effective, ids.saved, ids.fs);
        let groups: String = creds.groups().iter().map(|g| format!("{g} ")).collect();
        let kb = |bytes: u64| format!("{:>8} kB", bytes / 1024);
        let mask = |bits: u64| format!("{bits:016x}");
        let resident = self.mm.resident_set();
        let caps = &creds.caps;
        let lines = [
            ("Name", status_name(&thread.name)),
            ("Umask", format!("{:04o}", self.umask)),
            ("State", state.into()),
            ("Tgid", ids.pid.to_string()),
            ("Pid", tid.to_string()),
            ("PPid", ids.ppid.to_string()),
            // Nothing traces: lx has no ptrace.
            ("TracerPid", "0".into()),
            ("Uid", four(creds.uid)),
            ("Gid", four(creds.gid)),
            ("Groups", groups),
            ("VmSize", kb(self.mm.mapped_bytes())),
            ("VmLck", kb(self.mm.total_locked())),
            ("VmHWM", kb(self.mm.peak_resident_bytes())),
            ("VmRSS", kb(resident.total())),
            ("RssAnon", kb(resident.anonymous)),
            ("RssFile", kb(resident.file)),
            ("RssShmem", kb(resident.shared_memory)),
            // The guest has no swap; macOS's paging is its own.
            ("VmSwap", kb(0)),
            ("Threads", self.thread_count().to_string()),
            ("SigPnd", mask(thread.signals.pending.set())),
            ("ShdPnd", mask(self.signals.pending.set())),
            ("SigBlk", mask(thread.signals.mask)),
            ("SigIgn", mask(self.signals.with_handler(Some(1)))),
            ("SigCgt", mask(self.signals.with_handler(None))),
            ("CapInh", mask(caps.inheritable)),
            ("CapPrm", mask(caps.permitted)),
            ("CapEff", mask(caps.effective)),
            ("CapBnd", mask(caps.bounding)),
            ("CapAmb", mask(caps.ambient)),
            ("NoNewPrivs", u8::from(thread.no_new_privs).to_string()),
        ];
        lines
            .iter()
            .map(|(label, value)| format!("{label}:\t{value}\n"))
            .collect()
    }

    fn maps(&self) -> Vec<u8> {
        let mut out = String::new();
        for line in self.mm.vmas().filter_map(maps_line) {
            out.push_str(&line);
            out.push('\n');
        }
        out.into_bytes()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::vma::{FileContents, Prot};

    #[derive(Debug)]
    struct Named;

    impl FileContents for Named {
        fn read_at(&self, _: u64, _: &mut [u8]) -> std::io::Result<usize> {
            Ok(0)
        }

        fn name(&self) -> &[u8] {
            b"/system/lib64/libc.so"
        }
    }

    fn vma(kind: VmaKind, prot: Prot, backing: Backing) -> Vma {
        use crate::userfaultfd::Registration;

        Vma {
            start: 0x7000_0000,
            end: 0x7000_0000 + 2 * PAGE_SIZE,
            prot,
            kind,
            backing,
            name: None,
            uffd: Registration::default(),
            fork: crate::vma::ForkAdvice::default(),
            locked: false,
        }
    }

    #[test]
    fn maps_lines_match_linux() {
        let anon = vma(VmaKind::Anonymous, Prot::RW, Backing::Anonymous);
        assert_eq!(
            maps_line(&anon).unwrap(),
            "70000000-70002000 rw-p 00000000 00:00 0 ",
            "anonymous lines end in a space"
        );
        let file = vma(
            VmaKind::File,
            Prot::RX,
            Backing::File {
                file: Arc::new(Named),
                offset: 0x3000,
            },
        );
        let line = maps_line(&file).unwrap();
        assert_eq!(
            line,
            format!(
                "{:<72} /system/lib64/libc.so",
                "70000000-70002000 r-xp 00003000 00:00 0 "
            )
        );
        assert_eq!(line.find('/'), Some(73), "names start in column 73");
        let named = Vma {
            name: Some(Arc::from("abort message")),
            ..anon.clone()
        };
        assert!(
            maps_line(&named)
                .unwrap()
                .ends_with(" [anon:abort message]")
        );
        let stack = vma(VmaKind::Stack, Prot::RW, Backing::Anonymous);
        assert!(maps_line(&stack).unwrap().ends_with(" [stack]"));
        let heap = vma(VmaKind::Heap, Prot::NONE, Backing::Anonymous);
        assert!(maps_line(&heap).unwrap().contains("---p"));
        assert!(maps_line(&vma(VmaKind::Reserved, Prot::RX, Backing::Anonymous)).is_none());
        // 48-bit addresses still leave room: names start in column 73.
        let high = Vma {
            start: 0xffff_efff_d000,
            end: 0xffff_f000_0000,
            ..file
        };
        let line = maps_line(&high).unwrap();
        assert!(line.starts_with("ffffefffd000-fffff0000000 r-xp"));
        assert_eq!(line.find('/'), Some(73));
    }

    #[test]
    fn abort_messages() {
        let (mut p, scratch) = crate::syscall::testing::process();
        assert_eq!(p.abort_message(), None);
        let text = b"Check failed: x == y";
        let size = 24 + text.len() as u64 + 1;
        let mut record = vec![0xab; 16];
        record.extend_from_slice(&size.to_le_bytes());
        record.extend_from_slice(text);
        record.push(0);
        p.mm.write_user(scratch, &record).unwrap();
        p.mm.name_anonymous(scratch, 4096, Some(&Arc::from("abort message")))
            .unwrap();
        assert_eq!(p.abort_message().as_deref(), Some("Check failed: x == y"));
        // A corrupt size shows nothing rather than garbage.
        p.mm.write_user(scratch + 16, &3u64.to_le_bytes()).unwrap();
        assert_eq!(p.abort_message(), None);
    }

    #[test]
    fn generated_files() {
        let (mut p, _) = crate::syscall::testing::process();
        let maps = String::from_utf8(p.generated_file(b"/proc/self/maps").unwrap()).unwrap();
        assert_eq!(
            maps.lines().count(),
            p.mm.vmas().filter(|v| v.kind != VmaKind::Reserved).count()
        );
        assert_eq!(
            p.generated_file(b"/proc/4242/maps").map(|m| m.len()),
            Some(maps.len())
        );
        assert_eq!(
            p.generated_file(b"/proc/4243/maps"),
            None,
            "another process"
        );
        let cpus = p
            .generated_file(b"/sys/devices/system/cpu/possible")
            .unwrap();
        assert_eq!(cpus, format!("0-{}\n", cpu_count() - 1).into_bytes());
        assert_eq!(p.generated_file(b"/proc/self/environ"), None);

        // Bionic finds the main thread's stack from field 28, scanning from
        // the last ')' as it does.
        let stat = String::from_utf8(p.generated_file(b"/proc/self/stat").unwrap()).unwrap();
        assert!(stat.starts_with("4242 ("));
        assert!(stat.ends_with('\n'));
        let after_comm = &stat[stat.rfind(')').unwrap() + 2..];
        let fields: Vec<&str> = after_comm.split_whitespace().collect();
        assert_eq!(fields.len(), 50, "fields 3 to 52");
        assert_eq!(fields[28 - 3], p.start_stack().to_string());
        assert_eq!(fields[4 - 3], "1", "ppid");
        assert_eq!(
            (fields[18 - 3], fields[19 - 3]),
            ("20", "0"),
            "priority, nice"
        );
        let main = p.thread_by_tid_mut(4242);
        main.nice = 5;
        main.name = *b"main\0\0\0\0\0\0\0\0\0\0\0\0";
        let stat = String::from_utf8(p.generated_file(b"/proc/self/stat").unwrap()).unwrap();
        let after_comm = &stat[stat.rfind(')').unwrap() + 2..];
        let fields: Vec<&str> = after_comm.split_whitespace().collect();
        assert!(stat.starts_with("4242 (main) "), "{stat}");
        assert_eq!(
            (fields[18 - 3], fields[19 - 3]),
            ("25", "5"),
            "the main thread's"
        );
        assert_eq!(p.generated_file(b"/etc/hosts"), None);
    }

    /// Fields 3 to 52 of a stat line, after the name.
    fn stat_fields(line: &[u8]) -> Vec<String> {
        let line = String::from_utf8(line.to_vec()).unwrap();
        let after_comm = &line[line.rfind(')').unwrap() + 2..];
        after_comm.split_whitespace().map(String::from).collect()
    }

    #[test]
    fn each_thread_has_its_own_stat_line() {
        let (mut p, _) = crate::syscall::testing::process();
        let other = p.add_thread(0);
        let thread = p.thread_by_tid_mut(other);
        thread.name = *b"worker\0\0\0\0\0\0\0\0\0\0";
        thread.nice = -4;
        thread.signals.mask = 0x40;
        // SIGCHLD, blocked by both threads, waits for the process.
        p.thread_by_tid_mut(4242).signals.mask = 1 << 16;
        p.thread_by_tid_mut(other).signals.mask |= 1 << 16;
        let _ = p.receive_signal(crate::syscall::SigInfo::child(
            crate::signal::Signal::SIGCHLD,
            1,
            0,
            1,
            0,
        ));
        let path = format!("/proc/self/task/{other}/stat");
        let line = p.generated_file(path.as_bytes()).unwrap();
        assert!(line.starts_with(format!("{other} (worker) ").as_bytes()));
        let fields = stat_fields(&line);
        assert_eq!(fields.len(), 50);
        assert_eq!(
            (fields[18 - 3].as_str(), fields[19 - 3].as_str()),
            ("16", "-4")
        );
        assert_eq!(fields[20 - 3], "2", "the process's thread count");
        assert_eq!(fields[31 - 3], "0", "not the process's pending signals");
        assert_eq!(fields[32 - 3], (0x40 | 1 << 16).to_string(), "its own mask");
        assert_eq!(
            p.generated_file(format!("/proc/4242/task/{other}/stat").as_bytes()),
            Some(line)
        );
        // The main thread's, and the process's, which counts its signals.
        let main = p.generated_file(b"/proc/self/task/4242/stat").unwrap();
        assert!(
            main.starts_with(b"4242 () "),
            "{}",
            String::from_utf8_lossy(&main)
        );
        let whole = stat_fields(&p.generated_file(b"/proc/self/stat").unwrap());
        assert_eq!(whole[31 - 3], (1 << 16).to_string());
        // A signal pending for the main thread and for the process is one.
        let sent = p.syscall(crate::syscall::table::nr::TGKILL, [4242, 4242, 17, 0, 0, 0]);
        assert_eq!(sent, crate::syscall::testing::ret(0));
        let whole = stat_fields(&p.generated_file(b"/proc/self/stat").unwrap());
        assert_eq!(whole[31 - 3], (1 << 16).to_string());
        // No other thread, and no other file of one.
        for missing in [
            format!("/proc/self/task/{}/stat", other + 1),
            format!("/proc/self/task/{other}/statm"),
            format!("/proc/self/task/{other}"),
            "/proc/self/task/x/stat".into(),
            "/proc/self/task//stat".into(),
        ] {
            assert_eq!(p.generated_file(missing.as_bytes()), None, "{missing}");
        }
        // Each thread still has the one SELinux context.
        let attr = format!("/proc/self/task/{other}/attr/current");
        assert!(p.generated_file(attr.as_bytes()).is_some());
    }

    /// The value of `label` in a status file.
    fn status_value(p: &Process, path: &str, label: &str) -> String {
        let text = String::from_utf8(p.generated_file(path.as_bytes()).unwrap()).unwrap();
        let mut values = text
            .lines()
            .filter_map(|l| l.strip_prefix(label)?.strip_prefix(":\t"));
        let value = values
            .next()
            .unwrap_or_else(|| panic!("no {label}: {text}"));
        assert_eq!(values.next(), None, "{label} once");
        value.to_owned()
    }

    #[test]
    fn status_describes_the_process() {
        let (mut p, scratch) = crate::syscall::testing::process();
        p.set_credentials(crate::creds::Credentials::service(
            1000,
            1001,
            &[3003, 1007],
            Some(0b101),
        ));
        p.umask = 0o77;
        p.thread_by_tid_mut(4242).name = *b"a\\b\nc\0ignored\0\0\0";
        p.thread_by_tid_mut(4242).no_new_privs = true;
        p.mm.write_user(scratch, &[1]).unwrap();
        p.mm.set_locked(scratch, PAGE_SIZE, true).unwrap();
        let text = String::from_utf8(p.generated_file(b"/proc/self/status").unwrap()).unwrap();
        assert!(text.ends_with('\n'));
        assert_eq!(
            p.generated_file(b"/proc/4242/status"),
            Some(text.clone().into_bytes())
        );
        let kb = |bytes: u64| format!("{:>8} kB", bytes / 1024);
        let set = p.mm.resident_set();
        assert!(set.anonymous >= PAGE_SIZE);
        let size: u64 =
            p.mm.vmas()
                .filter(|v| v.kind != VmaKind::Reserved)
                .map(|v| v.end - v.start)
                .sum();
        for (label, value) in [
            ("Name", "a\\\\b\\nc".to_owned()),
            ("Umask", "0077".into()),
            ("State", "R (running)".into()),
            ("Tgid", "4242".into()),
            ("Pid", "4242".into()),
            ("PPid", "1".into()),
            ("TracerPid", "0".into()),
            ("Uid", "1000\t1000\t1000\t1000".into()),
            ("Gid", "1001\t1001\t1001\t1001".into()),
            ("Groups", "1007 3003 ".into()),
            ("VmSize", kb(size)),
            ("VmLck", "       4 kB".into()),
            ("VmHWM", kb(p.mm.peak_resident_bytes())),
            ("VmRSS", kb(p.mm.resident_bytes())),
            ("RssAnon", kb(set.anonymous)),
            ("RssFile", kb(set.file)),
            ("RssShmem", kb(set.shared_memory)),
            ("VmSwap", "       0 kB".into()),
            ("Threads", "1".into()),
            ("CapInh", "0000000000000005".into()),
            ("CapPrm", "0000000000000005".into()),
            ("CapEff", "0000000000000005".into()),
            ("CapBnd", "0000000000000005".into()),
            ("CapAmb", "0000000000000005".into()),
            ("NoNewPrivs", "1".into()),
        ] {
            assert_eq!(
                status_value(&p, "/proc/self/status", label),
                value,
                "{label}"
            );
        }
        // `stat` counts the same pages.
        let stat = stat_fields(&p.generated_file(b"/proc/self/stat").unwrap());
        assert_eq!(
            stat[24 - 3],
            (p.mm.resident_bytes() / PAGE_SIZE).to_string()
        );
        assert_eq!(stat[23 - 3], size.to_string());
        assert_eq!(p.generated_file(b"/proc/4243/status"), None);
    }

    #[test]
    fn each_thread_has_its_own_status() {
        let (mut p, _) = crate::syscall::testing::process();
        let other = p.add_thread(0);
        // SIGCHLD, blocked by both threads, waits for the process, and
        // SIGUSR1 for the main thread.
        let (chld, usr1) = (1 << 16, 1 << 9);
        p.thread_by_tid_mut(4242).signals.mask = chld | usr1;
        p.thread_by_tid_mut(other).signals.mask = chld | 0x40;
        let _ = p.receive_signal(crate::syscall::SigInfo::child(
            crate::signal::Signal::SIGCHLD,
            1,
            0,
            1,
            0,
        ));
        let sent = p.syscall(crate::syscall::table::nr::TGKILL, [4242, 4242, 10, 0, 0, 0]);
        assert_eq!(sent, crate::syscall::testing::ret(0));
        let whole = "/proc/self/status".to_owned();
        let task = format!("/proc/self/task/{other}/status");
        for (path, label, value) in [
            (&whole, "Pid", "4242".to_owned()),
            (&whole, "SigPnd", format!("{usr1:016x}")),
            (&whole, "ShdPnd", format!("{chld:016x}")),
            (&whole, "SigBlk", format!("{:016x}", chld | usr1)),
            (&whole, "Threads", "2".into()),
            (&task, "Pid", other.to_string()),
            (&task, "Tgid", "4242".into()),
            (&task, "SigPnd", format!("{:016x}", 0)),
            (&task, "ShdPnd", format!("{chld:016x}")),
            (&task, "SigBlk", format!("{:016x}", chld | 0x40)),
        ] {
            assert_eq!(status_value(&p, path, label), value, "{path} {label}");
        }
        // A thread in a blocking call sleeps.
        p.block_on(&Arc::default());
        assert_eq!(status_value(&p, &whole, "State"), "S (sleeping)");
        assert_eq!(status_value(&p, &task, "State"), "R (running)");
        p.unblock();
        let missing = format!("/proc/self/task/{}/status", other + 1);
        assert_eq!(p.generated_file(missing.as_bytes()), None);
    }

    /// The fields of `/proc/meminfo`, in order: label and value.
    fn meminfo_fields(text: &str) -> Vec<(String, u64)> {
        text.lines()
            .map(|line| {
                assert!(
                    line.find(|c: char| c.is_ascii_digit()).unwrap() > 15,
                    "{line}"
                );
                let (label, rest) = line.split_once(':').unwrap();
                let value = rest.trim().trim_end_matches(" kB").parse().unwrap();
                (label.to_owned(), value)
            })
            .collect()
    }

    #[test]
    fn meminfo_counts_the_guests_ram() {
        let (p, _) = crate::syscall::testing::process();
        let text = String::from_utf8(p.generated_file(b"/proc/meminfo").unwrap()).unwrap();
        // Linux's layout: a 16-column label, an 8-column value, the unit.
        let first = text.lines().next().unwrap();
        assert_eq!(&first[..16], "MemTotal:       ");
        assert!(first.ends_with(" kB"));
        assert_eq!(first.len(), 16 + 8 + 3);
        let huge = text
            .lines()
            .find(|l| l.starts_with("HugePages_Total"))
            .unwrap();
        assert_eq!(huge, "HugePages_Total:       0");
        let fields = meminfo_fields(&text);
        assert_eq!(fields.len(), 54);
        let get = |fields: &[(String, u64)], label: &str| {
            fields.iter().find(|(l, _)| l == label).unwrap().1
        };
        let total = get(&fields, "MemTotal");
        assert_eq!(total, p.mm.ram().len() / 1024);
        let used = p.mm.ram().allocated_frames() * PAGE_SIZE / 1024;
        assert!(used > 0, "the test process has pages");
        assert_eq!(get(&fields, "MemFree"), total - used);
        assert_eq!(get(&fields, "MemAvailable"), total - used);
        for label in ["Active", "Active(anon)", "AnonPages", "Committed_AS"] {
            assert_eq!(get(&fields, label), used, "{label}");
        }
        assert_eq!(get(&fields, "CommitLimit"), total / 2);
        assert_eq!(get(&fields, "Hugepagesize"), 2048);
        assert_eq!(get(&fields, "VmallocTotal"), VMALLOC_TOTAL_KB);
        assert_eq!(get(&fields, "SwapTotal"), 0);
        // Frames handed out and given back.
        let frame = p.mm.ram().alloc_frame().unwrap();
        let after = meminfo_fields(&meminfo(p.mm.ram(), None));
        assert_eq!(get(&after, "MemFree"), total - used - 4);
        assert_eq!(get(&after, "AnonPages"), used + 4);
        p.mm.ram().free_frame(frame);
        assert_eq!(meminfo_fields(&meminfo(p.mm.ram(), None)), fields);
        if cfg!(target_os = "macos") {
            let spare = crate::platform::available_memory().expect("macOS says");
            assert!((64 << 20..1 << 40).contains(&spare), "{spare}");
        }
        // A host with less to spare is what limits them.
        let short = meminfo_fields(&meminfo(p.mm.ram(), Some(40 << 10)));
        assert_eq!(get(&short, "MemFree"), 40);
        assert_eq!(get(&short, "MemAvailable"), 40);
        assert_eq!(get(&short, "MemTotal"), total);
        assert_eq!(get(&short, "AnonPages"), used);
        let plenty = meminfo(p.mm.ram(), Some(1 << 40));
        assert_eq!(meminfo_fields(&plenty), fields);
    }
}
