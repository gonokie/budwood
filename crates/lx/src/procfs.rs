//! The files under `/proc` and `/sys` that programs read to learn about
//! themselves and the machine, generated from the process's state, and
//! files the runtime provides.

use crate::errno::Errno;
use crate::fs::OpenFile;
use crate::process::Process;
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

/// Whether `rest`, after `/proc/<pid>/`, is the process's or one of its
/// threads' SELinux context: `attr/current` or `task/<tid>/attr/current`.
/// Every thread has the one context, so the thread is not checked.
fn is_attr_current(rest: &[u8]) -> bool {
    let rest = rest
        .strip_prefix(b"task/")
        .and_then(|task| {
            let digits = task.iter().take_while(|b| b.is_ascii_digit()).count();
            (digits > 0).then(|| &task[digits..])
        })
        .and_then(|after| after.strip_prefix(b"/"))
        .unwrap_or(rest);
    rest == b"attr/current"
}

impl Process {
    /// The generated or runtime-provided file at canonical guest path
    /// `path`, opened read-only, or `None` if it is not one.
    pub(crate) fn open_generated(&self, path: &[u8]) -> Option<Result<OpenFile, Errno>> {
        if let Some(host) = self.kernel().live_file(path) {
            return Some(OpenFile::from_host_path(path, &host));
        }
        let contents = self.generated_file(path)?;
        Some(OpenFile::from_contents(path, &contents))
    }

    /// Whether canonical guest path `path` is a generated or
    /// runtime-provided file.
    pub(crate) fn is_generated(&self, path: &[u8]) -> bool {
        self.kernel().live_file(path).is_some() || self.generated_file(path).is_some()
    }

    /// The contents of a generated file at canonical guest path `path`, or
    /// `None` if it is not one.
    pub(crate) fn generated_file(&self, path: &[u8]) -> Option<Vec<u8>> {
        if let Some(contents) = self.kernel().provided_file(path) {
            return Some(contents.to_vec());
        }
        let pid = self.ids().pid.to_string();
        if let Some(rest) = path
            .strip_prefix(b"/proc/self/")
            .or_else(|| path.strip_prefix(format!("/proc/{pid}/").as_bytes()))
        {
            return match rest {
                b"maps" => Some(self.maps()),
                b"stat" => Some(self.stat_line().into_bytes()),
                b"cmdline" => Some(self.cmdline().to_vec()),
                _ if is_attr_current(rest) => Some(crate::selinux::CONTEXT.to_vec()),
                _ => None,
            };
        }
        if let Some(contents) = crate::selinux::selinuxfs_file(path) {
            return Some(contents);
        }
        match path {
            b"/proc/thread-self/attr/current" => Some(crate::selinux::CONTEXT.to_vec()),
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

    /// `/proc/self/stat`: 52 fields after the name. What the runtime does
    /// not track (CPU times, fault counts, the code and data bounds) is 0,
    /// as Linux shows fields a reader may not see.
    fn stat_line(&self) -> String {
        let ids = self.ids();
        let name = self.leader_name();
        let comm_len = name.iter().position(|&b| b == 0).unwrap_or(name.len());
        let comm = String::from_utf8_lossy(&name[..comm_len]);
        let vsize: u64 = self
            .mm
            .vmas()
            .filter(|v| v.kind != VmaKind::Reserved)
            .map(|v| v.end - v.start)
            .sum();
        let nice = self.leader().nice;
        let signals = &self.signals;
        let pending = self.thread().signals.pending.set() | signals.pending.set();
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
            "0".into(),                      // 24 rss
            u64::MAX.to_string(),            // 25 rsslim
            "0".into(),
            "0".into(),                     // 26-27 startcode, endcode
            self.start_stack().to_string(), // 28 startstack
            "0".into(),
            "0".into(),                                // 29-30 kstkesp, kstkeip
            pending.to_string(),                       // 31 pending signals
            self.thread().signals.mask.to_string(),    // 32 blocked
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
        format!("{} ({comm}) {}\n", ids.pid, fields.join(" "))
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
    use crate::layout::PAGE_SIZE;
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
}
