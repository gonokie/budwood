//! `uname`, `sysinfo`, `clock_gettime` and `getrandom`.

use super::{SysError, SysResult};
use crate::clock::host_clock;
use crate::errno::Errno;
use crate::layout::to_usize;
use crate::process::Process;

/// Each `struct utsname` field is 65 bytes.
const UTS_FIELD: usize = 65;

/// The kernel release `uname` gives: a current LTS kernel, as Android 16
/// requires.
pub const KERNEL_RELEASE: &[u8] = b"6.12.0";

const GRND_NONBLOCK: u64 = 0x1;
const GRND_RANDOM: u64 = 0x2;
const GRND_INSECURE: u64 = 0x4;
/// `getentropy` returns at most 256 bytes per call.
const ENTROPY_CHUNK: usize = 256;

/// `CLOCK_PROCESS_CPUTIME_ID` and `CLOCK_THREAD_CPUTIME_ID`.
const PROCESS_CPUTIME: u64 = 2;
const THREAD_CPUTIME: u64 = 3;

impl Process {
    pub(super) fn sys_uname(&mut self, buf: u64) -> SysResult {
        let fields: [&[u8]; 6] = [
            b"Linux",
            b"localhost",
            KERNEL_RELEASE,
            b"#1 SMP",
            b"aarch64",
            b"(none)",
        ];
        let mut uts = [0u8; 6 * UTS_FIELD];
        for (slot, value) in uts.as_chunks_mut::<UTS_FIELD>().0.iter_mut().zip(fields) {
            slot[..value.len()].copy_from_slice(value);
        }
        self.mm.write_user(buf, &uts)?;
        Ok(0)
    }

    /// `sysinfo(info)`, with the memory `/proc/meminfo` shows and no swap.
    /// The load averages are 0, and the only tasks counted are the
    /// caller's threads.
    pub(super) fn sys_sysinfo(&mut self, info: u64) -> SysResult {
        let available = crate::platform::available_memory();
        let [total, _, free] = crate::procfs::ram_in_kb(self.mm.ram(), available);
        let uptime = crate::clock::now(crate::clock::CLOCK_BOOTTIME).as_secs();
        let threads = u16::try_from(self.thread_count()).unwrap_or(u16::MAX);
        let mut out = [0u8; 112];
        out[..8].copy_from_slice(&uptime.to_le_bytes());
        out[32..40].copy_from_slice(&(total * 1024).to_le_bytes());
        out[40..48].copy_from_slice(&(free * 1024).to_le_bytes());
        out[80..82].copy_from_slice(&threads.to_le_bytes());
        // Memory is counted in units of this many bytes.
        out[104..108].copy_from_slice(&1u32.to_le_bytes());
        self.mm.write_user(info, &out)?;
        Ok(0)
    }

    pub(super) fn sys_clock_gettime(&mut self, clock: u64, tp: u64) -> SysResult {
        if let PROCESS_CPUTIME | THREAD_CPUTIME = clock {
            let time = self.cpu_time();
            time.count();
            let used = if clock == THREAD_CPUTIME {
                time.thread()
            } else {
                time.process()
            };
            let mut out = [0; 16];
            out[..8].copy_from_slice(&used.as_secs().to_le_bytes());
            out[8..].copy_from_slice(&u64::from(used.subsec_nanos()).to_le_bytes());
            self.mm.write_user(tp, &out)?;
            return Ok(0);
        }
        let host = host_clock(clock).ok_or(Errno::EINVAL)?;
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: `ts` is a valid out-pointer.
        if unsafe { libc::clock_gettime(host, &mut ts) } != 0 {
            return Err(Errno::last_host().into());
        }
        let mut out = [0u8; 16];
        out[..8].copy_from_slice(&ts.tv_sec.to_le_bytes());
        out[8..].copy_from_slice(&ts.tv_nsec.to_le_bytes());
        self.mm.write_user(tp, &out)?;
        Ok(0)
    }

    pub(super) fn sys_gettimeofday(&mut self, tv: u64, tz: u64) -> SysResult {
        if tv != 0 {
            let mut ts = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            // SAFETY: `ts` is a valid out-pointer.
            if unsafe { libc::clock_gettime(libc::CLOCK_REALTIME, &mut ts) } != 0 {
                return Err(Errno::last_host().into());
            }
            let mut out = [0u8; 16];
            out[..8].copy_from_slice(&ts.tv_sec.to_le_bytes());
            out[8..].copy_from_slice(&(ts.tv_nsec / 1000).to_le_bytes());
            self.mm.write_user(tv, &out)?;
        }
        if tz != 0 {
            // `struct timezone` is obsolete; Linux reports UTC unless told
            // otherwise.
            self.mm.write_user(tz, &[0u8; 8])?;
        }
        Ok(0)
    }

    pub(super) fn sys_getrandom(&mut self, buf: u64, len: u64, flags: u64) -> SysResult {
        if flags & !(GRND_NONBLOCK | GRND_RANDOM | GRND_INSECURE) != 0
            || flags & (GRND_RANDOM | GRND_INSECURE) == GRND_RANDOM | GRND_INSECURE
        {
            return Err(Errno::EINVAL.into());
        }
        // Linux returns at most INT_MAX bytes per call.
        let len = len.min(i32::MAX as u64);
        let mut chunk = [0u8; ENTROPY_CHUNK];
        let mut done = 0u64;
        while done < len {
            let n = ENTROPY_CHUNK.min(to_usize(len - done));
            // SAFETY: `chunk` is valid for `n <= 256` bytes, getentropy's limit.
            if unsafe { libc::getentropy(chunk.as_mut_ptr().cast(), n) } != 0 {
                return Err(Errno::last_host().into());
            }
            let copied = buf
                .checked_add(done)
                .ok_or(Errno::EFAULT)
                .and_then(|addr| self.mm.write_user(addr, &chunk[..n]));
            match copied {
                Ok(()) => done += n as u64,
                Err(_) if done > 0 => break,
                Err(errno) => return Err(SysError::Errno(errno)),
            }
        }
        Ok(done)
    }
}

#[cfg(test)]
mod tests {
    use crate::errno::Errno;
    use crate::syscall::SyscallResult;
    use crate::syscall::table::nr;
    use crate::syscall::testing::process;

    fn ok(result: Result<SyscallResult, crate::syscall::SyscallError>) -> u64 {
        match result {
            Ok(SyscallResult::Return(value)) => value,
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn uname_reports_linux_aarch64() {
        let (mut p, scratch) = process();
        assert_eq!(ok(p.syscall(nr::UNAME, [scratch, 0, 0, 0, 0, 0])), 0);
        let mut uts = [0u8; 390];
        p.mm.read_user(scratch, &mut uts).unwrap();
        assert_eq!(&uts[..6], b"Linux\0");
        assert_eq!(&uts[4 * 65..4 * 65 + 8], b"aarch64\0");
        assert_eq!(
            ok(p.syscall(nr::UNAME, [0x10, 0, 0, 0, 0, 0])),
            Errno::EFAULT.as_syscall_return()
        );
    }

    #[test]
    fn sysinfo_gives_memory_and_uptime() {
        let (mut p, scratch) = process();
        p.add_thread(0);
        // So that the answer takes no memory of its own.
        p.mm.write_user(scratch, &[0xff; 112]).unwrap();
        let uptime = || crate::clock::now(crate::clock::CLOCK_BOOTTIME).as_secs();
        let before = uptime();
        assert_eq!(ok(p.syscall(nr::SYSINFO, [scratch, 0, 0, 0, 0, 0])), 0);
        let mut info = [0u8; 112];
        p.mm.read_user(scratch, &mut info).unwrap();
        let words = info.as_chunks::<8>().0;
        let words: Vec<u64> = words.iter().map(|w| u64::from_le_bytes(*w)).collect();
        assert!((before..=uptime()).contains(&words[0]));
        let total = p.mm.ram().len() / 64 * 63;
        let used = p.mm.ram().allocated_frames() * crate::layout::PAGE_SIZE;
        // The test's few MiB are fewer than the host has to spare.
        assert_eq!(words[1..4], [0; 3]);
        assert_eq!(words[4..6], [total, total - used]);
        assert_eq!(words[6..], [0, 0, 0, 0, 2, 0, 0, 1]);
        assert_eq!(
            ok(p.syscall(nr::SYSINFO, [0x10, 0, 0, 0, 0, 0])),
            Errno::EFAULT.as_syscall_return()
        );
    }

    #[test]
    fn clocks_are_mapped_and_monotonic() {
        let (mut p, scratch) = process();
        let read = |p: &mut crate::process::Process, clock: u64| {
            assert_eq!(
                ok(p.syscall(nr::CLOCK_GETTIME, [clock, scratch, 0, 0, 0, 0])),
                0,
                "clock {clock}"
            );
            let mut ts = [0u8; 16];
            p.mm.read_user(scratch, &mut ts).unwrap();
            let sec = i64::from_le_bytes(ts[..8].try_into().unwrap());
            let nsec = i64::from_le_bytes(ts[8..].try_into().unwrap());
            assert!((0..1_000_000_000).contains(&nsec));
            sec as i128 * 1_000_000_000 + nsec as i128
        };
        for clock in 0..=7 {
            read(&mut p, clock);
        }
        assert!(
            read(&mut p, 0) > 1_700_000_000 * 1_000_000_000,
            "REALTIME is wall-clock time"
        );
        let a = read(&mut p, 1);
        let b = read(&mut p, 1);
        assert!(b >= a, "MONOTONIC never goes backwards");
        assert_eq!(
            ok(p.syscall(nr::CLOCK_GETTIME, [8, scratch, 0, 0, 0, 0])),
            Errno::EINVAL.as_syscall_return()
        );
        assert_eq!(
            ok(p.syscall(nr::CLOCK_GETTIME, [1, 0x10, 0, 0, 0, 0])),
            Errno::EFAULT.as_syscall_return()
        );
    }

    #[test]
    fn gettimeofday_agrees_with_realtime() {
        let (mut p, scratch) = process();
        p.mm.write_user(scratch + 16, &[0xff; 8]).unwrap();
        assert_eq!(
            ok(p.syscall(nr::GETTIMEOFDAY, [scratch, scratch + 16, 0, 0, 0, 0])),
            0
        );
        let mut tv = [0u8; 16];
        p.mm.read_user(scratch, &mut tv).unwrap();
        let sec = i64::from_le_bytes(tv[..8].try_into().unwrap());
        let usec = i64::from_le_bytes(tv[8..].try_into().unwrap());
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert!((sec - i64::try_from(now).unwrap()).abs() <= 1);
        assert!((0..1_000_000).contains(&usec));
        let mut tz = [0xffu8; 8];
        p.mm.read_user(scratch + 16, &mut tz).unwrap();
        assert_eq!(tz, [0; 8]);
        assert_eq!(ok(p.syscall(nr::GETTIMEOFDAY, [0, 0, 0, 0, 0, 0])), 0);
        assert_eq!(
            ok(p.syscall(nr::GETTIMEOFDAY, [0x10, 0, 0, 0, 0, 0])),
            Errno::EFAULT.as_syscall_return()
        );
    }

    #[test]
    fn getrandom_fills_and_validates() {
        let (mut p, scratch) = process();
        assert_eq!(
            ok(p.syscall(nr::GETRANDOM, [scratch, 1000, 0, 0, 0, 0])),
            1000
        );
        let mut bytes = [0u8; 1000];
        p.mm.read_user(scratch, &mut bytes).unwrap();
        assert!(bytes.iter().any(|&b| b != 0));
        assert_eq!(
            ok(p.syscall(nr::GETRANDOM, [scratch, 8, 0x8, 0, 0, 0])),
            Errno::EINVAL.as_syscall_return()
        );
        assert_eq!(
            ok(p.syscall(nr::GETRANDOM, [scratch, 8, 0x6, 0, 0, 0])),
            Errno::EINVAL.as_syscall_return()
        );
        assert_eq!(
            ok(p.syscall(nr::GETRANDOM, [0x10, 8, 0, 0, 0, 0])),
            Errno::EFAULT.as_syscall_return()
        );
        // A buffer running off the end of the mapping gives a short read.
        let tail = scratch + 16 * 4096 - 300;
        assert_eq!(ok(p.syscall(nr::GETRANDOM, [tail, 1000, 0, 0, 0, 0])), 256);
    }
}
