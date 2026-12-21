//! The credential calls: `getuid` to `setgroups`, `capget` and `capset`,
//! and `prctl`'s capability options, with the rules in [`crate::creds`].

use super::table::nr;
use super::{SysError, SysResult};
use crate::creds::{Credentials, Ids, MAX_GROUPS, cap, valid_cap};
use crate::errno::Errno;
use crate::process::Process;

/// An ID argument: `uid_t` and `gid_t` are 32 bits, so the rest is ignored.
fn id(arg: u64) -> u32 {
    (arg & 0xffff_ffff) as u32
}

/// A group list's size, an `int`: `None` if negative.
fn list_size(arg: u64) -> Option<usize> {
    usize::try_from(id(arg).cast_signed()).ok()
}

/// `capget`'s and `capset`'s header versions: one 32-bit word of each set,
/// or two.
const CAPABILITY_VERSION_1: u32 = 0x1998_0330;
const CAPABILITY_VERSION_2: u32 = 0x2007_1026;
const CAPABILITY_VERSION_3: u32 = 0x2008_0522;

const PR_GET_KEEPCAPS: u64 = 7;
const PR_SET_KEEPCAPS: u64 = 8;
const PR_CAPBSET_READ: u64 = 23;
const PR_CAPBSET_DROP: u64 = 24;
const PR_CAP_AMBIENT: u64 = 47;
const PR_CAP_AMBIENT_IS_SET: u64 = 1;
const PR_CAP_AMBIENT_RAISE: u64 = 2;
const PR_CAP_AMBIENT_LOWER: u64 = 3;
const PR_CAP_AMBIENT_CLEAR_ALL: u64 = 4;

/// Which IDs a call is about.
fn kind(credentials: &Credentials, user: bool) -> Ids {
    if user {
        credentials.uid
    } else {
        credentials.gid
    }
}

impl Process {
    /// Runs ID call `number`, or returns `None` if it is not one.
    pub(super) fn credentials_call(&mut self, number: u64, args: [u64; 3]) -> Option<SysResult> {
        let [a0, a1, a2] = args;
        let changed = |result: Result<(), Errno>| result.map(|()| 0).map_err(Into::into);
        Some(match number {
            nr::GETUID => Ok(self.credentials().uid.real.into()),
            nr::GETEUID => Ok(self.credentials().uid.effective.into()),
            nr::GETGID => Ok(self.credentials().gid.real.into()),
            nr::GETEGID => Ok(self.credentials().gid.effective.into()),
            nr::SETUID => changed(self.change_credentials(|c| c.setuid(id(a0)))),
            nr::SETGID => changed(self.change_credentials(|c| c.setgid(id(a0)))),
            nr::SETREUID => changed(self.change_credentials(|c| c.setreuid(id(a0), id(a1)))),
            nr::SETREGID => changed(self.change_credentials(|c| c.setregid(id(a0), id(a1)))),
            nr::SETRESUID => {
                changed(self.change_credentials(|c| c.setresuid(id(a0), id(a1), id(a2))))
            }
            nr::SETRESGID => {
                changed(self.change_credentials(|c| c.setresgid(id(a0), id(a1), id(a2))))
            }
            nr::GETRESUID => self.getres(true, [a0, a1, a2]),
            nr::GETRESGID => self.getres(false, [a0, a1, a2]),
            nr::SETFSUID => Ok(self.change_credentials(|c| c.setfsuid(id(a0))).into()),
            nr::SETFSGID => Ok(self.change_credentials(|c| c.setfsgid(id(a0))).into()),
            nr::GETGROUPS => self.sys_getgroups(a0, a1),
            nr::SETGROUPS => self.sys_setgroups(a0, a1),
            nr::CAPGET => self.sys_capget(a0, a1),
            nr::CAPSET => self.sys_capset(a0, a1),
            _ => return None,
        })
    }

    /// How many 32-bit words of each set a `capget` or `capset` header at
    /// `header` asks for. An unknown version is answered with the one
    /// Linux prefers, and `EINVAL`.
    fn capability_words(&mut self, header: u64) -> Result<usize, Errno> {
        let mut version = [0; 4];
        self.mm.read_user(header, &mut version)?;
        match u32::from_le_bytes(version) {
            CAPABILITY_VERSION_1 => Ok(1),
            CAPABILITY_VERSION_2 | CAPABILITY_VERSION_3 => Ok(2),
            _ => {
                self.mm
                    .write_user(header, &CAPABILITY_VERSION_3.to_le_bytes())?;
                Err(Errno::EINVAL)
            }
        }
    }

    /// The pid in a `capget` or `capset` header.
    fn capability_pid(&mut self, header: u64) -> Result<i32, Errno> {
        let mut pid = [0; 4];
        self.mm.read_user(header + 4, &mut pid)?;
        Ok(i32::from_le_bytes(pid))
    }

    /// `capget(header, data)`. With no data, it only answers the version.
    fn sys_capget(&mut self, header: u64, data: u64) -> SysResult {
        let words = match self.capability_words(header) {
            Err(Errno::EINVAL) if data == 0 => return Ok(0),
            other => other?,
        };
        if data == 0 {
            return Ok(0);
        }
        let pid = self.capability_pid(header)?;
        let own = self.ids().pid;
        match u32::try_from(pid) {
            Err(_) => return Err(Errno::EINVAL.into()),
            Ok(0) => {}
            Ok(pid) if pid == own => {}
            Ok(pid) if self.kernel().pgid(pid).is_none() => return Err(Errno::ESRCH.into()),
            Ok(_) => {
                return Err(SysError::Unsupported("capget of another process".into()));
            }
        }
        let caps = self.credentials().caps;
        let mut bytes = Vec::with_capacity(words * 12);
        for word in 0..words {
            for set in [caps.effective, caps.permitted, caps.inheritable] {
                let half = (set >> (32 * word) & 0xffff_ffff) as u32;
                bytes.extend_from_slice(&half.to_le_bytes());
            }
        }
        self.mm.write_user(data, &bytes)?;
        Ok(0)
    }

    /// `capset(header, data)`: only for the caller itself, and with the
    /// rules of [`Credentials::capset`]. Version 1 sets only the first 32
    /// capabilities, and clears the rest.
    fn sys_capset(&mut self, header: u64, data: u64) -> SysResult {
        let words = self.capability_words(header)?;
        let pid = self.capability_pid(header)?;
        if pid != 0 && u32::try_from(pid) != Ok(self.ids().pid) {
            return Err(Errno::EPERM.into());
        }
        let mut bytes = vec![0; words * 12];
        self.mm.read_user(data, &mut bytes)?;
        let mut sets = [0u64; 3];
        for (i, chunk) in bytes.as_chunks::<4>().0.iter().enumerate() {
            sets[i % 3] |= u64::from(u32::from_le_bytes(*chunk)) << (32 * (i / 3));
        }
        let [effective, permitted, inheritable] = sets;
        self.change_credentials(|c| c.capset(effective, permitted, inheritable))?;
        Ok(0)
    }

    /// `prctl`'s capability options, or `None` for another option.
    pub(super) fn capability_prctl(&mut self, option: u64, args: [u64; 4]) -> Option<SysResult> {
        let [arg2, arg3, arg4, arg5] = args;
        let changed = |result: Result<(), Errno>| result.map(|()| 0).map_err(Into::into);
        let caps = self.credentials().caps;
        Some(match option {
            PR_GET_KEEPCAPS => Ok(caps.keep.into()),
            PR_SET_KEEPCAPS if arg2 > 1 => Err(Errno::EINVAL.into()),
            PR_SET_KEEPCAPS => {
                self.change_credentials(|c| c.caps.keep = arg2 == 1);
                Ok(0)
            }
            PR_CAPBSET_READ if !valid_cap(arg2) => Err(Errno::EINVAL.into()),
            PR_CAPBSET_READ => Ok(caps.bounding >> arg2 & 1),
            PR_CAPBSET_DROP => changed(self.change_credentials(|c| c.drop_bounding(arg2))),
            PR_CAP_AMBIENT if arg2 == PR_CAP_AMBIENT_CLEAR_ALL => {
                if arg3 | arg4 | arg5 != 0 {
                    return Some(Err(Errno::EINVAL.into()));
                }
                self.change_credentials(|c| c.caps.ambient = 0);
                Ok(0)
            }
            PR_CAP_AMBIENT if !valid_cap(arg3) || arg4 | arg5 != 0 => Err(Errno::EINVAL.into()),
            PR_CAP_AMBIENT => match arg2 {
                PR_CAP_AMBIENT_IS_SET => Ok(caps.ambient >> arg3 & 1),
                PR_CAP_AMBIENT_RAISE => changed(self.change_credentials(|c| c.raise_ambient(arg3))),
                PR_CAP_AMBIENT_LOWER => {
                    self.change_credentials(|c| c.caps.ambient &= !(1 << arg3));
                    Ok(0)
                }
                _ => Err(Errno::EINVAL.into()),
            },
            _ => return None,
        })
    }

    /// `getresuid` and `getresgid`: the real, effective and saved IDs, to
    /// three addresses.
    fn getres(&mut self, user: bool, addrs: [u64; 3]) -> SysResult {
        let ids = kind(self.credentials(), user);
        for (addr, value) in addrs.into_iter().zip([ids.real, ids.effective, ids.saved]) {
            self.mm.write_user(addr, &value.to_le_bytes())?;
        }
        Ok(0)
    }

    /// `getgroups(size, list)`: the count if `size` is 0, else the groups.
    fn sys_getgroups(&mut self, size: u64, list: u64) -> SysResult {
        let size = list_size(size).ok_or(Errno::EINVAL)?;
        let groups = self.credentials().groups().to_vec();
        if size == 0 {
            return Ok(groups.len() as u64);
        }
        if size < groups.len() {
            return Err(Errno::EINVAL.into());
        }
        let bytes: Vec<u8> = groups.iter().flat_map(|g| g.to_le_bytes()).collect();
        self.mm.write_user(list, &bytes)?;
        Ok(groups.len() as u64)
    }

    /// `setgroups(size, list)`. Linux asks for privilege before the size.
    fn sys_setgroups(&mut self, size: u64, list: u64) -> SysResult {
        if !self.credentials().capable(cap::SETGID) {
            return Err(Errno::EPERM.into());
        }
        let size = list_size(size)
            .filter(|&size| size <= MAX_GROUPS)
            .ok_or(Errno::EINVAL)?;
        let mut bytes = vec![0u8; size * 4];
        self.mm.read_user(list, &mut bytes)?;
        let groups = bytes
            .as_chunks::<4>()
            .0
            .iter()
            .map(|&g| u32::from_le_bytes(g))
            .collect();
        self.change_credentials(|c| c.setgroups(groups))?;
        Ok(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syscall::testing::{err, process, ret};

    const N: u64 = u32::MAX as u64;

    fn rooted() -> (Process, u64) {
        let (mut p, scratch) = process();
        p.set_ids_for_test(0);
        (p, scratch)
    }

    fn getres(p: &mut Process, number: u64, scratch: u64) -> [u32; 3] {
        let addrs = [scratch, scratch + 4, scratch + 8];
        assert_eq!(
            p.syscall(number, [addrs[0], addrs[1], addrs[2], 0, 0, 0]),
            ret(0)
        );
        let mut bytes = [0u8; 12];
        p.mm.read_user(scratch, &mut bytes).unwrap();
        let word = |i: usize| u32::from_le_bytes(bytes[i * 4..i * 4 + 4].try_into().unwrap());
        [word(0), word(1), word(2)]
    }

    fn header(p: &mut Process, at: u64, version: u32, pid: u32) {
        let mut bytes = version.to_le_bytes().to_vec();
        bytes.extend_from_slice(&pid.to_le_bytes());
        p.mm.write_user(at, &bytes).unwrap();
    }

    fn words(p: &mut Process, at: u64, n: usize) -> Vec<u32> {
        let mut bytes = vec![0; n * 4];
        p.mm.read_user(at, &mut bytes).unwrap();
        bytes
            .as_chunks::<4>()
            .0
            .iter()
            .map(|w| u32::from_le_bytes(*w))
            .collect()
    }

    fn put_words(p: &mut Process, at: u64, words: &[u32]) {
        let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        p.mm.write_user(at, &bytes).unwrap();
    }

    fn prctl(
        p: &mut Process,
        args: [u64; 5],
    ) -> Result<crate::syscall::SyscallResult, crate::syscall::SyscallError> {
        let [a, b, c, d, e] = args;
        p.syscall(nr::PRCTL, [a, b, c, d, e, 0])
    }

    #[test]
    fn a_service_is_made_its_users_with_its_groups() {
        let (mut p, _) = rooted();
        let artd = 1 << cap::CHOWN;
        p.set_credentials(Credentials::service(1082, 1082, &[3003], Some(artd)));
        assert_eq!(p.syscall(nr::GETUID, [0; 6]), ret(1082));
        assert_eq!(p.syscall(nr::GETEGID, [0; 6]), ret(1082));
        assert_eq!((p.ids().uid, p.ids().gid), (1082, 1082), "as others see it");
        assert_eq!(p.credentials().groups(), [3003]);
        assert!(p.credentials().capable(cap::CHOWN));
    }

    #[test]
    fn system_server_keeps_the_capabilities_it_asks_for() {
        // Zygote's forkSystemServer, then the child's specialization.
        let (mut p, scratch) = rooted();
        let (hdr, data) = (scratch, scratch + 64);
        header(&mut p, hdr, CAPABILITY_VERSION_3, 0);
        assert_eq!(p.syscall(nr::CAPGET, [hdr, data, 0, 0, 0, 0]), ret(0));
        assert_eq!(
            words(&mut p, data, 7),
            [u32::MAX, u32::MAX, 0, 0x1ff, 0x1ff, 0, 0],
            "every capability effective and permitted, none past the last"
        );
        assert_eq!(prctl(&mut p, [PR_SET_KEEPCAPS, 1, 0, 0, 0]), ret(0));
        assert_eq!(prctl(&mut p, [PR_GET_KEEPCAPS, 0, 0, 0, 0]), ret(1));
        assert_eq!(
            p.syscall(nr::SETRESUID, [1000, 1000, 1000, 0, 0, 0]),
            ret(0)
        );
        assert_eq!(p.syscall(nr::CAPGET, [hdr, data, 0, 0, 0, 0]), ret(0));
        assert_eq!(
            words(&mut p, data, 6),
            [0, u32::MAX, 0, 0, 0x1ff, 0],
            "kept, not in effect"
        );
        // CAP_SYS_ADMIN (21) and CAP_SYS_RESOURCE (24) effective and permitted,
        // and CAP_WAKE_ALARM (35) only permitted.
        let low = 1 << 21 | 1 << 24;
        put_words(&mut p, data, &[low, low, 0, 0, 1 << 3, 0]);
        assert_eq!(p.syscall(nr::CAPSET, [hdr, data, 0, 0, 0, 0]), ret(0));
        assert_eq!(p.credentials().caps.effective, u64::from(low));
        assert_eq!(p.credentials().caps.permitted, u64::from(low) | 1 << 35);
        // Dropping from the bounding set takes CAP_SETPCAP, now gone.
        assert_eq!(
            prctl(&mut p, [PR_CAPBSET_DROP, 21, 0, 0, 0]),
            err(Errno::EPERM)
        );
        assert_eq!(prctl(&mut p, [PR_CAPBSET_READ, 21, 0, 0, 0]), ret(1));
        // More than it has is refused, and changes nothing.
        put_words(&mut p, data, &[u32::MAX, u32::MAX, 0, 0, 0, 0]);
        assert_eq!(
            p.syscall(nr::CAPSET, [hdr, data, 0, 0, 0, 0]),
            err(Errno::EPERM)
        );
        assert_eq!(p.credentials().caps.effective, u64::from(low));
    }

    #[test]
    fn capability_headers_follow_linux() {
        let (mut p, scratch) = rooted();
        let (hdr, data) = (scratch, scratch + 64);
        // An unknown version learns Linux's, and is refused unless probing.
        header(&mut p, hdr, 1234, 0);
        assert_eq!(
            p.syscall(nr::CAPGET, [hdr, data, 0, 0, 0, 0]),
            err(Errno::EINVAL)
        );
        assert_eq!(words(&mut p, hdr, 1), [CAPABILITY_VERSION_3]);
        header(&mut p, hdr, 1234, 0);
        assert_eq!(p.syscall(nr::CAPGET, [hdr, 0, 0, 0, 0, 0]), ret(0));
        assert_eq!(words(&mut p, hdr, 1), [CAPABILITY_VERSION_3]);
        header(&mut p, hdr, 1234, 0);
        assert_eq!(
            p.syscall(nr::CAPSET, [hdr, data, 0, 0, 0, 0]),
            err(Errno::EINVAL)
        );
        assert_eq!(words(&mut p, hdr, 1), [CAPABILITY_VERSION_3]);
        assert_eq!(
            p.syscall(nr::CAPGET, [0x10, data, 0, 0, 0, 0]),
            err(Errno::EFAULT)
        );
        assert_eq!(
            p.syscall(nr::CAPGET, [0x10, 0, 0, 0, 0, 0]),
            err(Errno::EFAULT)
        );
        // Version 1 is one word of each set; 2 is two, like 3.
        put_words(&mut p, data, &[7; 7]);
        header(&mut p, hdr, CAPABILITY_VERSION_1, 0);
        assert_eq!(p.syscall(nr::CAPGET, [hdr, data, 0, 0, 0, 0]), ret(0));
        assert_eq!(words(&mut p, data, 4), [u32::MAX, u32::MAX, 0, 7]);
        header(&mut p, hdr, CAPABILITY_VERSION_2, 0);
        assert_eq!(p.syscall(nr::CAPGET, [hdr, data, 0, 0, 0, 0]), ret(0));
        assert_eq!(
            words(&mut p, data, 7),
            [u32::MAX, u32::MAX, 0, 0x1ff, 0x1ff, 0, 7]
        );
        // Setting with version 1 clears the capabilities past 31.
        header(&mut p, hdr, CAPABILITY_VERSION_1, 0);
        put_words(&mut p, data, &[1, 1, 0]);
        assert_eq!(p.syscall(nr::CAPSET, [hdr, data, 0, 0, 0, 0]), ret(0));
        assert_eq!(p.credentials().caps.permitted, 1);
        // Its own pid, as 0 or itself; no other.
        let own = p.ids().pid;
        header(&mut p, hdr, CAPABILITY_VERSION_3, own);
        assert_eq!(p.syscall(nr::CAPGET, [hdr, data, 0, 0, 0, 0]), ret(0));
        assert_eq!(words(&mut p, data, 2), [1, 1]);
        put_words(&mut p, data, &[0; 6]);
        assert_eq!(p.syscall(nr::CAPSET, [hdr, data, 0, 0, 0, 0]), ret(0));
        assert_eq!(p.credentials().caps.permitted, 0);
        header(&mut p, hdr, CAPABILITY_VERSION_3, own + 1);
        assert_eq!(
            p.syscall(nr::CAPSET, [hdr, data, 0, 0, 0, 0]),
            err(Errno::EPERM)
        );
        assert_eq!(
            p.syscall(nr::CAPGET, [hdr, data, 0, 0, 0, 0]),
            err(Errno::ESRCH)
        );
        header(&mut p, hdr, CAPABILITY_VERSION_3, u32::MAX);
        assert_eq!(
            p.syscall(nr::CAPGET, [hdr, data, 0, 0, 0, 0]),
            err(Errno::EINVAL)
        );
        header(&mut p, hdr, CAPABILITY_VERSION_3, 0);
        assert_eq!(
            p.syscall(nr::CAPSET, [hdr, 0x10, 0, 0, 0, 0]),
            err(Errno::EFAULT)
        );
        assert_eq!(
            p.syscall(nr::CAPGET, [hdr, 0x10, 0, 0, 0, 0]),
            err(Errno::EFAULT)
        );
    }

    #[test]
    fn another_processs_capabilities_are_not_read() {
        use crate::syscall::testing::{IDS, process_of};
        let kernel = crate::kernel::Kernel::new();
        let (mut p, scratch) = process_of(&kernel, IDS, std::path::Path::new("/"));
        let other = crate::process::Identity {
            pid: IDS.pid + 1,
            ..IDS
        };
        let (other, _) = process_of(&kernel, other, std::path::Path::new("/"));
        let _other = kernel.add(other).unwrap();
        header(&mut p, scratch, CAPABILITY_VERSION_3, IDS.pid + 1);
        assert!(matches!(
            p.syscall(nr::CAPGET, [scratch, scratch + 64, 0, 0, 0, 0]),
            Err(crate::syscall::SyscallError::Unsupported(_))
        ));
        header(&mut p, scratch, CAPABILITY_VERSION_3, IDS.pid + 2);
        assert_eq!(
            p.syscall(nr::CAPGET, [scratch, scratch + 64, 0, 0, 0, 0]),
            err(Errno::ESRCH)
        );
    }

    #[test]
    fn capability_prctls_follow_linux() {
        let (mut p, _) = rooted();
        // Zygote reads the bounding set until EINVAL, dropping each.
        let mut n = 0;
        while prctl(&mut p, [PR_CAPBSET_READ, n, 0, 0, 0]) == ret(1) {
            n += 1;
        }
        assert_eq!(n, 41);
        assert_eq!(
            prctl(&mut p, [PR_CAPBSET_READ, 41, 0, 0, 0]),
            err(Errno::EINVAL)
        );
        assert_eq!(
            prctl(&mut p, [PR_CAPBSET_DROP, 41, 0, 0, 0]),
            err(Errno::EINVAL)
        );
        assert_eq!(prctl(&mut p, [PR_CAPBSET_DROP, 40, 0, 0, 0]), ret(0));
        assert_eq!(prctl(&mut p, [PR_CAPBSET_READ, 40, 0, 0, 0]), ret(0));
        assert_eq!(
            prctl(&mut p, [PR_SET_KEEPCAPS, 2, 0, 0, 0]),
            err(Errno::EINVAL)
        );
        assert_eq!(prctl(&mut p, [PR_SET_KEEPCAPS, 1, 0, 0, 0]), ret(0));
        assert_eq!(prctl(&mut p, [PR_SET_KEEPCAPS, 0, 0, 0, 0]), ret(0));
        assert_eq!(prctl(&mut p, [PR_GET_KEEPCAPS, 0, 0, 0, 0]), ret(0));
        // Ambient capabilities need to be permitted and inheritable.
        let ambient = |p: &mut Process, op: u64, n: u64| prctl(p, [PR_CAP_AMBIENT, op, n, 0, 0]);
        assert_eq!(ambient(&mut p, PR_CAP_AMBIENT_RAISE, 7), err(Errno::EPERM));
        p.change_credentials(|c| c.caps.inheritable = 1 << 7 | 1 << 6);
        assert_eq!(ambient(&mut p, PR_CAP_AMBIENT_RAISE, 7), ret(0));
        assert_eq!(ambient(&mut p, PR_CAP_AMBIENT_RAISE, 6), ret(0));
        assert_eq!(ambient(&mut p, PR_CAP_AMBIENT_IS_SET, 7), ret(1));
        assert_eq!(ambient(&mut p, PR_CAP_AMBIENT_LOWER, 7), ret(0));
        assert_eq!(ambient(&mut p, PR_CAP_AMBIENT_IS_SET, 7), ret(0));
        assert_eq!(ambient(&mut p, PR_CAP_AMBIENT_IS_SET, 6), ret(1));
        assert_eq!(
            ambient(&mut p, PR_CAP_AMBIENT_IS_SET, 41),
            err(Errno::EINVAL)
        );
        assert_eq!(ambient(&mut p, 9, 6), err(Errno::EINVAL));
        assert_eq!(
            prctl(&mut p, [PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, 6, 1, 0]),
            err(Errno::EINVAL)
        );
        assert_eq!(
            prctl(&mut p, [PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, 6, 0, 1]),
            err(Errno::EINVAL)
        );
        assert_eq!(
            prctl(&mut p, [PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 1, 0, 0]),
            err(Errno::EINVAL)
        );
        assert_eq!(
            prctl(&mut p, [PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 1, 1, 0]),
            err(Errno::EINVAL)
        );
        assert_eq!(
            prctl(&mut p, [PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 1, 1]),
            err(Errno::EINVAL)
        );
        assert_eq!(
            prctl(&mut p, [PR_CAP_AMBIENT, PR_CAP_AMBIENT_IS_SET, 6, 1, 1]),
            err(Errno::EINVAL)
        );
        assert_eq!(
            prctl(&mut p, [PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 1]),
            err(Errno::EINVAL)
        );
        assert_eq!(ambient(&mut p, PR_CAP_AMBIENT_CLEAR_ALL, 0), ret(0));
        assert_eq!(ambient(&mut p, PR_CAP_AMBIENT_IS_SET, 6), ret(0));
    }

    #[test]
    fn zygote_drops_root_and_takes_it_back() {
        let (mut p, scratch) = rooted();
        assert_eq!(p.syscall(nr::SETREGID, [0, 9999, 0, 0, 0, 0]), ret(0));
        assert_eq!(p.syscall(nr::SETREUID, [0, 9999, 0, 0, 0, 0]), ret(0));
        assert_eq!(p.syscall(nr::GETUID, [0; 6]), ret(0));
        assert_eq!(p.syscall(nr::GETEUID, [0; 6]), ret(9999));
        assert_eq!(p.syscall(nr::GETGID, [0; 6]), ret(0));
        assert_eq!(p.syscall(nr::GETEGID, [0; 6]), ret(9999));
        assert_eq!(getres(&mut p, nr::GETRESUID, scratch), [0, 9999, 9999]);
        assert_eq!(getres(&mut p, nr::GETRESGID, scratch), [0, 9999, 9999]);
        // Unprivileged now.
        assert_eq!(
            p.syscall(nr::SETGROUPS, [0, 0, 0, 0, 0, 0]),
            err(Errno::EPERM)
        );
        assert_eq!(p.syscall(nr::SETREUID, [0, 0, 0, 0, 0, 0]), ret(0));
        assert_eq!(p.syscall(nr::SETREGID, [0, 0, 0, 0, 0, 0]), ret(0));
        assert_eq!(getres(&mut p, nr::GETRESUID, scratch), [0, 0, 0]);
        assert_eq!(getres(&mut p, nr::GETRESGID, scratch), [0, 0, 0]);
    }

    #[test]
    fn an_app_takes_its_ids_for_good() {
        let (mut p, scratch) = rooted();
        assert_eq!(
            p.syscall(nr::SETRESGID, [10057, 10057, 10057, 0, 0, 0]),
            ret(0)
        );
        // Only the low 32 bits of an ID count.
        let high = 0xdead_0000_0000;
        assert_eq!(
            p.syscall(nr::SETRESUID, [high | 10057, 10057, N, 0, 0, 0]),
            ret(0)
        );
        assert_eq!(getres(&mut p, nr::GETRESUID, scratch), [10057, 10057, 0]);
        assert_eq!(getres(&mut p, nr::GETRESGID, scratch), [10057; 3]);
        assert_eq!(p.ids().uid, 10057, "the real ID, as signals show it");
        assert_eq!(p.ids().gid, 10057);
        assert_eq!(p.syscall(nr::SETUID, [0, 0, 0, 0, 0, 0]), ret(0), "saved");
        assert_eq!(p.syscall(nr::SETUID, [10057, 0, 0, 0, 0, 0]), ret(0));
        assert_eq!(
            p.syscall(nr::SETUID, [N, 0, 0, 0, 0, 0]),
            err(Errno::EINVAL)
        );
        assert_eq!(p.syscall(nr::SETUID, [5, 0, 0, 0, 0, 0]), err(Errno::EPERM));
        assert_eq!(p.syscall(nr::SETGID, [5, 0, 0, 0, 0, 0]), err(Errno::EPERM));
        assert_eq!(
            p.syscall(nr::SETRESUID, [N, N, 5, 0, 0, 0]),
            err(Errno::EPERM)
        );
        assert_eq!(
            p.syscall(nr::SETREGID, [5, N, 0, 0, 0, 0]),
            err(Errno::EPERM)
        );
        assert_eq!(
            p.syscall(nr::SETRESGID, [N, 5, N, 0, 0, 0]),
            err(Errno::EPERM)
        );
        // The filesystem IDs answer with the old one, changed or not.
        assert_eq!(p.syscall(nr::SETFSUID, [5, 0, 0, 0, 0, 0]), ret(10057));
        assert_eq!(p.syscall(nr::SETFSGID, [10057, 0, 0, 0, 0, 0]), ret(10057));
        assert_eq!(
            p.syscall(nr::GETRESUID, [0x10, scratch, scratch, 0, 0, 0]),
            err(Errno::EFAULT)
        );
        assert_eq!(
            p.syscall(nr::GETRESGID, [scratch, scratch, 0x10, 0, 0, 0]),
            err(Errno::EFAULT)
        );
    }

    #[test]
    fn root_sets_supplementary_groups() {
        let (mut p, scratch) = rooted();
        assert_eq!(p.syscall(nr::GETGROUPS, [0, 0, 0, 0, 0, 0]), ret(0));
        let groups: Vec<u8> = [3003u32, 1004, 9997]
            .iter()
            .flat_map(|g| g.to_le_bytes())
            .collect();
        p.mm.write_user(scratch, &groups).unwrap();
        assert_eq!(p.syscall(nr::SETGROUPS, [3, scratch, 0, 0, 0, 0]), ret(0));
        assert_eq!(p.syscall(nr::GETGROUPS, [0, 0, 0, 0, 0, 0]), ret(3));
        assert_eq!(
            p.syscall(nr::GETGROUPS, [2, scratch, 0, 0, 0, 0]),
            err(Errno::EINVAL),
            "too small"
        );
        let out = scratch + 64;
        p.mm.write_user(out, &[0xff; 16]).unwrap();
        assert_eq!(p.syscall(nr::GETGROUPS, [4, out, 0, 0, 0, 0]), ret(3));
        let mut bytes = [0u8; 16];
        p.mm.read_user(out, &mut bytes).unwrap();
        let sorted: Vec<u8> = [1004u32, 3003, 9997]
            .iter()
            .flat_map(|g| g.to_le_bytes())
            .chain([0xff; 4])
            .collect();
        assert_eq!(bytes.as_slice(), sorted, "sorted, and nothing past them");
        assert_eq!(
            p.syscall(nr::GETGROUPS, [N, out, 0, 0, 0, 0]),
            err(Errno::EINVAL),
            "a negative size"
        );
        assert_eq!(
            p.syscall(nr::GETGROUPS, [3, 0x10, 0, 0, 0, 0]),
            err(Errno::EFAULT)
        );
        // Sizes.
        let too_many = MAX_GROUPS as u64 + 1;
        assert_eq!(
            p.syscall(nr::SETGROUPS, [too_many, scratch, 0, 0, 0, 0]),
            err(Errno::EINVAL)
        );
        assert_eq!(
            p.syscall(nr::SETGROUPS, [N, scratch, 0, 0, 0, 0]),
            err(Errno::EINVAL)
        );
        assert_eq!(
            p.syscall(nr::SETGROUPS, [1, 0x10, 0, 0, 0, 0]),
            err(Errno::EFAULT)
        );
        assert_eq!(p.syscall(nr::GETGROUPS, [0, 0, 0, 0, 0, 0]), ret(3));
        assert_eq!(p.syscall(nr::SETGROUPS, [0, 0, 0, 0, 0, 0]), ret(0));
        assert_eq!(p.syscall(nr::GETGROUPS, [0, 0, 0, 0, 0, 0]), ret(0));
        // Without root, none may be set, whatever the size.
        assert_eq!(p.syscall(nr::SETUID, [1000, 0, 0, 0, 0, 0]), ret(0));
        assert_eq!(
            p.syscall(nr::SETGROUPS, [too_many, scratch, 0, 0, 0, 0]),
            err(Errno::EPERM)
        );
    }
}
