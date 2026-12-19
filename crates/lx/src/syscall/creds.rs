//! The user and group ID calls: `getuid` to `setgroups`, with the rules in
//! [`crate::creds`].

use super::SysResult;
use super::table::nr;
use crate::creds::{Credentials, Ids, MAX_GROUPS};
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
        if !self.credentials().privileged() {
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
