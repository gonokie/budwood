//! A process's credentials: its user and group IDs, and the rules Linux's
//! `kernel/sys.c` sets for changing them.
//!
//! Privilege is an effective user ID of 0. With no capabilities set by the
//! program itself, that is how Linux's capabilities follow the IDs
//! (`cap_emulate_setxuid`): leaving uid 0 clears the effective set, and
//! only a process that keeps 0 as a real or saved ID can return to it.

use crate::errno::Errno;

/// The value that leaves an ID unchanged, and is never an ID itself.
pub const UNCHANGED: u32 = u32::MAX;

/// Linux's `NGROUPS_MAX`.
pub const MAX_GROUPS: usize = 65536;

/// One kind of ID: a user's or a group's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ids {
    /// Who the process is (`getuid`), as signals and process lists show.
    pub real: u32,
    /// Who it acts as (`geteuid`).
    pub effective: u32,
    /// An effective ID it may take back (`getresuid`'s third).
    pub saved: u32,
    /// Who it accesses files as (`setfsuid`).
    pub fs: u32,
}

impl Ids {
    /// Every ID `id`.
    pub fn all(id: u32) -> Self {
        Self {
            real: id,
            effective: id,
            saved: id,
            fs: id,
        }
    }

    /// Whether an unprivileged process may take `id`: its real, effective
    /// or saved ID.
    fn holds(self, id: u32) -> bool {
        [self.real, self.effective, self.saved].contains(&id)
    }

    /// `setuid(id)`: every ID if privileged, else only the effective (and
    /// filesystem) ID, to the real or saved one.
    fn set(&mut self, id: u32, privileged: bool) -> Result<(), Errno> {
        if id == UNCHANGED {
            return Err(Errno::EINVAL);
        }
        if privileged {
            *self = Self::all(id);
        } else if id == self.real || id == self.saved {
            (self.effective, self.fs) = (id, id);
        } else {
            return Err(Errno::EPERM);
        }
        Ok(())
    }

    /// `setreuid(real, effective)`. The saved ID follows the effective one
    /// when the real ID is set, or the effective ID set to another.
    fn set_re(&mut self, real: u32, effective: u32, privileged: bool) -> Result<(), Errno> {
        let old = *self;
        if real != UNCHANGED {
            if !privileged && real != old.real && real != old.effective {
                return Err(Errno::EPERM);
            }
            self.real = real;
        }
        if effective != UNCHANGED {
            if !privileged && !old.holds(effective) {
                *self = old;
                return Err(Errno::EPERM);
            }
            self.effective = effective;
        }
        if real != UNCHANGED || (effective != UNCHANGED && effective != old.real) {
            self.saved = self.effective;
        }
        self.fs = self.effective;
        Ok(())
    }

    /// `setresuid(real, effective, saved)`: each to one of the three, if
    /// unprivileged.
    fn set_res(
        &mut self,
        real: u32,
        effective: u32,
        saved: u32,
        privileged: bool,
    ) -> Result<(), Errno> {
        let ids = [real, effective, saved];
        if !privileged && ids.iter().any(|&id| id != UNCHANGED && !self.holds(id)) {
            return Err(Errno::EPERM);
        }
        let keep = |new: u32, old: u32| if new == UNCHANGED { old } else { new };
        self.real = keep(real, self.real);
        self.effective = keep(effective, self.effective);
        self.saved = keep(saved, self.saved);
        self.fs = self.effective;
        Ok(())
    }

    /// `setfsuid(id)`, returning the old filesystem ID whether or not it
    /// changes.
    fn set_fs(&mut self, id: u32, privileged: bool) -> u32 {
        let old = self.fs;
        if id != UNCHANGED && (privileged || self.holds(id) || id == old) {
            self.fs = id;
        }
        old
    }
}

/// A process's user and group IDs and supplementary groups.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Credentials {
    /// The user IDs.
    pub uid: Ids,
    /// The group IDs.
    pub gid: Ids,
    /// The supplementary groups, sorted.
    groups: Vec<u32>,
}

impl Credentials {
    /// A process that is user `uid` and group `gid` throughout, in no
    /// other groups.
    pub fn new(uid: u32, gid: u32) -> Self {
        Self {
            uid: Ids::all(uid),
            gid: Ids::all(gid),
            groups: Vec::new(),
        }
    }

    /// Whether the process may change its IDs freely: effective root.
    pub fn privileged(&self) -> bool {
        self.uid.effective == 0
    }

    /// `setuid`.
    pub fn setuid(&mut self, id: u32) -> Result<(), Errno> {
        let privileged = self.privileged();
        self.uid.set(id, privileged)
    }

    /// `setgid`.
    pub fn setgid(&mut self, id: u32) -> Result<(), Errno> {
        let privileged = self.privileged();
        self.gid.set(id, privileged)
    }

    /// `setreuid`.
    pub fn setreuid(&mut self, real: u32, effective: u32) -> Result<(), Errno> {
        let privileged = self.privileged();
        self.uid.set_re(real, effective, privileged)
    }

    /// `setregid`.
    pub fn setregid(&mut self, real: u32, effective: u32) -> Result<(), Errno> {
        let privileged = self.privileged();
        self.gid.set_re(real, effective, privileged)
    }

    /// `setresuid`.
    pub fn setresuid(&mut self, real: u32, effective: u32, saved: u32) -> Result<(), Errno> {
        let privileged = self.privileged();
        self.uid.set_res(real, effective, saved, privileged)
    }

    /// `setresgid`.
    pub fn setresgid(&mut self, real: u32, effective: u32, saved: u32) -> Result<(), Errno> {
        let privileged = self.privileged();
        self.gid.set_res(real, effective, saved, privileged)
    }

    /// `setfsuid`, returning the old filesystem user ID.
    pub fn setfsuid(&mut self, id: u32) -> u32 {
        let privileged = self.privileged();
        self.uid.set_fs(id, privileged)
    }

    /// `setfsgid`, returning the old filesystem group ID.
    pub fn setfsgid(&mut self, id: u32) -> u32 {
        let privileged = self.privileged();
        self.gid.set_fs(id, privileged)
    }

    /// The supplementary groups, in order.
    pub fn groups(&self) -> &[u32] {
        &self.groups
    }

    /// `setgroups`: root only, and sorted as Linux keeps them.
    pub fn setgroups(&mut self, mut groups: Vec<u32>) -> Result<(), Errno> {
        if !self.privileged() {
            return Err(Errno::EPERM);
        }
        groups.sort_unstable();
        self.groups = groups;
        Ok(())
    }

    /// What `execve` does to the IDs of a program that is not set-user-ID:
    /// the saved and filesystem IDs become the effective ones.
    pub fn exec(&mut self) {
        for ids in [&mut self.uid, &mut self.gid] {
            (ids.saved, ids.fs) = (ids.effective, ids.effective);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const N: u32 = UNCHANGED;

    fn ids(real: u32, effective: u32, saved: u32) -> Ids {
        Ids {
            real,
            effective,
            saved,
            fs: effective,
        }
    }

    fn creds(uid: Ids) -> Credentials {
        Credentials {
            uid,
            ..Credentials::new(0, 0)
        }
    }

    #[test]
    fn root_drops_and_regains_root_as_zygote_does() {
        let mut c = Credentials::new(0, 0);
        c.setregid(0, 9999).unwrap();
        c.setreuid(0, 9999).unwrap();
        assert_eq!(c.uid, ids(0, 9999, 9999));
        assert_eq!(c.gid, ids(0, 9999, 9999));
        assert!(!c.privileged());
        // The real ID is still root, so root may be taken back.
        c.setreuid(0, 0).unwrap();
        c.setregid(0, 0).unwrap();
        assert_eq!((c.uid, c.gid), (Ids::all(0), Ids::all(0)));
    }

    #[test]
    fn setuid_sets_all_ids_only_when_privileged() {
        let mut c = Credentials::new(0, 0);
        c.setuid(1000).unwrap();
        assert_eq!(c.uid, Ids::all(1000));
        assert_eq!(c.setuid(0), Err(Errno::EPERM), "root is gone");
        // Unprivileged, only to the real or saved ID, and only the effective.
        let mut c = creds(ids(1000, 2000, 3000));
        c.setuid(3000).unwrap();
        assert_eq!(c.uid, ids(1000, 3000, 3000));
        c.setuid(1000).unwrap();
        assert_eq!(c.uid, ids(1000, 1000, 3000));
        assert_eq!(c.setuid(2000), Err(Errno::EPERM));
        assert_eq!(c.setuid(N), Err(Errno::EINVAL));
        assert_eq!(Credentials::new(0, 0).setuid(N), Err(Errno::EINVAL));
        // A group change asks the user's privilege, not the group's.
        let mut c = Credentials::new(1000, 0);
        assert_eq!(c.setgid(5), Err(Errno::EPERM));
        c.setgid(0).unwrap();
        let mut c = Credentials::new(0, 1000);
        c.setgid(5).unwrap();
        assert_eq!(c.gid, Ids::all(5));
    }

    #[test]
    fn setreuid_follows_linux() {
        let mut c = creds(ids(1000, 2000, 3000));
        // The real ID may become the effective one; the saved follows.
        c.setreuid(2000, N).unwrap();
        assert_eq!(c.uid, ids(2000, 2000, 2000));
        let mut c = creds(ids(1000, 2000, 3000));
        assert_eq!(c.setreuid(3000, N), Err(Errno::EPERM), "not to the saved");
        // The effective ID may be any of the three. To the real one, the
        // saved ID stays; to another, it follows.
        c.setreuid(N, 1000).unwrap();
        assert_eq!(c.uid, ids(1000, 1000, 3000));
        c.setreuid(N, 3000).unwrap();
        assert_eq!(c.uid, ids(1000, 3000, 3000));
        assert_eq!(c.setreuid(N, 4000), Err(Errno::EPERM));
        // A failing effective ID leaves the real one as it was.
        let mut c = creds(ids(1000, 2000, 3000));
        assert_eq!(c.setreuid(2000, 4000), Err(Errno::EPERM));
        assert_eq!(c.uid, ids(1000, 2000, 3000));
        // Neither changes nothing.
        c.setreuid(N, N).unwrap();
        assert_eq!(c.uid, ids(1000, 2000, 3000));
        // Root may pick any.
        let mut c = Credentials::new(0, 0);
        c.setreuid(5, 6).unwrap();
        assert_eq!(c.uid, ids(5, 6, 6));
        // The filesystem ID follows the effective one.
        let mut c = creds(Ids {
            fs: 7,
            ..ids(1000, 2000, 3000)
        });
        c.setreuid(N, 1000).unwrap();
        assert_eq!(c.uid.fs, 1000);
    }

    #[test]
    fn setresuid_picks_among_the_three() {
        let mut c = creds(ids(1000, 2000, 3000));
        c.setresuid(3000, 1000, 2000).unwrap();
        assert_eq!(c.uid, ids(3000, 1000, 2000));
        c.setresuid(N, N, 3000).unwrap();
        assert_eq!(c.uid, ids(3000, 1000, 3000));
        for bad in [[4000, N, N], [N, 4000, N], [N, N, 4000]] {
            assert_eq!(c.setresuid(bad[0], bad[1], bad[2]), Err(Errno::EPERM));
        }
        assert_eq!(c.uid, ids(3000, 1000, 3000));
        let mut c = Credentials::new(0, 0);
        c.setresgid(1, 2, 3).unwrap();
        assert_eq!(c.gid, ids(1, 2, 3));
        c.setresuid(4, 5, 6).unwrap();
        assert_eq!(c.uid, ids(4, 5, 6));
        assert_eq!(c.setresgid(0, N, N), Err(Errno::EPERM));
    }

    #[test]
    fn setfsuid_returns_the_old_id_either_way() {
        let mut c = creds(ids(1000, 2000, 3000));
        assert_eq!(c.setfsuid(3000), 2000);
        assert_eq!(c.setfsuid(4000), 3000, "refused, but answered");
        assert_eq!(c.uid.fs, 3000);
        assert_eq!(c.setfsuid(N), 3000);
        assert_eq!(c.uid.fs, 3000);
        let mut c = Credentials::new(0, 0);
        assert_eq!(c.setfsgid(77), 0);
        assert_eq!(c.gid.fs, 77);
        assert_eq!(c.setfsgid(78), 77, "root sets any");
        assert_eq!(c.setfsgid(N), 78);
    }

    #[test]
    fn groups_are_sorted_and_root_only() {
        let mut c = Credentials::new(0, 0);
        c.setgroups(vec![3003, 1004, 9997]).unwrap();
        assert_eq!(c.groups(), [1004, 3003, 9997]);
        c.setuid(10000).unwrap();
        assert_eq!(c.setgroups(vec![]), Err(Errno::EPERM));
        assert_eq!(c.groups(), [1004, 3003, 9997]);
    }

    #[test]
    fn exec_makes_the_saved_id_the_effective_one() {
        let mut c = Credentials {
            gid: Ids {
                fs: 9,
                ..ids(1, 2, 3)
            },
            ..creds(ids(1000, 2000, 3000))
        };
        c.exec();
        assert_eq!(c.uid, ids(1000, 2000, 2000));
        assert_eq!(c.gid, ids(1, 2, 2));
    }
}
