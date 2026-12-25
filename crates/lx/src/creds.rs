//! A process's credentials: its user and group IDs and capabilities, and
//! the rules Linux's `kernel/sys.c` and `security/commoncap.c` set for
//! changing them.
//!
//! Capabilities follow the user IDs as Linux's do (`cap_emulate_setxuid`):
//! when no ID stays root, the permitted and effective sets go, unless the
//! process asked to keep them; an effective ID leaving root clears the
//! effective set, and one coming back restores it from the permitted set.
//! Files carry no capabilities and no set-user-ID bits here, so `execve`
//! gives root the bounding set and everyone else only the ambient one.

use crate::errno::Errno;

/// The value that leaves an ID unchanged, and is never an ID itself.
pub const UNCHANGED: u32 = u32::MAX;

/// Linux's `NGROUPS_MAX`.
pub const MAX_GROUPS: usize = 65536;

/// The highest capability, `CAP_CHECKPOINT_RESTORE`.
pub const CAP_LAST_CAP: u64 = 40;
/// Every capability.
pub const ALL_CAPS: u64 = (1 << (CAP_LAST_CAP + 1)) - 1;

/// Capability numbers.
pub mod cap {
    /// Change any file's owner.
    pub const CHOWN: u64 = 0;
    /// Pass file permission checks.
    pub const DAC_OVERRIDE: u64 = 1;
    /// Read and search any directory.
    pub const DAC_READ_SEARCH: u64 = 2;
    /// Act as any file's owner.
    pub const FOWNER: u64 = 3;
    /// Keep set-ID bits on change.
    pub const FSETID: u64 = 4;
    /// Signal other users' processes.
    pub const KILL: u64 = 5;
    /// Change group IDs freely.
    pub const SETGID: u64 = 6;
    /// Change user IDs freely.
    pub const SETUID: u64 = 7;
    /// Change other capability sets.
    pub const SETPCAP: u64 = 8;
    /// Mark files immutable.
    pub const LINUX_IMMUTABLE: u64 = 9;
    /// Use other processes' memory.
    pub const SYS_PTRACE: u64 = 19;
    /// Administer the system: mounts and namespaces.
    pub const SYS_ADMIN: u64 = 21;
    /// Bind ports below 1024.
    pub const NET_BIND_SERVICE: u64 = 10;
    /// Administer the network: interfaces, routes and IPsec.
    pub const NET_ADMIN: u64 = 12;
    /// Lock memory past the limit.
    pub const IPC_LOCK: u64 = 14;
    /// Raise priorities.
    pub const SYS_NICE: u64 = 23;
    /// Raise resource limits.
    pub const SYS_RESOURCE: u64 = 24;
    /// Make device files.
    pub const MKNOD: u64 = 27;
    /// Give a program file capabilities.
    pub const SETFCAP: u64 = 31;
    /// Override mandatory access control.
    pub const MAC_OVERRIDE: u64 = 32;
    /// Set timers that wake the system.
    pub const WAKE_ALARM: u64 = 35;
    /// Make BPF maps and programs.
    pub const BPF: u64 = 39;
}

/// The mask of capability `n` alone.
const fn bit(n: u64) -> u64 {
    1 << n
}

/// The capabilities that follow the filesystem user ID (`CAP_FS_MASK`).
const FS_CAPS: u64 = bit(cap::CHOWN)
    | bit(cap::DAC_OVERRIDE)
    | bit(cap::DAC_READ_SEARCH)
    | bit(cap::FOWNER)
    | bit(cap::FSETID)
    | bit(cap::LINUX_IMMUTABLE)
    | bit(cap::MKNOD)
    | bit(cap::MAC_OVERRIDE);

/// Whether `n` names a capability.
pub fn valid_cap(n: u64) -> bool {
    n <= CAP_LAST_CAP
}

/// A process's capability sets, each a mask with bit `n` for capability `n`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Capabilities {
    /// What it may take into its effective set.
    pub permitted: u64,
    /// What it may do now.
    pub effective: u64,
    /// What a root program it runs may keep.
    pub inheritable: u64,
    /// The most it, and what it runs, may ever have.
    pub bounding: u64,
    /// What any program it runs keeps.
    pub ambient: u64,
    /// Whether leaving root keeps the permitted set (`PR_SET_KEEPCAPS`).
    pub keep: bool,
}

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
    /// The capabilities.
    pub caps: Capabilities,
}

impl Credentials {
    /// A process that is user `uid` and group `gid` throughout, in no
    /// other groups, with the capabilities an `execve` would leave it:
    /// every one for root, none for anyone else.
    pub fn new(uid: u32, gid: u32) -> Self {
        let mut creds = Self {
            uid: Ids::all(uid),
            gid: Ids::all(gid),
            groups: Vec::new(),
            caps: Capabilities {
                permitted: 0,
                effective: 0,
                inheritable: 0,
                bounding: ALL_CAPS,
                ambient: 0,
                keep: false,
            },
        };
        creds.exec();
        creds
    }

    /// A service as Android's init starts one: user `uid` and group `gid`
    /// throughout, in the supplementary `groups`, and with the
    /// capabilities `capabilities` names (a set of bits), or else those an
    /// `execve` would leave it. Init gives the named set as inheritable and
    /// ambient, so that they outlast the service's `execve`, and bounds it
    /// by them.
    pub fn service(uid: u32, gid: u32, groups: &[u32], capabilities: Option<u64>) -> Self {
        let mut creds = Self::new(uid, gid);
        let mut groups = groups.to_vec();
        groups.sort_unstable();
        groups.dedup();
        creds.groups = groups;
        if let Some(set) = capabilities {
            let set = set & ALL_CAPS;
            let caps = &mut creds.caps;
            (caps.bounding, caps.inheritable, caps.ambient) = (set, set, set);
            creds.exec();
        }
        creds
    }

    /// Whether the effective set holds capability `n`.
    pub fn capable(&self, n: u64) -> bool {
        self.caps.effective & 1 << n != 0
    }

    /// Whether it is in group `gid`, for its access to files: as its
    /// filesystem group, or a supplementary one.
    pub fn in_group(&self, gid: u32) -> bool {
        self.gid.fs == gid || self.groups.contains(&gid)
    }

    /// These as `access(2)` goes by them (`access_override_creds`): the
    /// real IDs, and the capabilities that go with that user.
    pub fn for_access(&self) -> Self {
        let mut creds = self.clone();
        (creds.uid.fs, creds.gid.fs) = (self.uid.real, self.gid.real);
        creds.caps.effective = if self.uid.real == 0 {
            self.caps.permitted
        } else {
            0
        };
        creds
    }

    /// Runs a change of user IDs, then has the capabilities follow it.
    fn change_uids(
        &mut self,
        change: impl FnOnce(&mut Ids, bool) -> Result<(), Errno>,
    ) -> Result<(), Errno> {
        let old = self.uid;
        let privileged = self.capable(cap::SETUID);
        change(&mut self.uid, privileged)?;
        self.follow_uids(old);
        Ok(())
    }

    /// Linux's `cap_emulate_setxuid`, after the user IDs went from `old`.
    fn follow_uids(&mut self, old: Ids) {
        let (new, caps) = (self.uid, &mut self.caps);
        if old.holds(0) && !new.holds(0) {
            if !caps.keep {
                (caps.permitted, caps.effective) = (0, 0);
            }
            caps.ambient = 0;
        }
        if old.effective == 0 && new.effective != 0 {
            caps.effective = 0;
        }
        if old.effective != 0 && new.effective == 0 {
            caps.effective = caps.permitted;
        }
    }

    /// `setuid`.
    pub fn setuid(&mut self, id: u32) -> Result<(), Errno> {
        self.change_uids(|ids, privileged| ids.set(id, privileged))
    }

    /// `setgid`.
    pub fn setgid(&mut self, id: u32) -> Result<(), Errno> {
        let privileged = self.capable(cap::SETGID);
        self.gid.set(id, privileged)
    }

    /// `setreuid`.
    pub fn setreuid(&mut self, real: u32, effective: u32) -> Result<(), Errno> {
        self.change_uids(|ids, privileged| ids.set_re(real, effective, privileged))
    }

    /// `setregid`.
    pub fn setregid(&mut self, real: u32, effective: u32) -> Result<(), Errno> {
        let privileged = self.capable(cap::SETGID);
        self.gid.set_re(real, effective, privileged)
    }

    /// `setresuid`.
    pub fn setresuid(&mut self, real: u32, effective: u32, saved: u32) -> Result<(), Errno> {
        self.change_uids(|ids, privileged| ids.set_res(real, effective, saved, privileged))
    }

    /// `setresgid`.
    pub fn setresgid(&mut self, real: u32, effective: u32, saved: u32) -> Result<(), Errno> {
        let privileged = self.capable(cap::SETGID);
        self.gid.set_res(real, effective, saved, privileged)
    }

    /// `setfsuid`, returning the old filesystem user ID. The filesystem
    /// capabilities follow it out of root and back.
    pub fn setfsuid(&mut self, id: u32) -> u32 {
        let privileged = self.capable(cap::SETUID);
        let old = self.uid.set_fs(id, privileged);
        let caps = &mut self.caps;
        if old == 0 && self.uid.fs != 0 {
            caps.effective &= !FS_CAPS;
        }
        if old != 0 && self.uid.fs == 0 {
            caps.effective |= caps.permitted & FS_CAPS;
        }
        old
    }

    /// `setfsgid`, returning the old filesystem group ID.
    pub fn setfsgid(&mut self, id: u32) -> u32 {
        let privileged = self.capable(cap::SETGID);
        self.gid.set_fs(id, privileged)
    }

    /// `capset`: Linux's `cap_capset` rules. The inheritable set may only
    /// grow within the permitted set (or, with `CAP_SETPCAP`, the bounding
    /// set), the permitted set only shrink, and the effective set stay
    /// within the permitted one. Ambient capabilities no longer both
    /// permitted and inheritable go.
    pub fn capset(
        &mut self,
        effective: u64,
        permitted: u64,
        inheritable: u64,
    ) -> Result<(), Errno> {
        let (effective, permitted, inheritable) = (
            effective & ALL_CAPS,
            permitted & ALL_CAPS,
            inheritable & ALL_CAPS,
        );
        let old = self.caps;
        let within = |set: u64, of: u64| set & !of == 0;
        if !self.capable(cap::SETPCAP) && !within(inheritable, old.inheritable | old.permitted) {
            return Err(Errno::EPERM);
        }
        if !within(inheritable, old.inheritable | old.bounding)
            || !within(permitted, old.permitted)
            || !within(effective, permitted)
        {
            return Err(Errno::EPERM);
        }
        let caps = &mut self.caps;
        (caps.effective, caps.permitted, caps.inheritable) = (effective, permitted, inheritable);
        caps.ambient &= permitted & inheritable;
        Ok(())
    }

    /// `PR_CAPBSET_DROP`: takes capability `n` out of the bounding set,
    /// with `CAP_SETPCAP`.
    pub fn drop_bounding(&mut self, n: u64) -> Result<(), Errno> {
        if !self.capable(cap::SETPCAP) {
            return Err(Errno::EPERM);
        }
        if !valid_cap(n) {
            return Err(Errno::EINVAL);
        }
        self.caps.bounding &= !(1 << n);
        Ok(())
    }

    /// `PR_CAP_AMBIENT_RAISE`: capability `n` into the ambient set, if it
    /// is both permitted and inheritable.
    pub fn raise_ambient(&mut self, n: u64) -> Result<(), Errno> {
        let bit = 1 << n;
        if self.caps.permitted & self.caps.inheritable & bit == 0 {
            return Err(Errno::EPERM);
        }
        self.caps.ambient |= bit;
        Ok(())
    }

    /// The supplementary groups, in order.
    pub fn groups(&self) -> &[u32] {
        &self.groups
    }

    /// `setgroups`: with `CAP_SETGID` only, and sorted as Linux keeps them.
    pub fn setgroups(&mut self, mut groups: Vec<u32>) -> Result<(), Errno> {
        if !self.capable(cap::SETGID) {
            return Err(Errno::EPERM);
        }
        groups.sort_unstable();
        self.groups = groups;
        Ok(())
    }

    /// What `execve` does for a program with no set-user-ID bit or file
    /// capabilities: the saved and filesystem IDs become the effective
    /// ones; root (real or effective) is permitted its bounding and
    /// inheritable sets, and an effective root has them in effect;
    /// everyone keeps the ambient set; and keep-caps is cleared.
    pub fn exec(&mut self) {
        for ids in [&mut self.uid, &mut self.gid] {
            (ids.saved, ids.fs) = (ids.effective, ids.effective);
        }
        let caps = &mut self.caps;
        let root = if self.uid.real == 0 || self.uid.effective == 0 {
            caps.bounding | caps.inheritable
        } else {
            0
        };
        caps.permitted = root | caps.ambient;
        caps.effective = if self.uid.effective == 0 {
            caps.permitted
        } else {
            caps.ambient
        };
        caps.keep = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_service_has_its_groups_and_only_the_capabilities_it_names() {
        let artd = 1 << cap::DAC_OVERRIDE | 1 << cap::CHOWN;
        let creds = Credentials::service(1082, 1082, &[3003, 1007, 3003], Some(artd));
        assert_eq!((creds.uid, creds.gid), (Ids::all(1082), Ids::all(1082)));
        assert_eq!(creds.groups(), [1007, 3003]);
        let caps = creds.caps;
        assert_eq!(
            [
                caps.permitted,
                caps.effective,
                caps.inheritable,
                caps.ambient,
                caps.bounding
            ],
            [artd; 5]
        );
        // A root service is held to what it names.
        let root = Credentials::service(0, 0, &[], Some(1 << cap::SYS_ADMIN));
        assert!(root.capable(cap::SYS_ADMIN));
        assert!(!root.capable(cap::SETUID));
        // Naming none leaves what an execve would.
        assert_eq!(
            Credentials::service(1066, 1066, &[], None),
            Credentials::new(1066, 1066)
        );
        assert!(Credentials::service(0, 0, &[], None).capable(cap::SETUID));
        // Bits past the last capability are no capability.
        assert_eq!(
            Credentials::service(1, 1, &[], Some(u64::MAX)).caps.ambient,
            ALL_CAPS
        );
    }

    const N: u32 = UNCHANGED;

    fn ids(real: u32, effective: u32, saved: u32) -> Ids {
        Ids {
            real,
            effective,
            saved,
            fs: effective,
        }
    }

    /// Credentials with user IDs `uid`, none root, so no capabilities.
    fn creds(uid: Ids) -> Credentials {
        Credentials {
            uid,
            ..Credentials::new(1, 0)
        }
    }

    const SETUID: u64 = 1 << cap::SETUID;
    const SYS_ADMIN: u64 = 1 << cap::SYS_ADMIN;
    const CHOWN: u64 = 1 << cap::CHOWN;

    #[test]
    fn root_starts_with_every_capability_and_others_with_none() {
        let root = Credentials::new(0, 0).caps;
        assert_eq!((root.permitted, root.effective), (ALL_CAPS, ALL_CAPS));
        assert_eq!((root.inheritable, root.ambient), (0, 0));
        assert_eq!(root.bounding, ALL_CAPS);
        assert_eq!(ALL_CAPS, 0x1ff_ffff_ffff, "41 capabilities");
        let user = Credentials::new(1000, 0).caps;
        assert_eq!((user.permitted, user.effective), (0, 0));
        assert_eq!(user.bounding, ALL_CAPS);
        assert!(valid_cap(CAP_LAST_CAP) && !valid_cap(CAP_LAST_CAP + 1));
        // CAP_FS_MASK: CHOWN, DAC_OVERRIDE, DAC_READ_SEARCH, FOWNER, FSETID,
        // LINUX_IMMUTABLE, MKNOD and MAC_OVERRIDE.
        assert_eq!(FS_CAPS, 0x1_0800_021f);
    }

    #[test]
    fn capabilities_follow_the_user_ids() {
        // Leaving root in the effective ID only: back again restores them.
        let mut c = Credentials::new(0, 0);
        c.setreuid(N, 9999).unwrap();
        assert_eq!((c.caps.permitted, c.caps.effective), (ALL_CAPS, 0));
        assert!(!c.capable(cap::SETUID));
        assert_eq!(c.setuid(5), Err(Errno::EPERM));
        // Staying at a non-root ID: still none in effect.
        c.setreuid(N, 9999).unwrap();
        assert_eq!(c.caps.effective, 0);
        c.setreuid(N, 0).unwrap();
        assert_eq!(c.caps.effective, ALL_CAPS);
        // Real and saved leaving root, effective staying: all in effect.
        c.setresuid(1000, 0, 1000).unwrap();
        assert_eq!(c.caps.effective, ALL_CAPS);
        // Leaving root for good takes them, and the ambient set.
        c.caps.inheritable = SYS_ADMIN;
        c.raise_ambient(cap::SYS_ADMIN).unwrap();
        c.setresuid(1000, 1000, 1000).unwrap();
        assert_eq!(c.caps.permitted | c.caps.effective | c.caps.ambient, 0);
        // Unless it keeps them: permitted stays, effective goes as the
        // effective ID leaves root, and the ambient set goes anyway.
        let mut c = Credentials::new(0, 0);
        c.caps.keep = true;
        c.caps.inheritable = SYS_ADMIN;
        c.raise_ambient(cap::SYS_ADMIN).unwrap();
        c.setresuid(1000, 1000, 1000).unwrap();
        assert_eq!(
            (c.caps.permitted, c.caps.effective, c.caps.ambient),
            (ALL_CAPS, 0, 0)
        );
        c.capset(SETUID | SYS_ADMIN, SETUID | SYS_ADMIN, 0).unwrap();
        assert!(c.capable(cap::SYS_ADMIN));
        // CAP_SETUID decides, not the ID.
        c.setuid(77).unwrap();
        assert_eq!(c.uid, Ids::all(77));
        // A change that fails changes no capability.
        let mut c = creds(ids(1000, 2000, 3000));
        c.caps.permitted = CHOWN;
        assert_eq!(c.setuid(5), Err(Errno::EPERM));
        assert_eq!(c.caps.permitted, CHOWN);
        // Group IDs leave capabilities as they are.
        let mut c = Credentials::new(0, 0);
        c.setresgid(5, 5, 5).unwrap();
        assert_eq!(c.caps.effective, ALL_CAPS);
    }

    #[test]
    fn the_filesystem_capabilities_follow_the_filesystem_id() {
        let mut c = Credentials::new(0, 0);
        assert_eq!(c.setfsuid(1000), 0);
        assert_eq!(c.caps.effective, ALL_CAPS & !FS_CAPS);
        assert!(c.capable(cap::SETUID) && !c.capable(cap::CHOWN));
        assert!(!c.capable(cap::MAC_OVERRIDE) && !c.capable(cap::MKNOD));
        assert_eq!(c.setfsuid(0), 1000);
        assert_eq!(c.caps.effective, ALL_CAPS);
        // Coming back raises only what is permitted.
        c.setfsuid(1000);
        c.caps.permitted = CHOWN | SETUID;
        c.setfsuid(0);
        assert_eq!(c.caps.effective, (ALL_CAPS & !FS_CAPS) | CHOWN);
        // Without the ID changing, nothing does.
        let mut c = Credentials::new(0, 0);
        c.setfsuid(0);
        assert_eq!(c.caps.effective, ALL_CAPS);
        c.setfsuid(1000);
        c.caps.effective = SETUID;
        c.setfsuid(1000);
        assert_eq!(c.caps.effective, SETUID);
    }

    #[test]
    fn capset_follows_cap_capset() {
        let mut c = Credentials::new(0, 0);
        // The high bits past the last capability are ignored.
        c.capset(SETUID, SETUID | SYS_ADMIN | 1 << 50, 0).unwrap();
        assert_eq!(
            (c.caps.effective, c.caps.permitted),
            (SETUID, SETUID | SYS_ADMIN)
        );
        assert_eq!(
            c.capset(SETUID, ALL_CAPS, 0),
            Err(Errno::EPERM),
            "permitted only shrinks"
        );
        assert_eq!(
            c.capset(CHOWN, SETUID, 0),
            Err(Errno::EPERM),
            "effective within permitted"
        );
        // Without CAP_SETPCAP, the inheritable set stays within permitted.
        assert_eq!(c.capset(0, SETUID, CHOWN), Err(Errno::EPERM));
        c.capset(0, SETUID, SETUID).unwrap();
        assert_eq!(c.caps.inheritable, SETUID);
        // Both inheritable and permitted is within them.
        c.capset(0, SETUID, SETUID).unwrap();
        // With it, within the bounding set.
        let mut c = Credentials::new(0, 0);
        c.capset(1 << cap::SETPCAP, 1 << cap::SETPCAP, CHOWN)
            .unwrap();
        assert_eq!(c.caps.inheritable, CHOWN);
        c.caps.bounding = 1 << cap::SETPCAP;
        assert_eq!(
            c.capset(1 << cap::SETPCAP, 1 << cap::SETPCAP, CHOWN | SETUID),
            Err(Errno::EPERM)
        );
        // Ambient capabilities no longer permitted and inheritable go.
        let mut c = Credentials::new(0, 0);
        c.capset(ALL_CAPS, ALL_CAPS, SETUID | CHOWN).unwrap();
        c.raise_ambient(cap::SETUID).unwrap();
        c.raise_ambient(cap::CHOWN).unwrap();
        c.capset(ALL_CAPS, ALL_CAPS, CHOWN).unwrap();
        assert_eq!(c.caps.ambient, CHOWN);
        c.capset(SETUID, SETUID, CHOWN).unwrap();
        assert_eq!(c.caps.ambient, 0);
    }

    #[test]
    fn bounding_and_ambient_sets() {
        let mut c = Credentials::new(0, 0);
        c.drop_bounding(cap::SYS_ADMIN).unwrap();
        assert_eq!(c.caps.bounding, ALL_CAPS & !SYS_ADMIN);
        assert_eq!(c.drop_bounding(CAP_LAST_CAP + 1), Err(Errno::EINVAL));
        c.capset(CHOWN, ALL_CAPS, 0).unwrap();
        assert_eq!(
            c.drop_bounding(cap::CHOWN),
            Err(Errno::EPERM),
            "needs CAP_SETPCAP"
        );
        assert_eq!(
            c.drop_bounding(CAP_LAST_CAP + 1),
            Err(Errno::EPERM),
            "checked first"
        );
        // Ambient: permitted and inheritable both.
        assert_eq!(c.raise_ambient(cap::CHOWN), Err(Errno::EPERM));
        c.capset(CHOWN, ALL_CAPS, CHOWN).unwrap();
        c.raise_ambient(cap::CHOWN).unwrap();
        assert_eq!(c.caps.ambient, CHOWN);
    }

    #[test]
    fn exec_gives_root_its_bounding_set_and_others_their_ambient_one() {
        // Root comes back to every capability in the bounding set.
        let mut c = Credentials::new(0, 0);
        c.capset(0, SETUID, 0).unwrap();
        c.caps.bounding = ALL_CAPS & !SYS_ADMIN;
        c.caps.keep = true;
        c.exec();
        assert_eq!(
            (c.caps.permitted, c.caps.effective),
            (ALL_CAPS & !SYS_ADMIN, ALL_CAPS & !SYS_ADMIN)
        );
        assert!(!c.caps.keep);
        // Root only as the real ID is permitted them, but not in effect.
        let mut c = Credentials::new(0, 0);
        c.setresuid(0, 1000, 1000).unwrap();
        c.exec();
        assert_eq!((c.caps.permitted, c.caps.effective), (ALL_CAPS, 0));
        // Root's inheritable set counts beyond the bounding set.
        let mut c = Credentials::new(0, 0);
        c.capset(ALL_CAPS, ALL_CAPS, CHOWN).unwrap();
        c.caps.bounding = SETUID;
        c.exec();
        assert_eq!(c.caps.permitted, SETUID | CHOWN);
        // And within it, nothing is lost, with the ambient set or without.
        let mut c = Credentials::new(0, 0);
        c.capset(ALL_CAPS, ALL_CAPS, CHOWN).unwrap();
        c.exec();
        assert_eq!((c.caps.permitted, c.caps.effective), (ALL_CAPS, ALL_CAPS));
        c.raise_ambient(cap::CHOWN).unwrap();
        c.exec();
        assert_eq!((c.caps.permitted, c.caps.effective), (ALL_CAPS, ALL_CAPS));
        // Anyone else keeps only the ambient set.
        let mut c = Credentials::new(0, 0);
        c.caps.keep = true;
        c.capset(ALL_CAPS, ALL_CAPS, CHOWN).unwrap();
        c.raise_ambient(cap::CHOWN).unwrap();
        c.setresuid(1000, 1000, 1000).unwrap();
        c.caps.ambient = CHOWN;
        c.exec();
        assert_eq!((c.caps.permitted, c.caps.effective), (CHOWN, CHOWN));
    }

    #[test]
    fn root_drops_and_regains_root_as_zygote_does() {
        let mut c = Credentials::new(0, 0);
        c.setregid(0, 9999).unwrap();
        c.setreuid(0, 9999).unwrap();
        assert_eq!(c.uid, ids(0, 9999, 9999));
        assert_eq!(c.gid, ids(0, 9999, 9999));
        assert!(!c.capable(cap::SETUID));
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
