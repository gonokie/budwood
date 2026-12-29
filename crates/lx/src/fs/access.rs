//! Who may use a file, who may change it or its folder, and who owns a new
//! one.
//!
//! With an image root, every file is the host user's on the host, whoever
//! owns it in the guest, so the host's own checks say nothing about the
//! guest's users. These follow Linux's `fs/namei.c` instead: a file's
//! owner, group and mode decide, and then capabilities, for the file and
//! for every folder on the way to it. The host still
//! checks what passes. Without one, guest users are host users, and the
//! host's checks are the right ones.

use std::ffi::CString;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::Path;

use super::file::{OpenFlags, host_stat};
use super::ids::IdMap;
use super::owner::{self, chown_path, guest_owner};
use super::xattr;
use crate::creds::{Credentials, cap};
use crate::errno::Errno;
use crate::platform::{XattrTarget, stat_fields};

/// To run a file, or search a directory (`X_OK`).
pub(crate) const EXEC: u32 = 1;
/// To write (`W_OK`).
pub(crate) const WRITE: u32 = 2;
/// To read (`R_OK`).
pub(crate) const READ: u32 = 4;

/// The ID that leaves an owner unchanged in `chown`.
const UNCHANGED: u32 = u32::MAX;
/// The set-user-ID, set-group-ID and sticky bits of a mode.
const SET_UID: u32 = 0o4000;
const SET_GID: u32 = 0o2000;
const STICKY: u32 = 0o1000;
/// The bit that lets a file's group run it.
const GROUP_EXEC: u32 = 0o010;

/// The bits of a mode that give a file's type (`S_IFMT`).
const FILE_TYPE: u32 = 0o170_000;
/// A directory's (`S_IFDIR`).
const DIRECTORY: u32 = 0o040_000;
/// A regular file's (`S_IFREG`).
const REGULAR: u32 = 0o100_000;

/// The guest owner of the host file at `host`, which `st` describes.
fn owner_of(ids: IdMap, host: &Path, st: &libc::stat) -> Result<(u32, u32), Errno> {
    let path = CString::new(host.as_os_str().as_bytes()).map_err(|_| Errno::EINVAL)?;
    Ok(guest_owner(
        ids,
        XattrTarget::Path(&path),
        (st.st_uid, st.st_gid),
    ))
}

/// Whether `who` may use a file of `owner` with `mode` (its type
/// included) in every way `want` asks (`generic_permission`).
fn permits(who: &Credentials, owner: (u32, u32), mode: u32, want: u32) -> bool {
    let class = if who.uid.fs == owner.0 {
        mode >> 6
    } else if who.in_group(owner.1) {
        mode >> 3
    } else {
        mode
    };
    if want & !class & 0o7 == 0 {
        return true;
    }
    let directory = mode & FILE_TYPE == DIRECTORY;
    // Someone must be able to run a file for a capability to.
    let overridable = directory || want & EXEC == 0 || mode & 0o111 != 0;
    let searched = if directory {
        want & WRITE == 0
    } else {
        want == READ
    };
    overridable && who.capable(cap::DAC_OVERRIDE) || searched && who.capable(cap::DAC_READ_SEARCH)
}

/// Checks that `who` may use what is at `host` as `want(st)` asks. A link
/// there passes, as anyone may use one, and so does nothing at all: the
/// host says what is wrong with those.
fn check_as(
    ids: IdMap,
    who: &Credentials,
    host: &Path,
    want: impl FnOnce(&libc::stat) -> u32,
) -> Result<(), Errno> {
    if ids == IdMap::Identity {
        return Ok(());
    }
    let Ok(st) = host_stat(host, false) else {
        return Ok(());
    };
    let want = want(&st);
    if want == 0 || st.st_mode & libc::S_IFMT == libc::S_IFLNK {
        return Ok(());
    }
    if permits(who, owner_of(ids, host, &st)?, stat_fields(&st).1, want) {
        Ok(())
    } else {
        Err(Errno::EACCES)
    }
}

/// Checks that `who` may use the file at `host` in every way `want` (of
/// [`READ`], [`WRITE`] and [`EXEC`]) asks.
pub(crate) fn check(ids: IdMap, who: &Credentials, host: &Path, want: u32) -> Result<(), Errno> {
    check_as(ids, who, host, |_| want)
}

/// Checks that `who` may open the file at `host` with `flags`. An open
/// that fails whoever asks passes, for the host to say why. Returns whether
/// it is a named pipe, which is not to be opened on the host.
pub(crate) fn check_open(
    ids: IdMap,
    who: &Credentials,
    host: &Path,
    flags: OpenFlags,
) -> Result<bool, Errno> {
    let is_fifo = |st: &libc::stat| st.st_mode & libc::S_IFMT == libc::S_IFIFO;
    if ids == IdMap::Identity {
        let fifo = host_stat(host, false).is_ok_and(|st| is_fifo(&st));
        let exclusive = flags.has(OpenFlags::CREAT) && flags.has(OpenFlags::EXCL);
        if fifo && !exclusive && !flags.has(OpenFlags::DIRECTORY) {
            host_allows(host, open_wants(flags))?;
        }
        return Ok(fifo);
    }
    let mut fifo = false;
    check_as(ids, who, host, |st| {
        fifo = is_fifo(st);
        let directory = st.st_mode & libc::S_IFMT == libc::S_IFDIR;
        let want = open_wants(flags);
        let exclusive = flags.has(OpenFlags::CREAT) && flags.has(OpenFlags::EXCL);
        let fails = if exclusive {
            true
        } else if directory {
            want & WRITE != 0
        } else {
            flags.has(OpenFlags::DIRECTORY)
        };
        if fails { 0 } else { want }
    })?;
    Ok(fifo)
}

/// Checks that the host lets its user do `want` with the file at `host`.
fn host_allows(host: &Path, want: u32) -> Result<(), Errno> {
    let path = CString::new(host.as_os_str().as_bytes()).map_err(|_| Errno::EINVAL)?;
    let want = want.cast_signed();
    // SAFETY: the path is NUL-terminated.
    match unsafe { libc::faccessat(libc::AT_FDCWD, path.as_ptr(), want, libc::AT_EACCESS) } {
        0 => Ok(()),
        _ => Err(Errno::last_host()),
    }
}

/// What an open with `flags` needs of a file that is there.
fn open_wants(flags: OpenFlags) -> u32 {
    if flags.has(OpenFlags::PATH) {
        return 0;
    }
    let want = match flags.access() {
        OpenFlags::RDONLY => READ,
        OpenFlags::WRONLY => WRITE,
        // 3 asks for both too, and gives neither.
        _ => READ + WRITE,
    };
    if flags.has(OpenFlags::TRUNC) {
        want | WRITE
    } else {
        want
    }
}

/// Checks that `who` may look a name up in the directory at `host`, which
/// `meta` describes (`may_lookup`).
pub(crate) fn check_search(
    ids: IdMap,
    who: &Credentials,
    host: &Path,
    meta: &std::fs::Metadata,
) -> Result<(), Errno> {
    let mode = meta.mode();
    // Every lookup passes here, several times over. Whose the directory is
    // takes another call to the host, and mostly does not matter.
    if mode & 0o111 == 0o111 || who.capable(cap::DAC_OVERRIDE) || who.capable(cap::DAC_READ_SEARCH)
    {
        return Ok(());
    }
    let path = CString::new(host.as_os_str().as_bytes()).map_err(|_| Errno::EINVAL)?;
    let owner = guest_owner(ids, XattrTarget::Path(&path), (meta.uid(), meta.gid()));
    if permits(who, owner, mode, EXEC) {
        Ok(())
    } else {
        Err(Errno::EACCES)
    }
}

/// Whether user `uid` owns what is at `host`.
pub(crate) fn belongs_to(ids: IdMap, host: &Path, uid: u32) -> bool {
    matches!(attributes_at(ids, host), Ok(Some(((owner, _), _))) if owner == uid)
}

/// A file's guest owner, and its mode with its type.
type Attributes = ((u32, u32), u32);

/// The [`Attributes`] of the host file `target`.
fn attributes(ids: IdMap, target: XattrTarget<'_>) -> Result<Attributes, Errno> {
    let st = owner::stat(target)?;
    let owner = guest_owner(ids, target, (st.st_uid, st.st_gid));
    Ok((owner, stat_fields(&st).1))
}

/// [`attributes`] of what is at `host` itself: `None` if nothing is.
fn attributes_at(ids: IdMap, host: &Path) -> Result<Option<Attributes>, Errno> {
    let path = CString::new(host.as_os_str().as_bytes()).map_err(|_| Errno::EINVAL)?;
    match attributes(ids, XattrTarget::Path(&path)) {
        Ok(found) => Ok(Some(found)),
        Err(Errno::ENOENT) => Ok(None),
        Err(errno) => Err(errno),
    }
}

/// Whether `who` may do what a file's owner may (`inode_owner_or_capable`).
fn acts_as_owner(who: &Credentials, owner: (u32, u32)) -> bool {
    who.uid.fs == owner.0 || who.capable(cap::FOWNER)
}

/// Checks that `who` may change what the directory of `host` holds, and
/// gives that directory's owner and mode.
fn check_directory(ids: IdMap, who: &Credentials, host: &Path) -> Result<Attributes, Errno> {
    let parent = host.parent().ok_or(Errno::ENOENT)?;
    let (owner, mode) = attributes_at(ids, parent)?.ok_or(Errno::ENOENT)?;
    if permits(who, owner, mode, WRITE + EXEC) {
        Ok((owner, mode))
    } else {
        Err(Errno::EACCES)
    }
}

/// Checks `fs.protected_hardlinks` (`may_linkat`): the owner or `CAP_FOWNER`
/// may link anything, otherwise only a non-setuid, non-executable-setgid
/// regular file that `who` may read and write.
pub(crate) fn check_link(ids: IdMap, who: &Credentials, host: &Path) -> Result<(), Errno> {
    if ids == IdMap::Identity {
        return Ok(());
    }
    let Some((owner, mode)) = attributes_at(ids, host)? else {
        return Ok(());
    };
    if acts_as_owner(who, owner) {
        return Ok(());
    }
    let safe = mode & FILE_TYPE == REGULAR
        && mode & SET_UID == 0
        && !(mode & SET_GID != 0 && mode & GROUP_EXEC != 0)
        && permits(who, owner, mode, READ + WRITE);
    if safe { Ok(()) } else { Err(Errno::EPERM) }
}

/// Checks that `who` may make something at `host` (`may_create`). If it is
/// there already this passes, for the host to say so.
pub(crate) fn check_create(ids: IdMap, who: &Credentials, host: &Path) -> Result<(), Errno> {
    if ids == IdMap::Identity || host.symlink_metadata().is_ok() {
        return Ok(());
    }
    check_directory(ids, who, host).map(|_| ())
}

/// Checks that `who` may take away what is at `host` (`may_delete`): in a
/// sticky directory, only its owner or the directory's may. If nothing is
/// there this passes, for the host to say so.
pub(crate) fn check_remove(ids: IdMap, who: &Credentials, host: &Path) -> Result<(), Errno> {
    if ids == IdMap::Identity {
        return Ok(());
    }
    let Some((owner, _)) = attributes_at(ids, host)? else {
        return Ok(());
    };
    let (directory, mode) = check_directory(ids, who, host)?;
    if mode & STICKY != 0 && who.uid.fs != directory.0 && !acts_as_owner(who, owner) {
        return Err(Errno::EPERM);
    }
    Ok(())
}

/// Checks that `who` may move what is at `from` to `to`, or, if `exchange`,
/// each to the other's place (`vfs_rename`). A directory that gets another
/// parent changes too, so it must be writable.
pub(crate) fn check_rename(
    ids: IdMap,
    who: &Credentials,
    from: &Path,
    to: &Path,
    exchange: bool,
) -> Result<(), Errno> {
    if ids == IdMap::Identity {
        return Ok(());
    }
    let (moved, replaced) = (attributes_at(ids, from)?, attributes_at(ids, to)?);
    if moved.is_none() || exchange && replaced.is_none() {
        // The host says that it is missing.
        return Ok(());
    }
    check_remove(ids, who, from)?;
    if replaced.is_some() {
        check_remove(ids, who, to)?;
    } else {
        check_create(ids, who, to)?;
    }
    if from.parent() != to.parent() {
        let reparented = [moved, replaced.filter(|_| exchange)];
        for (owner, mode) in reparented.into_iter().flatten() {
            if mode & FILE_TYPE == DIRECTORY && !permits(who, owner, mode, WRITE) {
                return Err(Errno::EACCES);
            }
        }
    }
    Ok(())
}

/// Checks that `who` may give `target` the mode `mode`, and returns the
/// mode it gets: only a member of its group keeps the set-group-ID bit
/// (`setattr_prepare`).
pub(crate) fn check_chmod(
    ids: IdMap,
    who: &Credentials,
    target: XattrTarget<'_>,
    mode: u32,
) -> Result<u32, Errno> {
    if ids == IdMap::Identity {
        return Ok(mode);
    }
    let (owner, _) = attributes(ids, target)?;
    if !acts_as_owner(who, owner) {
        return Err(Errno::EPERM);
    }
    Ok(if who.in_group(owner.1) || who.capable(cap::FSETID) {
        mode
    } else {
        mode & !SET_GID
    })
}

/// Checks that `who` may set `target`'s times: its owner may, and to
/// `touch` it, setting both to now, whoever may write to it
/// (`may_setattr`, `setattr_prepare`).
pub(crate) fn check_times(
    ids: IdMap,
    who: &Credentials,
    target: XattrTarget<'_>,
    touch: bool,
) -> Result<(), Errno> {
    if ids == IdMap::Identity {
        return Ok(());
    }
    let (owner, mode) = attributes(ids, target)?;
    if acts_as_owner(who, owner) || touch && permits(who, owner, mode, WRITE) {
        Ok(())
    } else if touch {
        Err(Errno::EACCES)
    } else {
        Err(Errno::EPERM)
    }
}

/// Checks that `who` may give `target` to `uid` and `gid` (either
/// [`UNCHANGED`]): only root's capability gives a file away, but an owner
/// may choose among its own groups (`chown_ok`, `chgrp_ok`). Returns the
/// mode to give it after, if that changes: a program does not keep its
/// set-ID bits.
pub(crate) fn check_chown(
    ids: IdMap,
    who: &Credentials,
    target: XattrTarget<'_>,
    uid: u32,
    gid: u32,
) -> Result<Option<u32>, Errno> {
    if ids == IdMap::Identity {
        return Ok(None);
    }
    let (owner, mode) = attributes(ids, target)?;
    let owns = who.uid.fs == owner.0;
    let user = uid == UNCHANGED || owns && uid == owner.0;
    let group = gid == UNCHANGED || owns && (gid == owner.1 || who.in_group(gid));
    if !(user && group || who.capable(cap::CHOWN)) {
        return Err(Errno::EPERM);
    }
    if mode & FILE_TYPE == DIRECTORY {
        return Ok(None);
    }
    let mut kept = mode & !SET_UID;
    // Without the group's right to run it, the bit meant mandatory locks.
    if mode & GROUP_EXEC != 0 || !who.in_group(owner.1) && !who.capable(cap::FSETID) {
        kept &= !SET_GID;
    }
    Ok((kept != mode).then_some(kept & 0o7777))
}

/// Gives `target` the mode [`check_chown`] returned.
pub(crate) fn drop_set_ids(target: XattrTarget<'_>, mode: Option<u32>) -> Result<(), Errno> {
    mode.map_or(Ok(()), |mode| owner::set_mode(target, mode))
}

/// Checks that `who` may read `target`'s attribute `name`, or, if `write`,
/// set or remove it (`xattr_permission`, and SELinux's rule for its label).
pub(crate) fn check_xattr(
    ids: IdMap,
    who: &Credentials,
    target: XattrTarget<'_>,
    name: &[u8],
    write: bool,
) -> Result<(), Errno> {
    if ids == IdMap::Identity {
        return Ok(());
    }
    // A name no attribute can have says so first.
    xattr::host_name(name)?;
    let refused = if write { Errno::EPERM } else { Errno::ENODATA };
    let ok_or = |allowed: bool, errno| if allowed { Ok(()) } else { Err(errno) };
    if name.starts_with(b"trusted.") {
        return ok_or(who.capable(cap::SYS_ADMIN), refused);
    }
    if name.starts_with(b"security.") {
        return match name {
            _ if !write => Ok(()),
            xattr::SELINUX => ok_or(acts_as_owner(who, attributes(ids, target)?.0), refused),
            b"security.capability" => ok_or(who.capable(cap::SETFCAP), refused),
            _ => ok_or(who.capable(cap::SYS_ADMIN), refused),
        };
    }
    let (owner, mode) = attributes(ids, target)?;
    let directory = mode & FILE_TYPE == DIRECTORY;
    if !directory && mode & FILE_TYPE != REGULAR {
        return Err(refused);
    }
    if write && directory && mode & STICKY != 0 && !acts_as_owner(who, owner) {
        return Err(Errno::EPERM);
    }
    let want = if write { WRITE } else { READ };
    ok_or(permits(who, owner, mode, want), Errno::EACCES)
}

/// Gives `who` the unnamed file open at `fd`, which it just made.
pub(crate) fn own_unnamed(
    ids: IdMap,
    who: &Credentials,
    fd: std::os::fd::RawFd,
) -> Result<(), Errno> {
    if ids == IdMap::Identity {
        return Ok(());
    }
    let target = XattrTarget::Fd(fd);
    let st = owner::stat(target)?;
    let host = (st.st_uid, st.st_gid);
    owner::chown(ids, target, host, who.uid.fs, who.gid.fs)
}

/// Gives what `who` just made at `host` its owner: `who`, or the group of
/// its directory where that is set-group-ID, which a new directory is then
/// too (`inode_init_owner`).
pub(crate) fn own_new(ids: IdMap, who: &Credentials, host: &Path) -> Result<(), Errno> {
    if ids == IdMap::Identity {
        return Ok(());
    }
    let mut gid = who.gid.fs;
    let made = host_stat(host, false)?;
    if let Some(parent) = host.parent() {
        let st = host_stat(parent, true)?;
        if st.st_mode & libc::S_ISGID != 0 {
            gid = owner_of(ids, parent, &st)?.1;
            if made.st_mode & libc::S_IFMT == libc::S_IFDIR {
                let mode = stat_fields(&made).1 & 0o7777 | 0o2000;
                // The host refuses the bit for a group its user is not in.
                let _ = std::fs::set_permissions(host, std::fs::Permissions::from_mode(mode));
            }
        }
    }
    // A Linux host keeps attributes on files and directories alone, so there
    // links and sockets' files stay its user's.
    let kind = made.st_mode & libc::S_IFMT;
    if cfg!(target_os = "macos") || kind == libc::S_IFREG || kind == libc::S_IFDIR {
        chown_path(ids, host, who.uid.fs, gid)?;
    }
    Ok(())
}

/// Gives the file at `host` to `owner`, as Android's init does with what
/// it makes, where the guest's users are not the host's.
pub(crate) fn give(ids: IdMap, host: &Path, owner: (u32, u32)) -> Result<(), Errno> {
    if ids == IdMap::Identity {
        return Ok(());
    }
    chown_path(ids, host, owner.0, owner.1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::testing::TempDir;
    use crate::fs::{Follow, Root};
    use crate::kernel::Kernel;
    use crate::process::Process;
    use crate::syscall::SyscallResult;
    use crate::syscall::table::nr;
    use crate::syscall::testing::{IDS, process_rooted, ret};

    const CWD: u64 = (-100i64).cast_unsigned();
    const APP: u32 = 10001;
    const EACCES: SyscallResult = SyscallResult::Return((-13i64).cast_unsigned());
    const CREAT: u32 = OpenFlags::CREAT | OpenFlags::WRONLY;

    /// User `uid` in group `gid` and 3003, with only `caps`.
    fn user(uid: u32, gid: u32, caps: &[u64]) -> Credentials {
        let caps = caps.iter().fold(0, |set, n| set | 1 << n);
        Credentials::service(uid, gid, &[3003], Some(caps))
    }

    #[test]
    fn the_first_class_a_user_is_in_decides() {
        let ways = |who: &Credentials, owner, mode| {
            [READ, WRITE, EXEC].map(|want| permits(who, owner, mode, want))
        };
        let app = user(APP, 20, &[]);
        assert_eq!(ways(&app, (APP, 0), 0o421), [true, false, false]);
        assert_eq!(ways(&app, (0, 20), 0o421), [false, true, false]);
        assert_eq!(ways(&app, (0, 3003), 0o421), [false, true, false]);
        assert_eq!(ways(&app, (0, 0), 0o421), [false, false, true]);
        assert_eq!(ways(&app, (APP, 20), 0o077), [false; 3], "the owner's own");
        assert!(permits(&app, (0, 0), 0o006, READ | WRITE));
        assert!(!permits(&app, (0, 0), 0o004, READ | WRITE), "every way");
    }

    #[test]
    fn capabilities_pass_what_modes_refuse() {
        let ways = |caps: &[u64], mode| {
            let who = user(APP, APP, caps);
            [READ, WRITE, EXEC, READ | EXEC].map(|want| permits(&who, (0, 0), mode, want))
        };
        let all = [cap::DAC_OVERRIDE];
        assert_eq!(ways(&all, 0), [true, true, false, false], "nobody runs it");
        assert_eq!(ways(&all, 0o100), [true; 4]);
        assert_eq!(ways(&all, DIRECTORY), [true; 4]);
        let search = [cap::DAC_READ_SEARCH];
        assert_eq!(ways(&search, 0o100), [true, false, false, false]);
        assert_eq!(ways(&search, DIRECTORY), [true, false, true, true]);
        assert_eq!(ways(&[cap::FOWNER], DIRECTORY), [false; 4]);
    }

    #[test]
    fn opens_need_what_they_will_do() {
        let wants = |flags| open_wants(OpenFlags(flags));
        assert_eq!(wants(OpenFlags::RDONLY), READ);
        assert_eq!(wants(OpenFlags::WRONLY), WRITE);
        assert_eq!(wants(OpenFlags::RDWR), READ | WRITE);
        assert_eq!(wants(3), READ | WRITE);
        assert_eq!(wants(OpenFlags::TRUNC), READ | WRITE);
        assert_eq!(wants(OpenFlags::TRUNC | OpenFlags::RDWR), READ | WRITE);
        assert_eq!(wants(OpenFlags::TRUNC | OpenFlags::WRONLY), WRITE);
        assert_eq!(wants(OpenFlags::PATH | OpenFlags::RDWR), 0);
    }

    /// A process in an image root, with memory for paths.
    struct Guest {
        p: Process,
        scratch: u64,
        ids: IdMap,
        dir: TempDir,
    }

    impl Guest {
        fn new() -> Self {
            let dir = TempDir::new();
            let ids = IdMap::current_user_as(0, 0);
            let root = Root::new(dir.path()).with_ids(ids);
            let (p, scratch) = process_rooted(&Kernel::new(), IDS, root);
            Self {
                p,
                scratch,
                ids,
                dir,
            }
        }

        /// A file with `mode` that is `owner`'s.
        fn file(&self, name: &str, mode: u32, owner: (u32, u32)) {
            let path = self.dir.path().join(name);
            std::fs::write(&path, b"x").unwrap();
            give(self.ids, &path, owner).unwrap();
            self.chmod(name, mode);
        }

        fn chmod(&self, name: &str, mode: u32) {
            let mode = std::fs::Permissions::from_mode(mode);
            std::fs::set_permissions(self.dir.path().join(name), mode).unwrap();
        }

        /// The owner and mode of `name`.
        fn owned(&self, name: &str) -> (u32, u32, u32) {
            let st = crate::fs::stat_path(&self.dir.path().join(name), false, self.ids).unwrap();
            let word = |at: usize| u32::from_le_bytes(st[at..at + 4].try_into().unwrap());
            (word(24), word(28), word(16) & 0o7777)
        }

        fn at(&mut self, n: u64, path: &str, a: u64, b: u64) -> SyscallResult {
            let path = [path.as_bytes(), b"\0"].concat();
            self.p.mm.write_user(self.scratch, &path).unwrap();
            self.p.syscall(n, [CWD, self.scratch, a, b, 0, 0]).unwrap()
        }

        /// Opens `path`, and closes it again if that worked.
        fn open(&mut self, path: &str, flags: u32, mode: u64) -> SyscallResult {
            match self.at(nr::OPENAT, path, flags.into(), mode) {
                SyscallResult::Return(fd) if fd < 1024 => {
                    self.p.syscall(nr::CLOSE, [fd, 0, 0, 0, 0, 0]).unwrap()
                }
                result => result,
            }
        }
    }

    #[test]
    fn an_app_uses_only_what_it_may() {
        const OK: SyscallResult = SyscallResult::Return(0);
        let mut g = Guest::new();
        g.file("base.apk", 0o644, (0, 0));
        g.file("secret", 0o600, (1000, 1000));
        g.file("own", 0o600, (APP, APP));
        g.p.set_ids_for_test(APP);
        assert_eq!(g.open("/base.apk", OpenFlags::RDONLY, 0), OK);
        assert_eq!(g.open("/base.apk", OpenFlags::RDWR, 0), EACCES);
        assert_eq!(g.open("/base.apk", OpenFlags::TRUNC, 0), EACCES);
        assert_eq!(g.open("/base.apk", CREAT, 0o600), EACCES);
        assert_eq!(g.open("/secret", OpenFlags::RDONLY, 0), EACCES);
        assert_eq!(g.open("/secret", OpenFlags::PATH, 0), OK);
        assert_eq!(g.open("/own", OpenFlags::RDWR, 0), OK);
        for (path, mode, result) in [
            ("/base.apk", 4, OK),
            ("/base.apk", 2, EACCES),
            ("/secret", 0, OK),
            ("/secret", 4, EACCES),
            ("/own", 6, OK),
        ] {
            assert_eq!(g.at(nr::FACCESSAT, path, mode, 0), result, "{path} {mode}");
        }
        // Root passes, by its capabilities.
        g.p.set_ids_for_test(0);
        assert_eq!(g.open("/secret", OpenFlags::RDWR, 0), OK);
    }

    #[test]
    fn opens_that_fail_for_anyone_say_why() {
        let enotdir = SyscallResult::Return((-20i64).cast_unsigned());
        let eisdir = SyscallResult::Return((-21i64).cast_unsigned());
        let eloop = SyscallResult::Return((-40i64).cast_unsigned());
        let mut g = Guest::new();
        g.file("secret", 0o600, (0, 0));
        std::fs::create_dir(g.dir.path().join("d")).unwrap();
        std::os::unix::fs::symlink("secret", g.dir.path().join("l")).unwrap();
        g.chmod("d", 0o700);
        g.p.set_ids_for_test(APP);
        assert_eq!(g.open("/secret", OpenFlags::DIRECTORY, 0), enotdir);
        assert_eq!(g.open("/d", OpenFlags::WRONLY, 0), eisdir);
        assert_eq!(g.open("/d", OpenFlags::DIRECTORY, 0), EACCES);
        assert_eq!(g.open("/l", OpenFlags::NOFOLLOW, 0), eloop);
        assert_eq!(g.open("/l", OpenFlags::RDONLY, 0), EACCES);
        // Anyone may use a link.
        let link = g.dir.path().join("l");
        assert_eq!(check(g.ids, g.p.credentials(), &link, READ | WRITE), Ok(()));
    }

    #[test]
    fn access_goes_by_the_real_user_unless_asked() {
        let mut g = Guest::new();
        g.file("secret", 0o600, (0, 0));
        // Effectively root, but really an app.
        g.p.set_ids_for_test(0);
        let ids = [u64::from(APP), 0, 0, 0, 0, 0];
        assert_eq!(g.p.syscall(nr::SETRESUID, ids), ret(0));
        assert_eq!(g.at(nr::FACCESSAT2, "/secret", 4, 0), EACCES);
        let eaccess = g.at(nr::FACCESSAT2, "/secret", 4, 0x200);
        assert_eq!(eaccess, SyscallResult::Return(0));
        // The other way about, with root's permitted capabilities.
        let ids = [0, u64::from(APP), 0, 0, 0, 0];
        assert_eq!(g.p.syscall(nr::SETRESUID, ids), ret(0));
        let real = g.at(nr::FACCESSAT2, "/secret", 4, 0);
        assert_eq!(real, SyscallResult::Return(0));
        assert_eq!(g.at(nr::FACCESSAT2, "/secret", 4, 0x200), EACCES);
    }

    #[test]
    fn what_a_process_makes_is_its_own() {
        let mut g = Guest::new();
        g.chmod("", 0o777);
        g.p.set_ids_for_test(APP);
        let fd = g.at(nr::OPENAT, "/f", u64::from(CREAT), 0o400);
        assert!(matches!(fd, SyscallResult::Return(fd) if fd < 1024));
        assert_eq!(g.owned("f"), (APP, APP, 0o400), "though it may not write");
        assert_eq!(g.open("/f", OpenFlags::CREAT, 0o600), ret(0).unwrap());
        assert_eq!(g.open("/f", CREAT, 0o600), EACCES);
        let eexist = SyscallResult::Return((-17i64).cast_unsigned());
        assert_eq!(g.open("/f", CREAT | OpenFlags::EXCL, 0o600), eexist);
        assert_eq!(g.at(nr::MKDIRAT, "/d", 0o500, 0), ret(0).unwrap());
        assert_eq!(g.owned("d"), (APP, APP, 0o500));
        let target = g.scratch + 512;
        g.p.mm.write_user(target, b"/f\0").unwrap();
        g.p.mm.write_user(g.scratch, b"/l\0").unwrap();
        let link = [target, CWD, g.scratch, 0, 0, 0];
        assert_eq!(g.p.syscall(nr::SYMLINKAT, link), ret(0));
        let kept = if cfg!(target_os = "macos") { APP } else { 0 };
        assert_eq!(g.owned("l").0, kept);
        // Root's are root's, whatever group the host gives them.
        g.p.set_ids_for_test(0);
        assert_eq!(g.open("/r", CREAT, 0o644), ret(0).unwrap());
        assert_eq!(g.owned("r"), (0, 0, 0o644));
    }

    #[test]
    fn a_set_group_id_directory_gives_its_group() {
        let mut g = Guest::new();
        let cache = g.dir.path().join("cache");
        std::fs::create_dir(&cache).unwrap();
        // A group the host lets its user set the bit for.
        // SAFETY: getgid has no preconditions.
        let gid = unsafe { libc::getgid() };
        std::os::unix::fs::chown(&cache, None, Some(gid)).unwrap();
        give(g.ids, &cache, (APP, 20001)).unwrap();
        g.chmod("cache", 0o2771);
        g.p.set_ids_for_test(APP);
        assert_eq!(g.open("/cache/f", CREAT, 0o600), ret(0).unwrap());
        assert_eq!(g.owned("cache/f"), (APP, 20001, 0o600));
        assert_eq!(g.at(nr::MKDIRAT, "/cache/d", 0o700, 0), ret(0).unwrap());
        assert_eq!(g.owned("cache/d"), (APP, 20001, 0o2700));
        // As it stays where the host set it already.
        own_new(g.ids, g.p.credentials(), &cache.join("d")).unwrap();
        assert_eq!(g.owned("cache/d"), (APP, 20001, 0o2700));
    }

    #[test]
    fn anyone_passes_through_a_passable_mount_to_what_is_theirs() {
        const MEDIA: u32 = 1023;
        let g = Guest::new();
        g.directory("media", 0o770, (MEDIA, MEDIA));
        g.directory("media/0", 0o770, (MEDIA, MEDIA));
        g.directory("media/0/own", 0o770, (APP, MEDIA));
        g.file("media/0/own/f", 0o600, (APP, APP));
        g.directory("media/0/other", 0o770, (APP + 1, MEDIA));
        g.file("media/0/other/f", 0o600, (APP, APP));
        let root = g.p.root();
        let media = g.dir.path().join("media");
        root.mount_passable(b"/shown", media, MEDIA);
        // Bound elsewhere, on its own or with what it is mounted in, it
        // stays so.
        let shown = root.resolve(b"/", b"/shown/0", Follow::Yes).unwrap();
        root.bind(&shown, b"/bound", false);
        let top = root.resolve(b"/", b"/", Follow::Yes).unwrap();
        root.bind(&top, b"/all", true);
        let app = user(APP, APP, &[]);
        let find = |path: &str| {
            root.resolve_for(&app, b"/", path.as_bytes(), Follow::Yes)
                .map(|_| ())
        };
        for shown in ["/shown/0", "/bound", "/all/shown/0"] {
            assert_eq!(find(&format!("{shown}/own/f")), Ok(()), "{shown}");
            assert_eq!(find(&format!("{shown}/other/f")), Err(Errno::EACCES));
        }
        for hidden in ["/media/0/own/f", "/all/media/0/own/f"] {
            assert_eq!(find(hidden), Err(Errno::EACCES), "{hidden}");
        }
        assert_eq!(
            check(g.ids, &app, &g.dir.path().join("media/0"), READ),
            Err(Errno::EACCES),
            "to pass, not to list"
        );
    }

    #[test]
    fn only_what_a_user_may_run_runs() {
        let g = Guest::new();
        g.file("tool", 0o750, (0, 2000));
        let host = g.dir.path().join("tool");
        let run = |who: &Credentials| check(g.ids, who, &host, EXEC);
        assert_eq!(run(&user(APP, APP, &[])), Err(Errno::EACCES));
        assert_eq!(run(&user(APP, 2000, &[])), Ok(()));
        assert_eq!(
            check(IdMap::Identity, &user(APP, APP, &[]), &host, EXEC),
            Ok(())
        );
    }

    const EPERM: SyscallResult = SyscallResult::Return((-1i64).cast_unsigned());
    const OK: SyscallResult = SyscallResult::Return(0);

    impl Guest {
        /// A directory with `mode` that is `owner`'s.
        fn directory(&self, name: &str, mode: u32, owner: (u32, u32)) {
            let path = self.dir.path().join(name);
            std::fs::create_dir(&path).unwrap();
            give(self.ids, &path, owner).unwrap();
            self.chmod(name, mode);
        }

        /// Makes the process user and group `uid`.
        fn become_user(&mut self, uid: u32) {
            self.p.set_ids_for_test(uid);
        }

        fn link(&mut self, old: &str, new: &str) -> SyscallResult {
            const CWD: u64 = (-100_i64).cast_unsigned();
            let paths = [old.as_bytes(), b"\0", new.as_bytes(), b"\0"].concat();
            self.p.mm.write_user(self.scratch, &paths).unwrap();
            let new = self.scratch + old.len() as u64 + 1;
            let args = [CWD, self.scratch, CWD, new, 0, 0];
            self.p.syscall(nr::LINKAT, args).unwrap()
        }

        fn chdir(&mut self, path: &str) -> SyscallResult {
            let path = [path.as_bytes(), b"\0"].concat();
            self.p.mm.write_user(self.scratch, &path).unwrap();
            let args = [self.scratch, 0, 0, 0, 0, 0];
            self.p.syscall(nr::CHDIR, args).unwrap()
        }

        fn mkdir(&mut self, path: &str) -> SyscallResult {
            self.at(nr::MKDIRAT, path, 0o755, 0)
        }

        fn unlink(&mut self, path: &str) -> SyscallResult {
            self.at(nr::UNLINKAT, path, 0, 0)
        }

        fn rename(&mut self, from: &str, to: &str, flags: u64) -> SyscallResult {
            let second = self.scratch + 512;
            let to = [to.as_bytes(), b"\0"].concat();
            self.p.mm.write_user(second, &to).unwrap();
            let from = [from.as_bytes(), b"\0"].concat();
            self.p.mm.write_user(self.scratch, &from).unwrap();
            let args = [CWD, self.scratch, CWD, second, flags, 0];
            self.p.syscall(nr::RENAMEAT2, args).unwrap()
        }

        fn chown(&mut self, path: &str, uid: u32, gid: u32) -> SyscallResult {
            self.at(nr::FCHOWNAT, path, uid.into(), gid.into())
        }

        /// Sets, reads or removes attribute `name` of `path`.
        fn xattr(&mut self, n: u64, path: &str, name: &str) -> SyscallResult {
            let (path, name) = ([path, "\0"].concat(), [name, "\0"].concat());
            let (at, value) = (self.scratch + 256, self.scratch + 512);
            self.p.mm.write_user(self.scratch, path.as_bytes()).unwrap();
            self.p.mm.write_user(at, name.as_bytes()).unwrap();
            self.p.mm.write_user(value, b"v").unwrap();
            let args = [self.scratch, at, value, 1, 0, 0];
            self.p.syscall(n, args).unwrap()
        }
    }

    #[test]
    fn lookups_need_search_permission_on_the_way() {
        let mut g = Guest::new();
        g.directory("root", 0o700, (0, 0));
        g.file("root/f", 0o666, (0, 0));
        g.directory("root/in", 0o755, (0, 0));
        g.directory("own", 0o700, (APP, APP));
        g.file("own/f", 0o600, (APP, APP));
        g.directory("listed", 0o744, (0, 0));
        std::os::unix::fs::symlink("/root/f", g.dir.path().join("own/l")).unwrap();
        g.become_user(APP);
        assert_eq!(g.open("/root/f", OpenFlags::RDONLY, 0), EACCES);
        assert_eq!(g.open("/root/nothing", OpenFlags::RDONLY, 0), EACCES);
        assert_eq!(g.open("/root/../own/f", OpenFlags::RDONLY, 0), EACCES);
        assert_eq!(g.open("/listed/.", OpenFlags::RDONLY, 0), EACCES);
        assert_eq!(g.open("/listed", OpenFlags::RDONLY, 0), OK);
        assert_eq!(g.open("/own/f", OpenFlags::RDONLY, 0), OK);
        assert_eq!(g.open("/own/../own/./f", OpenFlags::RDONLY, 0), OK);
        assert_eq!(g.open("/own/l", OpenFlags::RDONLY, 0), EACCES);
        // Into a directory, but only one that may be searched, and by a
        // relative path from one, whatever is above it.
        assert_eq!(g.chdir("/root"), EACCES);
        assert_eq!(g.chdir("/own"), OK);
        g.chmod("", 0o700);
        assert_eq!(g.open("f", OpenFlags::RDONLY, 0), OK);
        assert_eq!(g.open("/own/f", OpenFlags::RDONLY, 0), EACCES);
        g.chmod("", 0o755);
        // From one that no longer may be, though, nothing is found.
        give(g.ids, &g.dir.path().join("own"), (0, 0)).unwrap();
        assert_eq!(g.open("f", OpenFlags::RDONLY, 0), EACCES);
        // Either capability passes, and so does everyone without a root.
        let host = g.dir.path().join("root");
        let meta = host.metadata().unwrap();
        for (caps, result) in [
            (&[cap::DAC_OVERRIDE][..], Ok(())),
            (&[cap::DAC_READ_SEARCH], Ok(())),
            (&[cap::FOWNER], Err(Errno::EACCES)),
        ] {
            let who = user(APP, APP, caps);
            assert_eq!(check_search(g.ids, &who, &host, &meta), result, "{caps:?}");
        }
        // Whose it is matters to neither, nor to anyone if all may search it,
        // so it is not asked: here that would fail.
        let nowhere = Path::new("\0");
        for cap in [cap::DAC_OVERRIDE, cap::DAC_READ_SEARCH] {
            let who = user(APP, APP, &[cap]);
            assert_eq!(check_search(g.ids, &who, nowhere, &meta), Ok(()));
        }
        let app = user(APP, APP, &[]);
        let open = g.dir.path().join("root/in").metadata().unwrap();
        assert_eq!(check_search(g.ids, &app, nowhere, &open), Ok(()));
        let asked = check_search(g.ids, &app, nowhere, &meta);
        assert_eq!(asked, Err(Errno::EINVAL));
        let plain = Root::new(g.dir.path());
        assert!(
            plain
                .resolve_for(&app, b"/", b"/root/f", Follow::Yes)
                .is_ok()
        );
    }

    #[test]
    fn descriptors_lead_only_into_directories_that_may_be_searched() {
        let mut g = Guest::new();
        g.directory("d", 0o744, (0, 0));
        g.file("d/f", 0o644, (0, 0));
        g.become_user(APP);
        let fd = g.at(nr::OPENAT, "/d", 0, 0);
        let SyscallResult::Return(fd) = fd else {
            panic!("{fd:?}");
        };
        assert_eq!(
            g.p.syscall(nr::FCHDIR, [fd, 0, 0, 0, 0, 0]).unwrap(),
            EACCES
        );
        g.p.mm.write_user(g.scratch, b"f\0").unwrap();
        let open = [fd, g.scratch, 0, 0, 0, 0];
        assert_eq!(g.p.syscall(nr::OPENAT, open).unwrap(), EACCES);
        g.chmod("d", 0o755);
        assert_eq!(g.p.syscall(nr::FCHDIR, [fd, 0, 0, 0, 0, 0]).unwrap(), OK);
    }

    #[test]
    fn access_searches_as_the_real_user() {
        let mut g = Guest::new();
        g.directory("root", 0o700, (0, 0));
        g.file("root/f", 0o666, (0, 0));
        g.become_user(0);
        let ids = [u64::from(APP), 0, 0, 0, 0, 0];
        assert_eq!(g.p.syscall(nr::SETRESUID, ids), ret(0));
        assert_eq!(g.at(nr::FACCESSAT2, "/root/f", 4, 0), EACCES);
        assert_eq!(g.at(nr::FACCESSAT2, "/root/f", 4, 0x200), OK);
    }

    #[test]
    fn a_directory_changes_for_those_who_may_write_and_search_it() {
        let mut g = Guest::new();
        g.directory("root", 0o755, (0, 0));
        g.file("root/f", 0o666, (APP, APP));
        g.directory("unsearched", 0o766, (0, 0));
        g.directory("own", 0o700, (APP, APP));
        g.become_user(APP);
        let eexist = SyscallResult::Return((-17i64).cast_unsigned());
        let enoent = SyscallResult::Return((-2i64).cast_unsigned());
        assert_eq!(g.mkdir("/root/d"), EACCES);
        assert_eq!(g.mkdir("/unsearched/d"), EACCES);
        assert_eq!(g.mkdir("/root/f"), eexist, "which comes first");
        assert_eq!(g.open("/root/new", CREAT, 0o600), EACCES);
        assert_eq!(g.open("/root/f", CREAT, 0o600), OK, "nothing to make");
        assert_eq!(g.unlink("/root/f"), EACCES);
        assert_eq!(g.unlink("/root/nothing"), enoent);
        assert_eq!(g.at(nr::UNLINKAT, "/own", 0x200, 0), EACCES);
        // Which looking up its path says already.
        let unsearched = g.dir.path().join("unsearched/d");
        let app = user(APP, APP, &[]);
        assert_eq!(check_create(g.ids, &app, &unsearched), Err(Errno::EACCES));
        assert_eq!(g.mkdir("/own/d"), OK);
        assert_eq!(g.open("/own/f", CREAT, 0o600), OK);
        assert_eq!(g.unlink("/own/f"), OK);
        assert_eq!(g.at(nr::UNLINKAT, "/own/d", 0x200, 0), OK);
        // A link, and a socket's file, are made in a directory too.
        g.p.mm.write_user(g.scratch, b"/root/l\0").unwrap();
        let link = [g.scratch, CWD, g.scratch, 0, 0, 0];
        assert_eq!(g.p.syscall(nr::SYMLINKAT, link).unwrap(), EACCES);
        let socket = g.p.syscall(nr::SOCKET, [1, 1, 0, 0, 0, 0]).unwrap();
        let SyscallResult::Return(socket) = socket else {
            panic!("{socket:?}");
        };
        for (path, result) in [("/root/s", EACCES), ("/own/s", OK)] {
            let address = [&[1, 0], path.as_bytes(), b"\0"].concat();
            g.p.mm.write_user(g.scratch, &address).unwrap();
            let bind = [socket, g.scratch, address.len() as u64, 0, 0, 0];
            assert_eq!(g.p.syscall(nr::BIND, bind).unwrap(), result, "{path}");
        }
        let kept = if cfg!(target_os = "macos") { APP } else { 0 };
        assert_eq!(g.owned("own/s").0, kept);
    }

    #[test]
    fn a_sticky_directory_keeps_each_users_files() {
        let mut g = Guest::new();
        g.directory("tmp", 0o1777, (0, 0));
        g.directory("mine", 0o1777, (APP, APP));
        for name in ["tmp/own", "tmp/other", "mine/other"] {
            let uid = if name == "tmp/own" { APP } else { 1000 };
            g.file(name, 0o666, (uid, uid));
        }
        let other = g.dir.path().join("tmp/other");
        let fowner = user(APP, APP, &[cap::FOWNER]);
        assert_eq!(check_remove(g.ids, &fowner, &other), Ok(()));
        g.become_user(APP);
        assert_eq!(g.unlink("/tmp/other"), EPERM);
        assert_eq!(g.rename("/tmp/other", "/tmp/taken", 0), EPERM);
        assert_eq!(g.rename("/tmp/own", "/tmp/other", 0), EPERM);
        assert_eq!(g.unlink("/tmp/own"), OK);
        assert_eq!(g.unlink("/mine/other"), OK, "the directory's owner");
        g.directory("open", 0o777, (0, 0));
        g.file("open/other", 0o600, (1000, 1000));
        assert_eq!(g.unlink("/open/other"), OK, "not a sticky one");
    }

    #[test]
    fn a_link_is_to_a_file_of_ones_own_or_to_change() {
        let mut g = Guest::new();
        g.directory("open", 0o777, (0, 0));
        g.directory("shut", 0o755, (0, 0));
        g.file("open/own", 0o400, (APP, APP));
        g.file("open/read", 0o644, (1000, 1000));
        g.file("open/write", 0o622, (1000, 1000));
        g.file("open/shared", 0o666, (1000, 1000));
        g.file("open/setuid", 0o4666, (1000, 1000));
        g.file("open/setgid_exec", 0o2676, (1000, 1000));
        g.file("open/setgid_noexec", 0o2666, (1000, 1000));
        g.file("open/gexec", 0o0676, (1000, 1000));
        // Symlink owned by root (0, 0) on both macOS and Linux.
        let sym = g.dir.path().join("open/root_sym");
        std::os::unix::fs::symlink("/open/shared", &sym).unwrap();
        let app = user(APP, APP, &[]);
        assert_eq!(check_link(IdMap::Identity, &app, &sym), Ok(()));
        assert_eq!(
            check_link(g.ids, &app, &g.dir.path().join("open/missing")),
            Ok(())
        );
        g.become_user(APP);
        assert_eq!(g.link("/open/own", "/open/1"), OK);
        assert_eq!(g.link("/open/read", "/open/2"), EPERM);
        assert_eq!(g.link("/open/write", "/open/2"), EPERM);
        assert_eq!(g.link("/open/setuid", "/open/2"), EPERM);
        assert_eq!(g.link("/open/setgid_exec", "/open/2"), EPERM);
        assert_eq!(g.link("/open/root_sym", "/open/2"), EPERM);
        assert_eq!(g.link("/open/shared", "/open/2"), OK);
        assert_eq!(g.link("/open/setgid_noexec", "/open/2b"), OK);
        assert_eq!(g.link("/open/gexec", "/open/2c"), OK);
        assert_eq!(g.link("/open/own", "/shut/3"), EACCES);
        g.become_user(0);
        assert_eq!(g.link("/open/read", "/shut/3"), OK);
        assert_eq!(g.link("/open/root_sym", "/shut/4"), OK);
    }

    #[test]
    fn a_rename_changes_both_directories() {
        const NOREPLACE: u64 = 1;
        const EXCHANGE: u64 = 2;
        let mut g = Guest::new();
        g.directory("root", 0o755, (0, 0));
        g.file("root/f", 0o666, (APP, APP));
        g.directory("own", 0o755, (APP, APP));
        g.directory("own/in", 0o755, (APP, APP));
        g.file("own/f", 0o600, (APP, APP));
        g.directory("own/fixed", 0o555, (APP, APP));
        g.directory("own/in/open", 0o755, (APP, APP));
        g.become_user(APP);
        let errno = |n: i64| SyscallResult::Return((-n).cast_unsigned());
        assert_eq!(g.rename("/root/f", "/own/g", 0), EACCES);
        assert_eq!(g.rename("/own/f", "/root/g", 0), EACCES);
        assert_eq!(g.rename("/own/f", "/root/f", 0), EACCES);
        assert_eq!(g.rename("/own/f", "/root/f", NOREPLACE), errno(17));
        assert_eq!(g.rename("/own/f", "/root/g", NOREPLACE), EACCES);
        assert_eq!(g.rename("/own/none", "/root/g", 0), errno(2));
        assert_eq!(g.rename("/own/f", "/root/g", EXCHANGE), errno(2));
        g.chmod("own/f", 0o400);
        assert_eq!(g.rename("/own/f", "/own/in/f", 0), OK, "a file's own mode");
        // One that may not be written stays where it is, by either name.
        assert_eq!(g.rename("/own/fixed", "/own/in/fixed", 0), EACCES);
        assert_eq!(g.rename("/own/in/open", "/own/fixed", EXCHANGE), EACCES);
        assert_eq!(g.rename("/own/fixed", "/own/still", 0), OK);
        assert_eq!(g.rename("/own/in/open", "/own/open", 0), OK);
        // But for one that may do anything.
        g.become_user(0);
        assert_eq!(g.rename("/own/still", "/own/in/still", 0), OK);
        assert_eq!(g.owned("own/in/still").2, 0o555);
        assert_eq!(g.rename("/own/open", "/own/in/still", EXCHANGE), OK);
        assert_eq!(g.owned("own/open").2, 0o555);
        // The guest's rule, though the host has it too.
        let own = g.dir.path().join("own");
        let app = user(APP, APP, &[]);
        let (still, moved) = (own.join("open"), own.join("in/open"));
        let kept = check_rename(g.ids, &app, &still, &moved, false);
        assert_eq!(kept, Err(Errno::EACCES));
        let same = check_rename(
            IdMap::Identity,
            &user(1, 1, &[]),
            &own,
            &g.dir.path().join("x"),
            false,
        );
        assert_eq!(same, Ok(()), "the host's to check");
    }

    #[test]
    fn an_owner_sets_times_and_a_writer_touches() {
        let g = Guest::new();
        g.file("shared", 0o620, (APP, 3003));
        let path = CString::new(g.dir.path().join("shared").as_os_str().as_bytes()).unwrap();
        let target = XattrTarget::Path(&path);
        let try_as = |who: &Credentials| {
            [false, true].map(|touch| check_times(g.ids, who, target, touch).err())
        };
        let (perm, access) = (Some(Errno::EPERM), Some(Errno::EACCES));
        assert_eq!(try_as(&user(APP, 1, &[])), [None, None]);
        assert_eq!(try_as(&user(1, 1, &[cap::FOWNER])), [None, None]);
        // Its group writes to it.
        assert_eq!(try_as(&user(1, 1, &[])), [perm, None]);
        g.chmod("shared", 0o604);
        assert_eq!(try_as(&user(1, 1, &[])), [perm, access]);
        // The host decides without an image root.
        let other = check_times(IdMap::Identity, &user(1, 1, &[]), target, false);
        assert_eq!(other, Ok(()));
    }

    #[test]
    fn only_an_owner_changes_a_files_mode() {
        let mut g = Guest::new();
        g.file("root", 0o666, (0, 0));
        g.file("own", 0o600, (APP, APP));
        g.file("shared", 0o600, (APP, 1000));
        g.become_user(APP);
        assert_eq!(g.at(nr::FCHMODAT, "/root", 0o777, 0), EPERM);
        assert_eq!(g.at(nr::FCHMODAT, "/own", 0o640, 0), OK);
        assert_eq!(g.owned("own").2, 0o640);
        for (path, result, mode) in [("/root", EPERM, 0o666), ("/own", OK, 0o604)] {
            let SyscallResult::Return(fd) = g.at(nr::OPENAT, path, 2, 0) else {
                panic!("{path}");
            };
            let chmod = [fd, 0o604, 0, 0, 0, 0];
            assert_eq!(g.p.syscall(nr::FCHMOD, chmod).unwrap(), result);
            assert_eq!(g.owned(&path[1..]).2, mode);
        }
        // Only a group's own member gives it the set-group-ID bit.
        let path =
            |name: &str| CString::new(g.dir.path().join(name).as_os_str().as_bytes()).unwrap();
        let (root, shared) = (path("root"), path("shared"));
        let asks =
            |who: &Credentials, path| check_chmod(g.ids, who, XattrTarget::Path(path), 0o2755);
        assert_eq!(asks(&user(APP, APP, &[]), &shared), Ok(0o755));
        assert_eq!(asks(&user(APP, 1000, &[]), &shared), Ok(0o2755));
        assert_eq!(asks(&user(APP, APP, &[cap::FSETID]), &shared), Ok(0o2755));
        assert_eq!(asks(&user(APP, 0, &[cap::FOWNER]), &root), Ok(0o2755));
        let target = XattrTarget::Path(&root);
        let other = check_chmod(IdMap::Identity, &user(APP, 1, &[]), target, 0o2755);
        assert_eq!(other, Ok(0o2755), "the host's to check");
    }

    #[test]
    fn files_are_given_away_by_root_alone() {
        let mut g = Guest::new();
        g.file("root", 0o666, (0, 0));
        g.file("own", 0o600, (APP, 1000));
        let host = |g: &Guest, name: &str| {
            CString::new(g.dir.path().join(name).as_os_str().as_bytes()).unwrap()
        };
        let (root, own) = (host(&g, "root"), host(&g, "own"));
        let ask = |who: &Credentials, path, uid, gid| {
            check_chown(g.ids, who, XattrTarget::Path(path), uid, gid)
        };
        let app = user(APP, APP, &[]);
        assert_eq!(ask(&app, &root, UNCHANGED, UNCHANGED), Ok(None));
        assert_eq!(ask(&app, &root, APP, UNCHANGED), Err(Errno::EPERM));
        assert_eq!(ask(&app, &root, 0, UNCHANGED), Err(Errno::EPERM));
        assert_eq!(ask(&app, &root, UNCHANGED, APP), Err(Errno::EPERM));
        // An owner: to itself, and to its groups or the file's.
        for (case, (uid, gid, allowed)) in [
            (APP, UNCHANGED, true),
            (APP, 1000, true),
            (UNCHANGED, APP, true),
            (UNCHANGED, 3003, true),
            (UNCHANGED, 2000, false),
            (0, UNCHANGED, false),
            (0, APP, false),
        ]
        .into_iter()
        .enumerate()
        {
            let result = ask(&app, &own, uid, gid);
            assert_eq!(result.is_ok(), allowed, "case {case}");
        }
        let chowner = user(1, 1, &[cap::CHOWN]);
        assert_eq!(ask(&chowner, &root, 5, 6), Ok(None));
        g.become_user(APP);
        assert_eq!(g.chown("/root", APP, APP), EPERM);
        assert_eq!(g.chown("/own", UNCHANGED, APP), OK);
        assert_eq!(g.owned("own"), (APP, APP, 0o600));
        let SyscallResult::Return(fd) = g.at(nr::OPENAT, "/root", 2, 0) else {
            panic!("anyone may write it");
        };
        let chown = [fd, APP.into(), APP.into(), 0, 0, 0];
        assert_eq!(g.p.syscall(nr::FCHOWN, chown).unwrap(), EPERM);
    }

    #[test]
    fn a_program_given_away_loses_its_set_ids() {
        let mut g = Guest::new();
        // A group the host lets its user set the bit for.
        // SAFETY: getgid has no preconditions.
        let gid = unsafe { libc::getgid() };
        let kept = |g: &Guest, name: &str, mode, who: &Credentials| {
            let path = g.dir.path().join(name);
            let _ = std::fs::remove_file(&path);
            std::fs::write(&path, b"x").unwrap();
            std::os::unix::fs::chown(&path, None, Some(gid)).unwrap();
            give(g.ids, &path, (APP, 1000)).unwrap();
            g.chmod(name, mode);
            let path = CString::new(path.as_os_str().as_bytes()).unwrap();
            let target = XattrTarget::Path(&path);
            check_chown(g.ids, who, target, UNCHANGED, UNCHANGED).unwrap()
        };
        let (app, member) = (user(APP, APP, &[]), user(APP, 1000, &[]));
        let privileged = user(APP, APP, &[cap::FSETID]);
        assert_eq!(kept(&g, "f", 0o4755, &app), Some(0o755));
        assert_eq!(kept(&g, "f", 0o2755, &member), Some(0o755));
        assert_eq!(kept(&g, "f", 0o2745, &member), None, "for locks");
        assert_eq!(kept(&g, "f", 0o2745, &privileged), None);
        assert_eq!(kept(&g, "f", 0o2745, &app), Some(0o745));
        assert_eq!(kept(&g, "f", 0o755, &app), None);
        g.directory("d", 0o4755, (APP, APP));
        assert_eq!(g.chown("/d", 5, 5), EPERM);
        g.become_user(0);
        g.chmod("f", 0o4755);
        assert_eq!(g.chown("/f", 5, 5), OK);
        assert_eq!(g.owned("f"), (5, 5, 0o755));
        g.chmod("f", 0o4755);
        let SyscallResult::Return(fd) = g.at(nr::OPENAT, "/f", 0, 0) else {
            panic!("root may read it");
        };
        assert_eq!(g.p.syscall(nr::FCHOWN, [fd, 6, 6, 0, 0, 0]).unwrap(), OK);
        assert_eq!(g.owned("f"), (6, 6, 0o755));
        assert_eq!(g.chown("/d", 5, 5), OK);
        assert_eq!(g.owned("d"), (5, 5, 0o4755), "a directory keeps its bits");
    }

    #[test]
    fn attributes_follow_their_namespaces_rules() {
        let mut g = Guest::new();
        g.file("root", 0o644, (0, 0));
        g.file("own", 0o200, (APP, APP));
        g.directory("tmp", 0o1777, (0, 0));
        g.directory("open", 0o777, (0, 0));
        std::os::unix::net::UnixListener::bind(g.dir.path().join("socket")).unwrap();
        g.chmod("socket", 0o777);
        let path =
            |name: &str| CString::new(g.dir.path().join(name).as_os_str().as_bytes()).unwrap();
        let ask = |caps: &[u64], file: &str, name: &str, write| {
            let (who, path) = (user(APP, APP, caps), path(file));
            let target = XattrTarget::Path(&path);
            check_xattr(g.ids, &who, target, name.as_bytes(), write).err()
        };
        let (eacces, eperm) = (Some(Errno::EACCES), Some(Errno::EPERM));
        let enodata = Some(Errno::ENODATA);
        for (file, name, read, write) in [
            ("root", "user.a", None, eacces),
            ("own", "user.a", eacces, None),
            ("tmp", "user.a", None, eperm),
            ("open", "user.a", None, None),
            ("socket", "user.a", enodata, eperm),
            ("root", "trusted.a", enodata, eperm),
            ("root", "security.selinux", None, eperm),
            ("own", "security.selinux", None, None),
            ("own", "security.capability", None, eperm),
            ("own", "security.other", None, eperm),
            (
                "own",
                "other.a",
                Some(Errno::EOPNOTSUPP),
                Some(Errno::EOPNOTSUPP),
            ),
        ] {
            assert_eq!(ask(&[], file, name, false), read, "read {file} {name}");
            assert_eq!(ask(&[], file, name, true), write, "write {file} {name}");
        }
        for (cap, file, name) in [
            (cap::FOWNER, "root", "security.selinux"),
            (cap::FOWNER, "tmp", "user.a"),
            (cap::SETFCAP, "root", "security.capability"),
            (cap::SYS_ADMIN, "root", "security.other"),
            (cap::SYS_ADMIN, "root", "trusted.a"),
        ] {
            assert_eq!(ask(&[cap], file, name, true), None, "{file} {name}");
        }
        assert_eq!(ask(&[cap::SYS_ADMIN], "root", "trusted.a", false), None);
        let root = path("root");
        let target = XattrTarget::Path(&root);
        let app = user(APP, APP, &[]);
        let plain = check_xattr(IdMap::Identity, &app, target, b"trusted.a", true);
        assert_eq!(plain, Ok(()), "the host's to check");
        // And through the calls.
        g.file("dropbox", 0o622, (0, 0));
        g.become_user(APP);
        assert_eq!(g.xattr(nr::SETXATTR, "/root", "user.a"), EACCES);
        assert_eq!(g.xattr(nr::REMOVEXATTR, "/root", "user.a"), EACCES);
        assert_eq!(g.xattr(nr::SETXATTR, "/dropbox", "user.a"), OK);
        assert_eq!(g.xattr(nr::GETXATTR, "/dropbox", "user.a"), EACCES);
        assert_eq!(g.xattr(nr::REMOVEXATTR, "/dropbox", "user.a"), OK);
    }

    #[test]
    fn a_scripts_interpreter_is_looked_up_by_its_user() {
        let mut g = Guest::new();
        g.directory("root", 0o700, (0, 0));
        for (name, script) in [("hidden", "#!/root/sh\n"), ("shown", "#!/sh\n")] {
            std::fs::write(g.dir.path().join(name), script).unwrap();
            g.chmod(name, 0o755);
        }
        // Not programs, which is found out only once they are read.
        g.file("root/sh", 0o755, (0, 0));
        g.file("sh", 0o755, (0, 0));
        g.become_user(APP);
        let enoexec = SyscallResult::Return((-8i64).cast_unsigned());
        for (path, result) in [("/hidden", EACCES), ("/shown", enoexec)] {
            let none = g.scratch + 1024;
            g.p.mm.write_user(none, &[0; 8]).unwrap();
            let path = [path, "\0"].concat();
            g.p.mm.write_user(g.scratch, path.as_bytes()).unwrap();
            let args = [g.scratch, none, none, 0, 0, 0];
            assert_eq!(g.p.syscall(nr::EXECVE, args).unwrap(), result, "{path}");
        }
    }

    #[test]
    fn a_memfd_is_its_makers() {
        let mut g = Guest::new();
        g.become_user(APP);
        g.p.mm.write_user(g.scratch, b"m\0").unwrap();
        let made = g.p.syscall(nr::MEMFD_CREATE, [g.scratch, 0, 0, 0, 0, 0]);
        let Ok(SyscallResult::Return(fd)) = made else {
            panic!("{made:?}");
        };
        let stat = g.scratch + 512;
        assert_eq!(g.p.syscall(nr::FSTAT, [fd, stat, 0, 0, 0, 0]).unwrap(), OK);
        let mut owner = [0u8; 8];
        g.p.mm.read_user(stat + 24, &mut owner).unwrap();
        let app = APP.to_le_bytes();
        assert_eq!(owner, *[app, app].concat());
        let chmod = [fd, 0o600, 0, 0, 0, 0];
        assert_eq!(g.p.syscall(nr::FCHMOD, chmod).unwrap(), OK);
    }
}
