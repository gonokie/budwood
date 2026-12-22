//! Who may use a file, and who owns a new one.
//!
//! With an image root, every file is the host user's on the host, whoever
//! owns it in the guest, so the host's own checks say nothing about the
//! guest's users. These follow Linux's `fs/namei.c` instead: a file's
//! owner, group and mode decide, and then capabilities. The host still
//! checks what passes. Without one, guest users are host users, and the
//! host's checks are the right ones.

use std::ffi::CString;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use super::file::{OpenFlags, host_stat};
use super::ids::IdMap;
use super::owner::{chown_path, guest_owner};
use crate::creds::{Credentials, cap};
use crate::errno::Errno;
use crate::platform::{XattrTarget, stat_fields};

/// To run a file, or search a directory (`X_OK`).
pub(crate) const EXEC: u32 = 1;
/// To write (`W_OK`).
pub(crate) const WRITE: u32 = 2;
/// To read (`R_OK`).
pub(crate) const READ: u32 = 4;

/// The bits of a mode that give a file's type (`S_IFMT`).
const FILE_TYPE: u32 = 0o170_000;
/// A directory's (`S_IFDIR`).
const DIRECTORY: u32 = 0o040_000;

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
/// that fails whoever asks passes, for the host to say why.
pub(crate) fn check_open(
    ids: IdMap,
    who: &Credentials,
    host: &Path,
    flags: OpenFlags,
) -> Result<(), Errno> {
    check_as(ids, who, host, |st| {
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
    })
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
    // A Linux host keeps no attributes on links; only a sticky directory
    // looks at a link's owner.
    if cfg!(target_os = "macos") || made.st_mode & libc::S_IFMT != libc::S_IFLNK {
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
    use crate::fs::Root;
    use crate::fs::testing::TempDir;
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
}
