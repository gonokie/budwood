//! `mount` and `umount2`, on the mount table of [`crate::fs::Root`].
//!
//! budwood makes tmpfs and bind mounts. Propagation types and remounts are
//! accepted on a mount point and change nothing: each namespace's table is
//! a copy, and mounts do not pass between them. Per-mount flags such as
//! `MS_RDONLY` are accepted and not enforced.

use super::fs::CWD;
use super::{SysError, SysResult};
use crate::errno::Errno;
use crate::fs::{Follow, Resolved, Tmpfs};
use crate::layout::{PAGE_SIZE, to_usize};
use crate::process::Process;

const MS_REMOUNT: u64 = 32;
const MS_BIND: u64 = 4096;
const MS_MOVE: u64 = 8192;
const MS_REC: u64 = 16384;
const MS_UNBINDABLE: u64 = 1 << 17;
const MS_PRIVATE: u64 = 1 << 18;
const MS_SLAVE: u64 = 1 << 19;
const MS_SHARED: u64 = 1 << 20;
const MS_NOUSER: u64 = 1 << 31;
/// The propagation types, one of which `do_change_type` takes.
const PROPAGATION: u64 = MS_UNBINDABLE | MS_PRIVATE | MS_SLAVE | MS_SHARED;
/// The magic number old programs put in the high bits.
const MS_MGC_VAL: u64 = 0xc0ed_0000;
const MS_MGC_MSK: u64 = 0xffff_0000;

const MNT_FORCE: u64 = 1;
const MNT_DETACH: u64 = 2;
const MNT_EXPIRE: u64 = 4;
const UMOUNT_NOFOLLOW: u64 = 8;
const UMOUNT_FLAGS: u64 = MNT_FORCE | MNT_DETACH | MNT_EXPIRE | UMOUNT_NOFOLLOW;
/// What `MNT_EXPIRE` can't come with.
const FORCE_OR_DETACH: u64 = MNT_FORCE | MNT_DETACH;

/// A tmpfs's permissions without a `mode=` option.
const TMPFS_MODE: u32 = 0o1777;

/// The `mode=` in a tmpfs's comma-separated options. The others (`uid=`,
/// `gid=`, `size=` and so on) are not kept.
fn tmpfs_mode(options: &[u8]) -> Result<u32, Errno> {
    let Some(mode) = options
        .split(|&b| b == b',')
        .find_map(|option| option.strip_prefix(b"mode="))
    else {
        return Ok(TMPFS_MODE);
    };
    let mode = std::str::from_utf8(mode).map_err(|_| Errno::EINVAL)?;
    u32::from_str_radix(mode, 8).map_err(|_| Errno::EINVAL)
}

impl Process {
    /// A string argument of `mount`, or `None` for a null pointer.
    fn mount_string(&mut self, addr: u64) -> Result<Option<Vec<u8>>, Errno> {
        if addr == 0 {
            return Ok(None);
        }
        self.read_cstr(addr, to_usize(PAGE_SIZE), Errno::EINVAL)
            .map(Some)
    }

    /// Resolves a path that must exist, following links.
    fn existing(&self, path: &[u8], follow: Follow) -> Result<Resolved, Errno> {
        let resolved = self.resolve_at(CWD, path, follow)?;
        resolved
            .host
            .symlink_metadata()
            .map_err(|e| Errno::from_io(&e))?;
        Ok(resolved)
    }

    /// `mount(source, target, type, flags, data)`.
    pub(super) fn sys_mount(
        &mut self,
        source: u64,
        target: u64,
        fs_type: u64,
        flags: u64,
        data: u64,
    ) -> SysResult {
        let source = self.mount_string(source)?;
        let fs_type = self.mount_string(fs_type)?;
        let data = self.mount_string(data)?.unwrap_or_default();
        let target = self.read_path(target)?;
        let target = self.existing(&target, Follow::Yes)?;
        let flags = if flags & MS_MGC_MSK == MS_MGC_VAL {
            flags & !MS_MGC_MSK
        } else {
            flags
        };
        if flags & MS_NOUSER != 0 {
            return Err(Errno::EINVAL.into());
        }
        if !self.credentials().capable(crate::creds::cap::SYS_ADMIN) {
            return Err(Errno::EPERM.into());
        }
        let root = self.root();
        let mount_point = root.is_mount_point(&target.guest);
        if flags & MS_REMOUNT != 0 {
            return if mount_point {
                Ok(0)
            } else {
                Err(Errno::EINVAL.into())
            };
        }
        if flags & MS_BIND != 0 {
            let source = self.existing(&source.unwrap_or_default(), Follow::Yes)?;
            if source.host.is_dir() != target.host.is_dir() {
                return Err(Errno::ENOTDIR.into());
            }
            self.root()
                .bind(&source, &target.guest, flags & MS_REC != 0);
            return Ok(0);
        }
        if flags & PROPAGATION != 0 {
            let kind = flags & PROPAGATION;
            if !kind.is_power_of_two() || !mount_point {
                return Err(Errno::EINVAL.into());
            }
            return Ok(0);
        }
        if flags & MS_MOVE != 0 {
            return Err(SysError::Unsupported("mount(MS_MOVE)".into()));
        }
        match fs_type.as_deref() {
            None => Err(Errno::EINVAL.into()),
            Some(kind @ (b"tmpfs" | b"bpf" | b"cgroup2")) => {
                if !target.host.is_dir() {
                    return Err(Errno::ENOTDIR.into());
                }
                // A bpffs's options (`mode=`, `delegate_*=`) are not kept.
                let tmpfs = match kind {
                    b"bpf" => Tmpfs::bpf()?,
                    b"cgroup2" => self.kernel().cgroups().file_system()?,
                    _ => Tmpfs::new(tmpfs_mode(&data)?)?,
                };
                let host = tmpfs.host().to_path_buf();
                self.root().mount(&target.guest, host, Some(tmpfs));
                Ok(0)
            }
            Some(other) => Err(SysError::Unsupported(format!(
                "mounting a {} file system",
                String::from_utf8_lossy(other)
            ))),
        }
    }

    /// `umount2(target, flags)`. Every unmount is as `MNT_DETACH`'s: what
    /// is open below it stays open, and what is mounted below it goes.
    pub(super) fn sys_umount2(&mut self, target: u64, flags: u64) -> SysResult {
        if flags & !UMOUNT_FLAGS != 0 {
            return Err(Errno::EINVAL.into());
        }
        let follow = if flags & UMOUNT_NOFOLLOW == 0 {
            Follow::Yes
        } else {
            Follow::No
        };
        let target = self.read_path(target)?;
        let target = self.existing(&target, follow)?;
        if !self.credentials().capable(crate::creds::cap::SYS_ADMIN) {
            return Err(Errno::EPERM.into());
        }
        if flags & MNT_EXPIRE != 0 {
            if flags & FORCE_OR_DETACH != 0 {
                return Err(Errno::EINVAL.into());
            }
            // Linux first marks the mount and answers EAGAIN.
            return Err(SysError::Unsupported("umount2(MNT_EXPIRE)".into()));
        }
        self.root().unmount(&target.guest)?;
        Ok(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::testing::TempDir;
    use crate::syscall::table::nr;
    use crate::syscall::testing::{err, process_in, ret};
    use crate::syscall::{SyscallError, SyscallResult};
    use std::os::unix::fs::PermissionsExt as _;

    /// A root with `/storage`, `/mnt/user`, `/etc/file` and a link to
    /// `/storage`, and a root process, with strings placed from `scratch`.
    struct Guest {
        p: Process,
        scratch: u64,
        next: u64,
        dir: TempDir,
    }

    impl Guest {
        fn new() -> Self {
            let dir = TempDir::new();
            for d in ["storage", "mnt/user", "etc"] {
                std::fs::create_dir_all(dir.path().join(d)).unwrap();
            }
            std::fs::write(dir.path().join("etc/file"), b"f").unwrap();
            std::os::unix::fs::symlink("/storage", dir.path().join("sdcard")).unwrap();
            let (mut p, scratch) = process_in(dir.path());
            p.set_ids_for_test(0);
            Self {
                p,
                scratch,
                next: 0,
                dir,
            }
        }

        fn string(&mut self, s: &str) -> u64 {
            let addr = self.scratch + self.next;
            let mut bytes = s.as_bytes().to_vec();
            bytes.push(0);
            self.p.mm.write_user(addr, &bytes).unwrap();
            self.next += bytes.len() as u64;
            addr
        }

        fn mount(
            &mut self,
            source: &str,
            target: &str,
            kind: &str,
            flags: u64,
            data: &str,
        ) -> Result<SyscallResult, SyscallError> {
            let addr = |g: &mut Self, s: &str| if s.is_empty() { 0 } else { g.string(s) };
            let args = [
                addr(self, source),
                addr(self, target),
                addr(self, kind),
                flags,
                addr(self, data),
                0,
            ];
            self.p.syscall(nr::MOUNT, args)
        }

        fn umount(&mut self, target: &str, flags: u64) -> Result<SyscallResult, SyscallError> {
            let target = self.string(target);
            self.p.syscall(nr::UMOUNT2, [target, flags, 0, 0, 0, 0])
        }

        fn host(&self, path: &str) -> std::path::PathBuf {
            self.p
                .root()
                .resolve(b"/", path.as_bytes(), Follow::Yes)
                .unwrap()
                .host
        }
    }

    #[test]
    fn links_are_made_in_a_tmpfs_mounted_over_a_directory() {
        const CWD: u64 = (-100i64).cast_unsigned();
        // As Zygote does for an app: /data/user/0 on a tmpfs.
        let mut g = Guest::new();
        assert_eq!(g.mount("tmpfs", "/mnt/user", "tmpfs", 0, ""), ret(0));
        let (target, link) = (g.string("/etc"), g.string("/mnt/user/0"));
        assert_eq!(
            g.p.syscall(nr::SYMLINKAT, [target, CWD, link, 0, 0, 0]),
            ret(0)
        );
        let beneath = g.dir.path().join("mnt/user/0");
        assert!(beneath.symlink_metadata().is_err(), "not under the mount");
        let file = g.string("/mnt/user/0/file");
        assert_eq!(g.p.syscall(nr::OPENAT, [CWD, file, 0, 0, 0, 0]), ret(3));
    }

    #[test]
    fn zygote_stages_storage_on_a_tmpfs() {
        let mut g = Guest::new();
        // Android's UnmountStorageOnInit, after unshare(CLONE_NEWNS).
        assert_eq!(g.mount("rootfs", "/", "", MS_SLAVE | MS_REC, ""), ret(0));
        let flags = 2 | 4 | 8; // MS_NOSUID | MS_NODEV | MS_NOEXEC
        let options = "uid=0,gid=1028,mode=0751";
        assert_eq!(
            g.mount("tmpfs", "/storage", "tmpfs", flags, options),
            ret(0)
        );
        assert_eq!(g.mount("", "/storage", "", MS_SHARED | MS_REC, ""), ret(0));
        let host = g.host("/storage");
        assert_ne!(host, g.dir.path().join("storage"));
        let mode = std::fs::metadata(&host).unwrap().permissions().mode();
        assert_eq!(mode & 0o7777, 0o751);
        // A child's view: a bind mount from the staging area.
        std::fs::create_dir(host.join("emulated")).unwrap();
        let bind = MS_BIND | MS_REC;
        assert_eq!(
            g.mount("/storage/emulated", "/mnt/user", "", bind, ""),
            ret(0)
        );
        assert_eq!(g.host("/mnt/user"), host.join("emulated"));
        // Through a link, as the target is followed.
        assert_eq!(g.host("/sdcard/emulated"), host.join("emulated"));
        // And unmounted again, the tmpfs goes with its last mount.
        assert_eq!(g.umount("/mnt/user", MNT_DETACH), ret(0));
        assert_eq!(g.umount("/storage", 0), ret(0));
        assert_eq!(g.host("/storage"), g.dir.path().join("storage"));
        assert!(!host.exists());
    }

    #[test]
    fn init_mounts_a_bpffs() {
        let mut g = Guest::new();
        // `mount bpf bpf /sys/fs/bpf nodev noexec nosuid`, here on /storage.
        assert_eq!(g.mount("bpf", "/storage", "bpf", 2 | 4 | 8, ""), ret(0));
        let host = g.host("/storage");
        assert_ne!(host, g.dir.path().join("storage"));
        let mode = std::fs::metadata(&host).unwrap().permissions().mode();
        assert_eq!(mode & 0o7777, 0o1777);
        assert!(g.p.root().in_bpffs(b"/storage/net_shared"));
        assert!(!g.p.root().in_bpffs(b"/etc"));
        assert_eq!(
            g.mount("bpf", "/etc/file", "bpf", 0, ""),
            err(Errno::ENOTDIR)
        );
    }

    #[test]
    fn mount_checks_in_linuxs_order() {
        let mut g = Guest::new();
        let tmpfs =
            |g: &mut Guest, target: &str, flags: u64| g.mount("tmpfs", target, "tmpfs", flags, "");
        assert_eq!(tmpfs(&mut g, "/missing", 0), err(Errno::ENOENT));
        assert_eq!(tmpfs(&mut g, "/etc/file", 0), err(Errno::ENOTDIR));
        assert_eq!(tmpfs(&mut g, "/storage", MS_NOUSER), err(Errno::EINVAL));
        // The old magic number is ignored.
        assert_eq!(
            g.mount("tmpfs", "/storage", "tmpfs", MS_MGC_VAL, ""),
            ret(0)
        );
        assert_eq!(
            g.mount("tmpfs", "/storage", "tmpfs", 0, "mode=9"),
            err(Errno::EINVAL)
        );
        assert_eq!(
            g.mount("tmpfs", "/storage", "", 0, ""),
            err(Errno::EINVAL),
            "no type"
        );
        assert!(matches!(
            g.mount("proc", "/storage", "proc", 0, ""),
            Err(SyscallError::Unsupported(_))
        ));
        assert!(matches!(
            g.mount("", "/storage", "", MS_MOVE, ""),
            Err(SyscallError::Unsupported(_))
        ));
        // Propagation and remounts only on a mount point, and one type.
        assert_eq!(g.mount("", "/etc", "", MS_PRIVATE, ""), err(Errno::EINVAL));
        assert_eq!(g.mount("", "/etc", "", MS_REMOUNT, ""), err(Errno::EINVAL));
        assert_eq!(g.mount("", "/storage", "", MS_REMOUNT | 1, ""), ret(0));
        assert_eq!(g.mount("", "/storage", "", 0x2_0000, ""), ret(0));
        assert_eq!(g.mount("", "/storage", "", 0x4_0000 | MS_REC, ""), ret(0));
        assert_eq!(
            g.mount("", "/storage", "", MS_SHARED | MS_SLAVE, ""),
            err(Errno::EINVAL)
        );
        // Bind mounts need a source of the target's kind.
        assert_eq!(
            g.mount("/missing", "/etc", "", MS_BIND, ""),
            err(Errno::ENOENT)
        );
        assert_eq!(
            g.mount("/etc/file", "/etc", "", MS_BIND, ""),
            err(Errno::ENOTDIR)
        );
        assert_eq!(
            g.mount("/etc", "/etc/file", "", MS_BIND, ""),
            err(Errno::ENOTDIR)
        );
        assert_eq!(g.mount("/etc/file", "/etc/file", "", MS_BIND, ""), ret(0));
        // A bind without MS_REC leaves what is mounted under the source.
        assert_eq!(g.mount("/", "/mnt/user", "", MS_BIND, ""), ret(0));
        assert_eq!(g.host("/mnt/user/storage"), g.dir.path().join("storage"));
        // Faults, then privilege.
        assert_eq!(
            g.p.syscall(nr::MOUNT, [0, 0x10, 0, 0, 0, 0]),
            err(Errno::EFAULT)
        );
        let target = g.string("/storage");
        assert_eq!(
            g.p.syscall(nr::MOUNT, [0x10, target, 0, 0, 0, 0]),
            err(Errno::EFAULT)
        );
        g.p.set_ids_for_test(1000);
        assert_eq!(
            tmpfs(&mut g, "/missing", 0),
            err(Errno::ENOENT),
            "lookup first"
        );
        assert_eq!(tmpfs(&mut g, "/storage", 0), err(Errno::EPERM));
    }

    #[test]
    fn umount2_checks_in_linuxs_order() {
        let mut g = Guest::new();
        assert_eq!(g.mount("tmpfs", "/storage", "tmpfs", 0, ""), ret(0));
        let host = g.host("/storage");
        assert_eq!(
            std::fs::metadata(&host).unwrap().permissions().mode() & 0o7777,
            TMPFS_MODE
        );
        assert_eq!(g.umount("/storage", 16), err(Errno::EINVAL), "unknown flag");
        assert_eq!(g.umount("/missing", 0), err(Errno::ENOENT));
        assert_eq!(g.umount("/etc", 0), err(Errno::EINVAL), "not a mount point");
        assert_eq!(
            g.umount("/storage", MNT_EXPIRE | MNT_FORCE),
            err(Errno::EINVAL)
        );
        assert_eq!(
            g.umount("/storage", MNT_EXPIRE | MNT_DETACH),
            err(Errno::EINVAL)
        );
        // Not following a link names the link, which is no mount point.
        assert_eq!(
            g.umount("/sdcard", 8),
            err(Errno::EINVAL),
            "UMOUNT_NOFOLLOW"
        );
        assert!(matches!(
            g.umount("/storage", 4),
            Err(SyscallError::Unsupported(_))
        ));
        g.p.set_ids_for_test(1000);
        assert_eq!(g.umount("/missing", 0), err(Errno::ENOENT), "lookup first");
        assert_eq!(g.umount("/storage", 0), err(Errno::EPERM));
        g.p.set_ids_for_test(0);
        assert_eq!(g.umount("/sdcard", MNT_FORCE), ret(0), "through the link");
        assert_eq!(g.mount("tmpfs", "/storage", "tmpfs", 0, ""), ret(0));
        assert_eq!(g.umount("/storage", 8), ret(0), "a mount point named");
        assert!(!host.exists());
    }

    #[test]
    fn unshare_gives_a_mount_table_of_ones_own() {
        let mut g = Guest::new();
        let shared = g.p.root().clone();
        assert_eq!(g.mount("tmpfs", "/storage", "tmpfs", 0, ""), ret(0));
        assert_eq!(
            shared.resolve(b"/", b"/storage", Follow::Yes).unwrap().host,
            g.host("/storage")
        );
        assert_eq!(g.p.syscall(nr::UNSHARE, [0x200, 0, 0, 0, 0, 0]), ret(0));
        assert_eq!(g.p.syscall(nr::UNSHARE, [0x4_0000, 0, 0, 0, 0, 0]), ret(0));
        assert_eq!(
            g.umount("/storage", 0),
            ret(0),
            "CLONE_FS and CLONE_SYSVSEM share on"
        );
        assert_eq!(
            shared.resolve(b"/", b"/storage", Follow::Yes).unwrap().host,
            g.host("/storage")
        );
        assert_eq!(g.mount("tmpfs", "/storage", "tmpfs", 0, ""), ret(0));
        assert_eq!(g.p.syscall(nr::UNSHARE, [0x2_0000, 0, 0, 0, 0, 0]), ret(0));
        assert_eq!(g.umount("/storage", 0), ret(0));
        assert_ne!(
            shared.resolve(b"/", b"/storage", Follow::Yes).unwrap().host,
            g.host("/storage")
        );
    }

    #[test]
    fn tmpfs_options() {
        assert_eq!(tmpfs_mode(b""), Ok(TMPFS_MODE));
        assert_eq!(tmpfs_mode(b"size=1m,mode=700,uid=0"), Ok(0o700));
        assert_eq!(tmpfs_mode(b"mode=x"), Err(Errno::EINVAL));
    }
}
