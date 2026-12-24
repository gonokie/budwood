//! Guest path resolution.
//!
//! The guest sees a Linux file hierarchy whose root is a host directory.
//! Paths are resolved one component at a time in guest terms, as the Linux
//! kernel does: `..` stops at the root, and every symbolic link is read and
//! its target resolved inside the guest hierarchy, so an absolute link such
//! as Android's `/system/lib64/libc.so -> /apex/...` lands inside the root
//! rather than in the host's `/apex`.
//!
//! The host walks the path found once more, and by then a directory on it may
//! have become a link, which the host would follow out of the root. So every
//! host path is one on which it follows none ([`no_links`]), if it can.

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, PoisonError, RwLock};

use super::access;
use super::ids::IdMap;
use crate::creds::Credentials;
use crate::errno::Errno;
use crate::fuse::{FileSystem, Kept, Names};
use crate::platform::no_links;

/// Linux's `PATH_MAX`, including the terminating NUL.
pub const PATH_MAX: usize = 4096;
/// Linux's `MAXSYMLINKS`.
const MAX_SYMLINKS: u32 = 40;

/// Host devices that appear at the same path in the guest.
const PASSTHROUGH_DEVICES: [&str; 4] = ["/dev/null", "/dev/zero", "/dev/random", "/dev/urandom"];

/// A resolved guest path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolved {
    /// The canonical guest path: absolute, with no `.`, `..` or symbolic
    /// links before the last component.
    pub guest: Vec<u8>,
    /// Where it is on the host.
    pub host: PathBuf,
    /// Whom to ask who may use it, if that is another program's to say.
    pub kept: Option<Kept>,
}

/// How to treat a symbolic link in the last component.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Follow {
    /// Resolve it (most system calls).
    Yes,
    /// Leave it (`lstat`, `readlink`, `O_NOFOLLOW`).
    No,
}

/// The guest's view of the host file system: a root directory, and what is
/// mounted on it.
///
/// Processes share their mounts, as a Linux mount namespace's members do:
/// a clone of a `Root` sees the same table until [`Root::unshare_mounts`].
#[derive(Debug, Clone)]
pub struct Root {
    host: PathBuf,
    ids: IdMap,
    mounts: Arc<RwLock<Vec<Mount>>>,
}

/// A host directory or file mounted at a canonical guest path.
#[derive(Debug, Clone)]
struct Mount {
    /// The guest path's components.
    at: Vec<Vec<u8>>,
    /// What the guest path is on the host.
    host: PathBuf,
    /// The directory of a tmpfs, kept while any table holds the mount.
    tmpfs: Option<Arc<Tmpfs>>,
    /// The user whose directories in it anyone may search: see
    /// [`Root::mount_passable`].
    passable: Option<u32>,
    /// The file system it is, if programs may keep it, and where in that:
    /// see [`Root::mount_kept`].
    keeper: Option<(Arc<FileSystem>, Names)>,
}

impl Mount {
    /// Whom to ask about what is at `rest` in it, if anyone keeps it now.
    fn kept(&self, rest: &[Vec<u8>]) -> Option<Kept> {
        let (system, inside) = self.keeper.as_ref()?;
        let keeper = system.keeper()?;
        let names = [inside.as_slice(), rest].concat();
        Some(Kept { keeper, names })
    }
}

/// A tmpfs's contents: an empty host directory, removed with its last mount.
/// The other file systems kept in memory are made of one too.
#[derive(Debug)]
pub struct Tmpfs {
    dir: PathBuf,
    kind: Kind,
}

/// What file system a [`Tmpfs`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Tmpfs,
    /// A bpffs, where BPF objects may also be pinned.
    Bpf,
    /// The cgroup v2 hierarchy (see [`crate::cgroup`]).
    Cgroup,
}

impl Kind {
    /// Its name, as `/proc/mounts` gives it.
    fn name(self) -> &'static str {
        match self {
            Self::Tmpfs => "tmpfs",
            Self::Bpf => "bpf",
            Self::Cgroup => "cgroup2",
        }
    }
}

/// A bpffs's permissions, as Linux makes its root: sticky, and anyone's.
const BPFFS_MODE: u32 = 0o1777;

impl Tmpfs {
    /// A new, empty file system with permissions `mode`.
    pub fn new(mode: u32) -> Result<Arc<Self>, Errno> {
        Self::make(mode, Kind::Tmpfs)
    }

    /// A new, empty bpffs, as `mount -t bpf` makes one.
    pub fn bpf() -> Result<Arc<Self>, Errno> {
        Self::make(BPFFS_MODE, Kind::Bpf)
    }

    /// An empty file system for [`crate::cgroup`] to fill.
    pub(crate) fn cgroup() -> Result<Arc<Self>, Errno> {
        Self::make(0o755, Kind::Cgroup)
    }

    fn make(mode: u32, kind: Kind) -> Result<Arc<Self>, Errno> {
        use std::os::unix::fs::PermissionsExt as _;
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let prefix = format!("budwood-tmpfs-{}-", std::process::id());
        let dir = create_numbered(&std::env::temp_dir(), &prefix, &NEXT)
            .map_err(|e| Errno::from_io(&e))?;
        let dir = no_links(dir);
        let tmpfs = Arc::new(Self { dir, kind });
        let permissions = std::fs::Permissions::from_mode(mode & 0o7777);
        std::fs::set_permissions(&tmpfs.dir, permissions).map_err(|e| Errno::from_io(&e))?;
        Ok(tmpfs)
    }

    /// Its host directory.
    pub fn host(&self) -> &Path {
        &self.dir
    }

    /// Whether it is a bpffs.
    pub fn is_bpf(&self) -> bool {
        self.kind == Kind::Bpf
    }
}

/// Makes a directory in `parent` named `prefix` and a number from `next`,
/// passing over names taken: a process killed before it could remove its
/// own leaves them to whichever gets its ID next.
fn create_numbered(parent: &Path, prefix: &str, next: &AtomicU64) -> std::io::Result<PathBuf> {
    loop {
        let number = next.fetch_add(1, Ordering::Relaxed);
        let dir = parent.join(format!("{prefix}{number}"));
        match std::fs::create_dir(&dir) {
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            made => return made.map(|()| dir),
        }
    }
}

impl Drop for Tmpfs {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// The one of `mounts` that the guest path made of `components` is in: the
/// latest that covers it. A mount hides what was at its path before, with
/// the mounts under it, so one covering the path that came earlier is
/// either hidden or shallower.
fn covering<'a>(mounts: &'a [Mount], components: &[Vec<u8>]) -> Option<&'a Mount> {
    mounts.iter().rfind(|m| components.starts_with(&m.at))
}

/// The components of a canonical guest path.
fn components(guest: &[u8]) -> Vec<Vec<u8>> {
    guest
        .split(|&b| b == b'/')
        .filter(|c| !c.is_empty())
        .map(<[u8]>::to_vec)
        .collect()
}

impl Root {
    /// A guest hierarchy rooted at the host directory `host`.
    pub fn new(host: impl Into<PathBuf>) -> Self {
        Self {
            host: no_links(host.into()),
            ids: IdMap::Identity,
            mounts: Arc::default(),
        }
    }

    /// The same hierarchy, with file owners shown through `ids`.
    #[must_use]
    pub fn with_ids(self, ids: IdMap) -> Self {
        Self { ids, ..self }
    }

    /// How host file owners appear in the guest.
    pub fn ids(&self) -> IdMap {
        self.ids
    }

    /// The host directory that is the guest's `/`.
    pub fn host(&self) -> &Path {
        &self.host
    }

    /// The host location of a canonical guest path made of `components`:
    /// under the mount it is in, else under the root.
    fn host_path(&self, components: &[Vec<u8>]) -> PathBuf {
        self.place(components, |_, _| ()).0
    }

    /// The host location, and what `of` says of the mount it is in, given
    /// the rest of the path.
    fn place<T>(
        &self,
        components: &[Vec<u8>],
        of: impl FnOnce(&Mount, &[Vec<u8>]) -> T,
    ) -> (PathBuf, Option<T>) {
        let mut guest = Vec::new();
        for c in components {
            guest.push(b'/');
            guest.extend_from_slice(c);
        }
        if let Some(device) = PASSTHROUGH_DEVICES.iter().find(|d| d.as_bytes() == guest) {
            return (PathBuf::from(device), None);
        }
        let mounts = self.mounts.read().unwrap_or_else(PoisonError::into_inner);
        let (mut host, rest, said) = match covering(&mounts, components) {
            Some(m) => {
                let rest = &components[m.at.len()..];
                (m.host.clone(), rest, Some(of(m, rest)))
            }
            None => (self.host.clone(), components, None),
        };
        for c in rest {
            host.push(OsStr::from_bytes(c));
        }
        (host, said)
    }

    /// Mounts `host` at the canonical guest path `at`, over anything there.
    /// A tmpfs's directory stays while the mount does.
    pub fn mount(&self, at: &[u8], host: PathBuf, tmpfs: Option<Arc<Tmpfs>>) {
        self.push_mount(Mount {
            at: components(at),
            host,
            tmpfs,
            passable: None,
            keeper: None,
        });
    }

    /// Mounts `host` at `at` as [`Root::mount`] does, for anyone to pass
    /// through the directories of user `owner` in it, on the way to one of
    /// their own. They may no more list or change them than elsewhere.
    pub fn mount_passable(&self, at: &[u8], host: PathBuf, owner: u32) {
        self.push_mount(Mount {
            at: components(at),
            host,
            tmpfs: None,
            passable: Some(owner),
            keeper: None,
        });
    }

    /// Mounts `host` at `at` as [`Root::mount_passable`] does, for the
    /// program that keeps `system`, once one does, to say who may use what
    /// in it. Anyone may then pass through its directories.
    pub fn mount_kept(&self, at: &[u8], host: PathBuf, owner: u32, system: Arc<FileSystem>) {
        self.push_mount(Mount {
            at: components(at),
            host,
            tmpfs: None,
            passable: Some(owner),
            keeper: Some((system, Names::new())),
        });
    }

    fn push_mount(&self, mut mount: Mount) {
        mount.host = no_links(mount.host);
        self.mounts
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .push(mount);
    }

    /// Whether anyone may search the directory at `host`, which is the
    /// guest path made of `components`, by the mount it is in.
    fn is_passable(&self, components: &[Vec<u8>], host: &Path) -> bool {
        let mounts = self.mounts.read().unwrap_or_else(PoisonError::into_inner);
        let mount = covering(&mounts, components);
        mount.is_some_and(|m| m.kept(&[]).is_some())
            || mount
                .and_then(|m| m.passable)
                .is_some_and(|owner| access::belongs_to(self.ids, host, owner))
    }

    /// Mounts at `at` what is at `source`, and, if `recursive`, what is
    /// mounted under `source` at the same places under `at`.
    pub fn bind(&self, source: &Resolved, at: &[u8], recursive: bool) {
        let (from, to) = (components(&source.guest), components(at));
        let below: Vec<Mount> = if recursive {
            let mounts = self.mounts.read().unwrap_or_else(PoisonError::into_inner);
            mounts
                .iter()
                // Not those a later mount hides.
                .filter(|m| covering(&mounts, &m.at).is_some_and(|top| std::ptr::eq(top, *m)))
                .filter_map(|m| {
                    let rest = m.at.strip_prefix(from.as_slice())?;
                    (!rest.is_empty()).then(|| Mount {
                        at: [to.as_slice(), rest].concat(),
                        ..m.clone()
                    })
                })
                .collect()
        } else {
            Vec::new()
        };
        let mut mounts = self.mounts.write().unwrap_or_else(PoisonError::into_inner);
        let within = covering(&mounts, &from);
        let passable = within.and_then(|m| m.passable);
        let keeper = within.and_then(|m| {
            let (system, inside) = m.keeper.as_ref()?;
            let inside = [inside.as_slice(), &from[m.at.len()..]].concat();
            Some((Arc::clone(system), inside))
        });
        mounts.push(Mount {
            at: to,
            host: source.host.clone(),
            tmpfs: None,
            passable,
            keeper,
        });
        mounts.extend(below);
    }

    /// Whether the canonical guest path `path` is in a bpffs, or is one.
    pub fn in_bpffs(&self, path: &[u8]) -> bool {
        let mounts = self.mounts.read().unwrap_or_else(PoisonError::into_inner);
        covering(&mounts, &components(path))
            .and_then(|m| m.tmpfs.as_ref())
            .is_some_and(|tmpfs| tmpfs.is_bpf())
    }

    /// Whether something is mounted at the canonical guest path `at`, or it
    /// is `/`.
    pub fn is_mount_point(&self, at: &[u8]) -> bool {
        let at = components(at);
        let mounts = self.mounts.read().unwrap_or_else(PoisonError::into_inner);
        at.is_empty() || covering(&mounts, &at).is_some_and(|m| m.at == at)
    }

    /// The mounts, as `/proc/mounts` lists them. What is not kept in memory
    /// is on the root's own file system.
    pub(crate) fn list_mounts(&self) -> Vec<u8> {
        let mounts = self.mounts.read().unwrap_or_else(PoisonError::into_inner);
        let mut out = b"rootfs / rootfs rw 0 0\n".to_vec();
        for mount in mounts.iter() {
            // A bind is of the file system its source is in.
            let kind = mounts
                .iter()
                .filter_map(|m| m.tmpfs.as_ref())
                .find(|tmpfs| mount.host.starts_with(&tmpfs.dir))
                .map_or("rootfs", |tmpfs| tmpfs.kind.name());
            out.extend_from_slice(kind.as_bytes());
            out.push(b' ');
            for &byte in &join(&mount.at) {
                if matches!(byte, b' ' | b'\t' | b'\n' | b'\\') {
                    out.extend_from_slice(format!("\\{byte:03o}").as_bytes());
                } else {
                    out.push(byte);
                }
            }
            out.extend_from_slice(format!(" {kind} rw 0 0\n").as_bytes());
        }
        out
    }

    /// Takes away the latest mount at the canonical guest path `at`, and
    /// what was mounted under it: `EINVAL` if nothing is mounted there.
    pub fn unmount(&self, at: &[u8]) -> Result<(), Errno> {
        let at = components(at);
        let mut mounts = self.mounts.write().unwrap_or_else(PoisonError::into_inner);
        let top = mounts
            .iter()
            .rposition(|m| at.starts_with(&m.at))
            .filter(|&top| mounts[top].at == at)
            .ok_or(Errno::EINVAL)?;
        let mut index = 0;
        mounts.retain(|m| {
            let keep = index < top || !m.at.starts_with(&at);
            index += 1;
            keep
        });
        Ok(())
    }

    /// Gives this root a mount table of its own, a copy of the shared one,
    /// as `unshare(CLONE_NEWNS)` does.
    pub fn unshare_mounts(&mut self) {
        let copy = self
            .mounts
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        self.mounts = Arc::new(RwLock::new(copy));
    }

    /// Resolves `path`, relative to the canonical guest directory `cwd` if
    /// it is not absolute. Every component before the last must exist; the
    /// last need not (so a file can be created). Nobody in the guest asks,
    /// so nothing is refused.
    pub fn resolve(&self, cwd: &[u8], path: &[u8], follow: Follow) -> Result<Resolved, Errno> {
        self.walk(None, cwd, path, follow)
    }

    /// [`Root::resolve`] for `who`, who must be allowed to search every
    /// directory that `path` leads through, `cwd` included but not those
    /// above it: `EACCES` otherwise. Where guest users are host users, the
    /// host checks that instead.
    pub fn resolve_for(
        &self,
        who: &Credentials,
        cwd: &[u8],
        path: &[u8],
        follow: Follow,
    ) -> Result<Resolved, Errno> {
        let who = (self.ids != IdMap::Identity).then_some(who);
        self.walk(who, cwd, path, follow)
    }

    fn walk(
        &self,
        who: Option<&Credentials>,
        cwd: &[u8],
        path: &[u8],
        follow: Follow,
    ) -> Result<Resolved, Errno> {
        if path.is_empty() {
            return Err(Errno::ENOENT);
        }
        if path.len() >= PATH_MAX {
            return Err(Errno::ENAMETOOLONG);
        }
        // A trailing slash requires a directory, and so follows links.
        let must_be_dir = path.ends_with(b"/");
        let follow = if must_be_dir { Follow::Yes } else { follow };

        let mut current: Vec<Vec<u8>> = Vec::new();
        // Reversed: next is last. Each with who must be allowed to look it
        // up, which for the working directory's own path is nobody.
        let mut pending: Vec<(Vec<u8>, Option<&Credentials>)> = Vec::new();
        push_components(&mut pending, path, who);
        if !path.starts_with(b"/") {
            push_components(&mut pending, cwd, None);
        }
        // What `current` is, if the last step looked at it.
        let mut looked_at: Option<std::fs::Metadata> = None;
        let mut links = 0;
        while let Some((component, who)) = pending.pop() {
            let directory = looked_at.take();
            if let Some(who) = who {
                let host = self.host_path(&current);
                let directory = match directory {
                    Some(directory) => directory,
                    None => std::fs::symlink_metadata(&host).map_err(|e| Errno::from_io(&e))?,
                };
                if directory.is_dir() {
                    access::check_search(self.ids, who, &host, &directory).or_else(|errno| {
                        if self.is_passable(&current, &host) {
                            Ok(())
                        } else {
                            Err(errno)
                        }
                    })?;
                }
            }
            match component.as_slice() {
                b"." => continue,
                b".." => {
                    current.pop();
                    continue;
                }
                _ => {}
            }
            if component.len() > 255 {
                return Err(Errno::ENAMETOOLONG);
            }
            current.push(component);
            let is_last = pending.iter().all(|(c, _)| c == b".");
            let host = self.host_path(&current);
            let metadata = match std::fs::symlink_metadata(&host) {
                Ok(m) => m,
                Err(e) if is_last && e.kind() == std::io::ErrorKind::NotFound => break,
                Err(e) => return Err(Errno::from_io(&e)),
            };
            if metadata.file_type().is_symlink() && (!is_last || follow == Follow::Yes) {
                links += 1;
                if links > MAX_SYMLINKS {
                    return Err(Errno::ELOOP);
                }
                let target = std::fs::read_link(&host).map_err(|e| Errno::from_io(&e))?;
                let target = target.as_os_str().as_bytes();
                current.pop();
                if target.starts_with(b"/") {
                    current.clear();
                }
                push_components(&mut pending, target, who);
            } else if !is_last && !metadata.is_dir() {
                return Err(Errno::ENOTDIR);
            } else {
                looked_at = Some(metadata);
            }
        }
        let (host, kept) = self.place(&current, Mount::kept);
        let resolved = Resolved {
            guest: join(&current),
            host,
            kept: kept.flatten(),
        };
        if must_be_dir && resolved.host.symlink_metadata().is_ok_and(|m| !m.is_dir()) {
            return Err(Errno::ENOTDIR);
        }
        Ok(resolved)
    }
}

/// Pushes the components of `path`, which `who` looks up, onto `stack` so
/// that the first component is popped first.
fn push_components<'a>(
    stack: &mut Vec<(Vec<u8>, Option<&'a Credentials>)>,
    path: &[u8],
    who: Option<&'a Credentials>,
) {
    for c in path.split(|&b| b == b'/').rev().filter(|c| !c.is_empty()) {
        stack.push((c.to_vec(), who));
    }
}

/// The absolute path made of `components`.
fn join(components: &[Vec<u8>]) -> Vec<u8> {
    if components.is_empty() {
        return b"/".to_vec();
    }
    let mut path = Vec::new();
    for c in components {
        path.push(b'/');
        path.extend_from_slice(c);
    }
    path
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::testing::TempDir;
    use std::os::unix::fs::symlink;

    /// A scratch root:
    /// ```text
    /// /bin/tool          file
    /// /lib -> /apex/rt/lib      absolute link
    /// /apex/rt/lib/libc.so      file
    /// /apex/rt/lib/libm.so -> libc.so   relative link
    /// /loop -> /loop
    /// /up -> ../../../apex      climbs above the root
    /// /file                     a file
    /// /dev                      an empty directory, as in Android's root
    /// ```
    fn tree() -> (TempDir, Root) {
        let dir = TempDir::new();
        let p = dir.path();
        std::fs::create_dir_all(p.join("bin")).unwrap();
        std::fs::write(p.join("bin/tool"), b"x").unwrap();
        std::fs::create_dir_all(p.join("apex/rt/lib")).unwrap();
        std::fs::write(p.join("apex/rt/lib/libc.so"), b"c").unwrap();
        symlink("libc.so", p.join("apex/rt/lib/libm.so")).unwrap();
        symlink("/apex/rt/lib", p.join("lib")).unwrap();
        symlink("/loop", p.join("loop")).unwrap();
        symlink("../../../apex", p.join("up")).unwrap();
        std::fs::write(p.join("file"), b"f").unwrap();
        std::fs::create_dir(p.join("dev")).unwrap();
        let root = Root::new(p);
        (dir, root)
    }

    fn guest(root: &Root, cwd: &str, path: &str, follow: Follow) -> Result<String, Errno> {
        root.resolve(cwd.as_bytes(), path.as_bytes(), follow)
            .map(|r| String::from_utf8(r.guest).unwrap())
    }

    fn host(root: &Root, path: &str) -> PathBuf {
        root.resolve(b"/", path.as_bytes(), Follow::Yes)
            .unwrap()
            .host
    }

    #[test]
    fn a_mount_hides_earlier_ones_under_it() {
        // As Android does: /data/user/0 is bound, then an app's own empty
        // /data/user is mounted over it.
        let dir = TempDir::new();
        for d in ["user/0", "data", "copy/0"] {
            std::fs::create_dir_all(dir.path().join(d)).unwrap();
        }
        let root = Root::new(dir.path());
        let host = |path: &str| {
            root.resolve(b"/", path.as_bytes(), Follow::No)
                .unwrap()
                .host
        };
        let data = root.resolve(b"/", b"/data", Follow::Yes).unwrap();
        root.bind(&data, b"/user/0", false);
        assert_eq!(host("/user/0"), dir.path().join("data"));

        let tmpfs = Tmpfs::new(0o755).unwrap();
        root.mount(b"/user", tmpfs.host().into(), Some(Arc::clone(&tmpfs)));
        assert_eq!(host("/user/0"), tmpfs.host().join("0"));
        assert!(!root.is_mount_point(b"/user/0"));
        assert_eq!(root.unmount(b"/user/0"), Err(Errno::EINVAL));
        // A recursive bind leaves the hidden mount behind.
        let user = root.resolve(b"/", b"/user", Follow::Yes).unwrap();
        root.bind(&user, b"/copy", true);
        assert_eq!(host("/copy/0"), tmpfs.host().join("0"));
        root.unmount(b"/copy").unwrap();

        // One made later, on top, shows; without the two, the first does.
        std::fs::create_dir(tmpfs.host().join("0")).unwrap();
        root.bind(&data, b"/user/0", false);
        assert_eq!(host("/user/0"), dir.path().join("data"));
        root.unmount(b"/user/0").unwrap();
        assert_eq!(host("/user/0"), tmpfs.host().join("0"));
        root.unmount(b"/user").unwrap();
        assert!(root.is_mount_point(b"/user/0"));
        assert_eq!(host("/user/0"), dir.path().join("data"));
    }

    #[test]
    fn numbered_directories_pass_over_names_taken() {
        let dir = TempDir::new();
        let next = AtomicU64::new(3);
        std::fs::create_dir(dir.path().join("t-3")).unwrap();
        std::fs::write(dir.path().join("t-3/kept"), b"").unwrap();
        std::fs::create_dir(dir.path().join("t-4")).unwrap();
        let made = create_numbered(dir.path(), "t-", &next).unwrap();
        assert_eq!(made, dir.path().join("t-5"));
        assert!(made.is_dir() && dir.path().join("t-3/kept").exists());
        // Any other failure is the caller's to know of.
        let missing = create_numbered(&dir.path().join("none"), "t-", &next);
        assert_eq!(missing.unwrap_err().kind(), std::io::ErrorKind::NotFound);
    }

    #[test]
    fn mounts_cover_their_paths_and_links_and_dotdot_cross_them() {
        let (dir, root) = tree();
        let tmpfs = Tmpfs::new(0o751).unwrap();
        std::fs::create_dir(tmpfs.host().join("sub")).unwrap();
        root.mount(
            b"/bin",
            tmpfs.host().to_path_buf(),
            Some(Arc::clone(&tmpfs)),
        );
        assert_eq!(host(&root, "/bin"), tmpfs.host());
        assert_eq!(host(&root, "/bin/sub"), tmpfs.host().join("sub"));
        assert_eq!(
            root.resolve(b"/", b"/bin/tool/x", Follow::Yes),
            Err(Errno::ENOENT),
            "the old contents are hidden"
        );
        assert_eq!(host(&root, "/bin/sub/../../file"), dir.path().join("file"));
        assert_eq!(
            guest(&root, "/bin/sub", "../../lib", Follow::Yes).unwrap(),
            "/apex/rt/lib"
        );
        assert_eq!(
            host(&root, "/binary"),
            dir.path().join("binary"),
            "not a prefix"
        );
        // A link into the mount, and a mount inside the mount.
        symlink("/bin/sub", dir.path().join("into")).unwrap();
        assert_eq!(host(&root, "/into"), tmpfs.host().join("sub"));
        root.mount(b"/bin/sub", dir.path().join("apex"), None);
        assert_eq!(host(&root, "/into/rt"), dir.path().join("apex/rt"));
        assert!(root.is_mount_point(b"/bin/sub") && root.is_mount_point(b"/"));
        assert!(!root.is_mount_point(b"/bin/su") && !root.is_mount_point(b"/apex"));
        // Taking away /bin takes what is mounted under it too.
        let host_dir = tmpfs.host().to_path_buf();
        drop(tmpfs);
        assert!(host_dir.exists(), "kept while mounted");
        assert_eq!(root.unmount(b"/bin/su"), Err(Errno::EINVAL));
        root.unmount(b"/bin").unwrap();
        assert_eq!(host(&root, "/bin/tool"), dir.path().join("bin/tool"));
        assert!(!root.is_mount_point(b"/bin/sub"));
        assert!(!host_dir.exists(), "gone with its last mount");
        assert_eq!(root.unmount(b"/bin"), Err(Errno::EINVAL));
    }

    #[test]
    fn mounts_stack_and_unmount_from_the_top() {
        let (dir, root) = tree();
        let p = dir.path();
        root.mount(b"/bin", p.join("apex"), None);
        root.mount(b"/bin/rt", p.join("dev"), None);
        root.mount(b"/bin", p.join("apex/rt"), None);
        assert_eq!(host(&root, "/bin/lib"), p.join("apex/rt/lib"));
        assert_eq!(
            host(&root, "/bin/rt"),
            p.join("apex/rt/rt"),
            "the lower one's mount is hidden"
        );
        root.unmount(b"/bin").unwrap();
        assert_eq!(
            host(&root, "/bin/rt/lib"),
            p.join("dev/lib"),
            "and shows again"
        );
        root.unmount(b"/bin").unwrap();
        assert_eq!(host(&root, "/bin/rt"), p.join("bin/rt"), "and goes with it");
    }

    #[test]
    fn bind_mounts_carry_what_is_under_them_if_recursive() {
        let (dir, root) = tree();
        let p = dir.path();
        root.mount(b"/apex/rt", p.join("dev"), None);
        root.mount(b"/bin/deeper/still", p.join("dev"), None);
        let apex = root.resolve(b"/", b"/apex", Follow::Yes).unwrap();
        root.bind(&apex, b"/bin", false);
        assert_eq!(
            host(&root, "/bin/rt"),
            p.join("apex/rt"),
            "not the submount"
        );
        root.unmount(b"/bin").unwrap();
        root.bind(&apex, b"/bin", true);
        assert_eq!(host(&root, "/bin/rt"), p.join("dev"));
        assert!(root.is_mount_point(b"/bin/rt"));
        assert!(
            !root.is_mount_point(b"/bin/bin/deeper/still"),
            "only what is under the source"
        );
        // A file onto a file.
        let file = root.resolve(b"/", b"/file", Follow::Yes).unwrap();
        root.bind(&file, b"/bin/tool", false);
        assert_eq!(host(&root, "/bin/tool"), p.join("file"));
    }

    #[test]
    fn clones_share_mounts_until_one_unshares() {
        let (dir, root) = tree();
        let p = dir.path();
        let mut other = root.clone();
        root.mount(b"/bin", p.join("apex"), None);
        assert_eq!(host(&other, "/bin/rt"), p.join("apex/rt"), "shared");
        other.unshare_mounts();
        root.mount(b"/dev", p.join("apex"), None);
        other.unmount(b"/bin").unwrap();
        assert_eq!(host(&root, "/bin/rt"), p.join("apex/rt"));
        assert_eq!(host(&other, "/bin"), p.join("bin"));
        assert_eq!(host(&other, "/dev"), p.join("dev"));
    }

    #[test]
    fn a_bpffs_is_where_one_is_mounted_and_below() {
        let (dir, root) = tree();
        let bpf = Tmpfs::bpf().unwrap();
        root.mount(b"/sys/fs/bpf", bpf.host().to_path_buf(), Some(bpf));
        let plain = Tmpfs::new(0o755).unwrap();
        root.mount(b"/dev", plain.host().to_path_buf(), Some(plain));
        root.mount(b"/bin", dir.path().join("apex"), None);
        assert!(root.in_bpffs(b"/sys/fs/bpf"));
        assert!(root.in_bpffs(b"/sys/fs/bpf/net_shared/map_x"));
        assert!(!root.in_bpffs(b"/sys/fs"));
        assert!(!root.in_bpffs(b"/sys/fs/bpfx"));
        assert!(!root.in_bpffs(b"/dev/x"));
        assert!(!root.in_bpffs(b"/bin/x"));
        assert!(!root.in_bpffs(b"/"));
        // A plain mount over part of it is not.
        root.mount(b"/sys/fs/bpf/plain", dir.path().join("apex"), None);
        assert!(!root.in_bpffs(b"/sys/fs/bpf/plain/x"));
        assert!(root.in_bpffs(b"/sys/fs/bpf/other"));
    }

    #[test]
    fn a_tmpfs_starts_empty_with_its_mode() {
        use std::os::unix::fs::PermissionsExt as _;
        let tmpfs = Tmpfs::new(0o40751).unwrap();
        let metadata = std::fs::metadata(tmpfs.host()).unwrap();
        assert_eq!(metadata.permissions().mode() & 0o7777, 0o751);
        assert_eq!(std::fs::read_dir(tmpfs.host()).unwrap().count(), 0);
        assert!(!tmpfs.is_bpf());
        let bpf = Tmpfs::bpf().unwrap();
        let metadata = std::fs::metadata(bpf.host()).unwrap();
        assert_eq!(metadata.permissions().mode() & 0o7777, 0o1777);
        assert!(bpf.is_bpf());
        let other = Tmpfs::new(0o755).unwrap();
        assert_ne!(other.host(), tmpfs.host());
        let dir = other.host().to_path_buf();
        std::fs::write(dir.join("f"), b"x").unwrap();
        drop(other);
        assert!(!dir.exists());
    }

    #[test]
    fn plain_and_relative_paths() {
        let (_dir, root) = tree();
        assert_eq!(
            guest(&root, "/", "/bin/tool", Follow::Yes),
            Ok("/bin/tool".into())
        );
        assert_eq!(
            guest(&root, "/bin", "tool", Follow::Yes),
            Ok("/bin/tool".into())
        );
        assert_eq!(
            guest(&root, "/bin", "./../bin//tool", Follow::Yes),
            Ok("/bin/tool".into())
        );
        assert_eq!(guest(&root, "/", "/", Follow::Yes), Ok("/".into()));
        assert_eq!(
            guest(&root, "/", "/..", Follow::Yes),
            Ok("/".into()),
            "`..` stops at the root"
        );
        let resolved = root.resolve(b"/", b"/bin/tool", Follow::Yes).unwrap();
        assert_eq!(resolved.host, root.host().join("bin/tool"));
    }

    #[test]
    fn symlinks_resolve_inside_the_root() {
        let (_dir, root) = tree();
        assert_eq!(
            guest(&root, "/", "/lib/libc.so", Follow::Yes),
            Ok("/apex/rt/lib/libc.so".into())
        );
        assert_eq!(
            guest(&root, "/", "/lib/libm.so", Follow::Yes),
            Ok("/apex/rt/lib/libc.so".into())
        );
        assert_eq!(
            guest(&root, "/", "/lib/libm.so", Follow::No),
            Ok("/apex/rt/lib/libm.so".into())
        );
        assert_eq!(
            guest(&root, "/", "/up/rt", Follow::Yes),
            Ok("/apex/rt".into()),
            "clamped at the root"
        );
        assert_eq!(
            guest(&root, "/", "/lib/../lib/libc.so", Follow::Yes),
            Ok("/apex/rt/lib/libc.so".into())
        );
    }

    /// Between a path's resolution and its use, another program swaps a
    /// directory for a link out of the root.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_link_put_there_later_leads_nowhere() {
        use crate::fs::{OpenFile, OpenFlags, host_stat};
        let (dir, root) = tree();
        let outside = TempDir::new();
        std::fs::write(outside.path().join("tool"), b"the user's").unwrap();
        let tmpfs = Tmpfs::new(0o755).unwrap();
        std::fs::create_dir(tmpfs.host().join("bin")).unwrap();
        std::fs::write(tmpfs.host().join("bin/tool"), b"").unwrap();
        root.mount(b"/lib", tmpfs.host().into(), Some(Arc::clone(&tmpfs)));
        for (path, parent) in [
            ("/bin/tool", dir.path().join("bin")),
            ("/lib/bin/tool", tmpfs.host().join("bin")),
        ] {
            let found = root.resolve(b"/", path.as_bytes(), Follow::Yes).unwrap();
            let open = |flags| OpenFile::open(&found, OpenFlags(flags), 0o600).map(|_| ());
            assert_eq!(open(OpenFlags::RDWR), Ok(()));
            std::fs::rename(&parent, parent.with_extension("old")).unwrap();
            symlink(outside.path(), &parent).unwrap();
            assert_eq!(open(OpenFlags::RDWR), Err(Errno::ELOOP), "{path}");
            assert_eq!(open(OpenFlags::CREAT), Err(Errno::ELOOP), "{path}");
            assert_eq!(host_stat(&found.host, true).err(), Some(Errno::ELOOP));
            let removed = std::fs::remove_file(&found.host).unwrap_err();
            assert_eq!(Errno::from_io(&removed), Errno::ELOOP);
            // The guest's own walk takes the link for one of its own.
            let again = root.resolve(b"/", path.as_bytes(), Follow::Yes);
            assert_eq!(again.err(), Some(Errno::ENOENT));
        }
        assert!(outside.path().join("tool").exists());
    }

    #[test]
    fn missing_last_component_is_allowed() {
        let (_dir, root) = tree();
        assert_eq!(
            guest(&root, "/", "/bin/new", Follow::Yes),
            Ok("/bin/new".into())
        );
        assert_eq!(
            guest(&root, "/", "/nope/new", Follow::Yes),
            Err(Errno::ENOENT)
        );
    }

    #[test]
    fn errors() {
        let (_dir, root) = tree();
        assert_eq!(guest(&root, "/", "", Follow::Yes), Err(Errno::ENOENT));
        assert_eq!(guest(&root, "/", "/loop", Follow::Yes), Err(Errno::ELOOP));
        assert_eq!(guest(&root, "/", "/loop", Follow::No), Ok("/loop".into()));
        assert_eq!(
            guest(&root, "/", "/file/x", Follow::Yes),
            Err(Errno::ENOTDIR)
        );
        assert_eq!(
            guest(&root, "/", "/file/", Follow::Yes),
            Err(Errno::ENOTDIR)
        );
        assert_eq!(guest(&root, "/", "/bin/", Follow::Yes), Ok("/bin".into()));
        let long = format!("/{}", "a".repeat(256));
        assert_eq!(
            guest(&root, "/", &long, Follow::Yes),
            Err(Errno::ENAMETOOLONG)
        );
        let huge = "/a".repeat(PATH_MAX / 2);
        assert_eq!(
            guest(&root, "/", &huge, Follow::Yes),
            Err(Errno::ENAMETOOLONG)
        );
    }

    #[test]
    fn devices_pass_through() {
        let (_dir, root) = tree();
        let null = root.resolve(b"/", b"/dev/null", Follow::Yes).unwrap();
        assert_eq!(null.host, PathBuf::from("/dev/null"));
        let urandom = root
            .resolve(b"/dev", b"../dev/urandom", Follow::Yes)
            .unwrap();
        assert_eq!(urandom.host, PathBuf::from("/dev/urandom"));
        let other = root.resolve(b"/", b"/dev/tty", Follow::Yes).unwrap();
        assert_eq!(
            other.host,
            root.host().join("dev/tty"),
            "only listed devices pass through"
        );
    }
}
