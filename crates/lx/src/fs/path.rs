//! Guest path resolution.
//!
//! The guest sees a Linux file hierarchy whose root is a host directory.
//! Paths are resolved one component at a time in guest terms, as the Linux
//! kernel does: `..` stops at the root, and every symbolic link is read and
//! its target resolved inside the guest hierarchy, so an absolute link such
//! as Android's `/system/lib64/libc.so -> /apex/...` lands inside the root
//! rather than in the host's `/apex`.
//!
//! Confinement is for correctness, not security: the guest is a program the
//! user chose to run.

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

use super::ids::IdMap;
use crate::errno::Errno;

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
}

/// How to treat a symbolic link in the last component.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Follow {
    /// Resolve it (most system calls).
    Yes,
    /// Leave it (`lstat`, `readlink`, `O_NOFOLLOW`).
    No,
}

/// The guest's view of the host file system: a root directory.
#[derive(Debug, Clone)]
pub struct Root {
    host: PathBuf,
    ids: IdMap,
}

impl Root {
    /// A guest hierarchy rooted at the host directory `host`.
    pub fn new(host: impl Into<PathBuf>) -> Self {
        Self {
            host: host.into(),
            ids: IdMap::Identity,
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

    /// The host location of a canonical guest path made of `components`.
    fn host_path(&self, components: &[Vec<u8>]) -> PathBuf {
        let mut guest = Vec::new();
        for c in components {
            guest.push(b'/');
            guest.extend_from_slice(c);
        }
        if let Some(device) = PASSTHROUGH_DEVICES.iter().find(|d| d.as_bytes() == guest) {
            return PathBuf::from(device);
        }
        let mut host = self.host.clone();
        for c in components {
            host.push(OsStr::from_bytes(c));
        }
        host
    }

    /// Resolves `path`, relative to the canonical guest directory `cwd` if
    /// it is not absolute. Every component before the last must exist; the
    /// last need not (so a file can be created).
    pub fn resolve(&self, cwd: &[u8], path: &[u8], follow: Follow) -> Result<Resolved, Errno> {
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
        let mut pending: Vec<Vec<u8>> = Vec::new(); // reversed: next is last
        push_components(&mut pending, path);
        if !path.starts_with(b"/") {
            push_components(&mut pending, cwd);
        }
        let mut links = 0;
        while let Some(component) = pending.pop() {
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
            let is_last = pending.iter().all(|c| c == b".");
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
                push_components(&mut pending, target);
            } else if !is_last && !metadata.is_dir() {
                return Err(Errno::ENOTDIR);
            }
        }
        let resolved = Resolved {
            guest: join(&current),
            host: self.host_path(&current),
        };
        if must_be_dir && resolved.host.symlink_metadata().is_ok_and(|m| !m.is_dir()) {
            return Err(Errno::ENOTDIR);
        }
        Ok(resolved)
    }
}

/// Pushes the components of `path` onto `stack` so that the first component
/// is popped first.
fn push_components(stack: &mut Vec<Vec<u8>>, path: &[u8]) {
    for c in path.split(|&b| b == b'/').rev().filter(|c| !c.is_empty()) {
        stack.push(c.to_vec());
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
