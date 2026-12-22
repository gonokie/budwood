//! SELinux as programs see it: present, and permissive.
//!
//! The runtime has no policy. Programs such as servicemanager insist that
//! SELinux be there (libselinux's `selinux_status_open` fails without
//! selinuxfs, and servicemanager aborts), so the runtime shows a selinuxfs
//! at `/sys/fs/selinux` describing a policy that denies nothing:
//!
//! - `status`, the page libselinux maps to learn of policy changes, says
//!   the policy is permissive and allows what it does not know;
//! - `enforce` and `deny_unknown` say the same;
//! - `policyvers` is the version of the policies Linux 6.12 takes, which
//!   Android asks of a kernel;
//! - there are no classes under `class/`, so libselinux finds none it
//!   knows, and with `deny_unknown` 0, `selinux_check_access` allows every
//!   check without asking the kernel.
//!
//! Each thread has its own contexts ([`Attrs`]), read and written through
//! `/proc/<pid>/attr/` as `getcon` and `setcon` do. With no policy, a
//! context is checked only for its form, here and through selinuxfs's
//! `context` file ([`ContextQuery`]). A program starts as [`CONTEXT`],
//! which is also the context Binder gives the nodes that ask for their
//! callers'.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::errno::Errno;

/// The first program's context, as the kernel gives it: NUL-terminated.
pub const CONTEXT: &[u8] = b"u:r:su:s0\0";

/// Where selinuxfs is mounted.
pub const MOUNT: &[u8] = b"/sys/fs/selinux";

/// `SELINUX_MAGIC`: selinuxfs's type, as `statfs` reports it.
pub const SELINUX_MAGIC: u64 = 0xf97c_ff8c;

/// `struct selinux_kernel_status`'s version.
const STATUS_VERSION: u32 = 1;

/// Whether canonical guest path `path` is selinuxfs or in it.
pub fn in_selinuxfs(path: &[u8]) -> bool {
    path.strip_prefix(MOUNT)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with(b"/"))
}

/// The selinuxfs file at canonical guest path `path`, if it is one.
pub fn selinuxfs_file(path: &[u8]) -> Option<Vec<u8>> {
    match path.strip_prefix(MOUNT)? {
        // `struct selinux_kernel_status`: version, sequence (even: no
        // update under way), enforcing, policy loads, deny_unknown.
        b"/status" => Some(
            [STATUS_VERSION, 0, 0, 0, 0]
                .iter()
                .flat_map(|word| word.to_le_bytes())
                .collect(),
        ),
        b"/enforce" | b"/deny_unknown" => Some(b"0".to_vec()),
        b"/policyvers" => Some(b"33".to_vec()),
        // A transaction file: what a read gives depends on the write
        // before it on the same descriptor.
        b"/context" => Some(Vec::new()),
        _ => None,
    }
}

/// Whether `context` has a context's form, `user:role:type:level`. The
/// level (`s0`, `s0:c512,c768`, ...) may itself hold colons.
pub fn valid_context(context: &[u8]) -> bool {
    let mut fields = context.splitn(4, |&b| b == b':');
    let names_ok = fields.by_ref().take(3).all(|field| {
        !field.is_empty()
            && field
                .iter()
                .all(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-')
    });
    names_ok
        && fields
            .next()
            .is_some_and(|level| !level.is_empty() && level.iter().all(u8::is_ascii_graphic))
}

/// The context a write gives, without the newline or NULs it may end
/// with; `None` for a write that clears the attribute, as an empty one or
/// one that starts with a newline or NUL does.
fn written_context(data: &[u8]) -> Result<Option<Vec<u8>>, Errno> {
    if matches!(data.first(), None | Some(b'\n' | 0)) {
        return Ok(None);
    }
    let data = data.strip_suffix(b"\n").unwrap_or(data);
    let end = data.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
    let context = &data[..end];
    if valid_context(context) {
        Ok(Some(context.to_vec()))
    } else {
        Err(Errno::EINVAL)
    }
}

/// One of a thread's contexts, as `/proc/<pid>/attr/` names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttrName {
    /// `current`: the thread's own.
    Current,
    /// `exec`: what its next `execve` runs as.
    Exec,
    /// `fscreate`: what files it creates are labelled.
    FsCreate,
    /// `keycreate`: what keys it creates are labelled.
    KeyCreate,
    /// `sockcreate`: what sockets it creates are labelled.
    SockCreate,
}

impl AttrName {
    /// The attribute named `name` in `/proc/<pid>/attr/`.
    pub fn from_name(name: &[u8]) -> Option<Self> {
        Some(match name {
            b"current" => Self::Current,
            b"exec" => Self::Exec,
            b"fscreate" => Self::FsCreate,
            b"keycreate" => Self::KeyCreate,
            b"sockcreate" => Self::SockCreate,
            _ => return None,
        })
    }
}

/// A thread's contexts, without NULs; `None` where none is set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attrs {
    current: Vec<u8>,
    exec: Option<Vec<u8>>,
    fscreate: Option<Vec<u8>>,
    keycreate: Option<Vec<u8>>,
    sockcreate: Option<Vec<u8>>,
}

impl Default for Attrs {
    fn default() -> Self {
        Self {
            current: CONTEXT.strip_suffix(b"\0").expect("NUL").to_vec(),
            exec: None,
            fscreate: None,
            keycreate: None,
            sockcreate: None,
        }
    }
}

impl Attrs {
    fn slot(&mut self, name: AttrName) -> &mut Option<Vec<u8>> {
        match name {
            AttrName::Current => unreachable!("current is always set"),
            AttrName::Exec => &mut self.exec,
            AttrName::FsCreate => &mut self.fscreate,
            AttrName::KeyCreate => &mut self.keycreate,
            AttrName::SockCreate => &mut self.sockcreate,
        }
    }

    /// Attribute `name` as a read gives it: NUL-terminated, or empty if
    /// it is not set.
    pub fn read(&mut self, name: AttrName) -> Vec<u8> {
        let value = match name {
            AttrName::Current => Some(&self.current),
            _ => self.slot(name).as_ref(),
        };
        value.map_or_else(Vec::new, |value| [value.as_slice(), b"\0"].concat())
    }

    /// Writes attribute `name` as a write of `data` to its file does.
    /// `current` cannot be cleared.
    pub fn write(&mut self, name: AttrName, data: &[u8]) -> Result<(), Errno> {
        let context = written_context(data)?;
        match (name, context) {
            (AttrName::Current, Some(context)) => self.current = context,
            (AttrName::Current, None) => return Err(Errno::EINVAL),
            (_, context) => *self.slot(name) = context,
        }
        Ok(())
    }

    /// What `execve` makes of them: the `exec` context, if set, becomes
    /// the current one, and the others are cleared.
    pub fn exec(&mut self) {
        if let Some(context) = self.exec.take() {
            self.current = context;
        }
        self.fscreate = None;
        self.keycreate = None;
        self.sockcreate = None;
    }
}

/// A thread's contexts, shared with the files open on them.
#[derive(Debug, Clone, Default)]
pub struct SharedAttrs(Arc<Mutex<Attrs>>);

impl SharedAttrs {
    /// The contexts.
    pub fn lock(&self) -> MutexGuard<'_, Attrs> {
        // Plain values, valid even if a holder panicked.
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A copy for a new thread or process, which starts with the same
    /// contexts but changes its own.
    #[must_use]
    pub fn inherit(&self) -> Self {
        Self(Arc::new(Mutex::new(self.lock().clone())))
    }
}

/// Reads from `contents` at `*offset`, as a file read does.
fn read_at(contents: &[u8], offset: &Mutex<usize>, buf: &mut [u8]) -> usize {
    let mut offset = offset.lock().unwrap_or_else(PoisonError::into_inner);
    let rest = contents.get(*offset..).unwrap_or_default();
    let len = rest.len().min(buf.len());
    buf[..len].copy_from_slice(&rest[..len]);
    *offset += len;
    len
}

/// An open `/proc/<pid>/attr/<name>` file.
#[derive(Debug)]
pub struct AttrFile {
    path: Vec<u8>,
    attrs: SharedAttrs,
    name: AttrName,
    /// Whether the thread that opened it owns the attributes: a thread
    /// may change only its own.
    own: bool,
    offset: Mutex<usize>,
}

impl AttrFile {
    /// The file at guest path `path` on attribute `name` of `attrs`.
    pub fn new(path: &[u8], attrs: SharedAttrs, name: AttrName, own: bool) -> Self {
        Self {
            path: path.to_vec(),
            attrs,
            name,
            own,
            offset: Mutex::new(0),
        }
    }

    /// Its path.
    pub fn path(&self) -> &[u8] {
        &self.path
    }

    /// The attribute as it is now, as a read gives it.
    pub fn contents(&self) -> Vec<u8> {
        self.attrs.lock().read(self.name)
    }

    /// Reads the attribute as it is now, from the file offset.
    pub fn read(&self, buf: &mut [u8]) -> usize {
        read_at(&self.contents(), &self.offset, buf)
    }

    /// Sets the attribute from `data`, written whole.
    pub fn write(&self, data: &[u8]) -> Result<usize, Errno> {
        if !self.own {
            return Err(Errno::EACCES);
        }
        self.attrs.lock().write(self.name, data)?;
        Ok(data.len())
    }
}

/// An open selinuxfs `context` file: a write asks whether a context is
/// valid, and a read then gives it back.
#[derive(Debug, Default)]
pub struct ContextQuery {
    answer: Mutex<Vec<u8>>,
    offset: Mutex<usize>,
}

impl ContextQuery {
    /// Checks the context `data` holds, keeping it for the next read.
    pub fn write(&self, data: &[u8]) -> Result<usize, Errno> {
        let context = written_context(data)?.ok_or(Errno::EINVAL)?;
        *self.answer.lock().unwrap_or_else(PoisonError::into_inner) =
            [context.as_slice(), b"\0"].concat();
        *self.offset.lock().unwrap_or_else(PoisonError::into_inner) = 0;
        Ok(data.len())
    }

    /// Reads the last context written, NUL-terminated.
    pub fn read(&self, buf: &mut [u8]) -> usize {
        let answer = self
            .answer
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        read_at(&answer, &self.offset, buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selinuxfs_is_permissive() {
        assert!(in_selinuxfs(b"/sys/fs/selinux"));
        assert!(in_selinuxfs(b"/sys/fs/selinux/status"));
        assert!(!in_selinuxfs(b"/sys/fs/selinuxx"));
        assert!(!in_selinuxfs(b"/sys/fs"));
        let status = selinuxfs_file(b"/sys/fs/selinux/status").unwrap();
        assert_eq!(status.len(), 20);
        assert_eq!(status[..4], STATUS_VERSION.to_le_bytes());
        assert!(status[4..].iter().all(|&b| b == 0));
        assert_eq!(selinuxfs_file(b"/sys/fs/selinux/enforce").unwrap(), b"0");
        assert_eq!(
            selinuxfs_file(b"/sys/fs/selinux/deny_unknown").unwrap(),
            b"0"
        );
        assert_eq!(
            selinuxfs_file(b"/sys/fs/selinux/policyvers").unwrap(),
            b"33"
        );
        assert_eq!(selinuxfs_file(b"/sys/fs/selinux/context").unwrap(), b"");
        assert_eq!(selinuxfs_file(b"/sys/fs/selinux/class/file/index"), None);
        assert_eq!(selinuxfs_file(b"/sys/fs/selinuxenforce"), None);
        assert_eq!(selinuxfs_file(b"/proc/self/status"), None);
    }

    #[test]
    fn contexts_are_checked_for_their_form() {
        for good in [
            &b"u:r:system_server:s0"[..],
            b"u:r:untrusted_app:s0:c512,c768",
            b"u:object_r:app_data_file:s0:c1,c256,c512,c768",
            b"u:r:hal_light-default:s0",
            b"u.x:r:su:s0",
        ] {
            assert!(valid_context(good), "{}", String::from_utf8_lossy(good));
        }
        for bad in [
            &b""[..],
            b"u:r:su",
            b"u:r::s0",
            b":r:su:s0",
            b"u::su:s0",
            b"u:r:su:",
            b"u:r:s u:s0",
            b"u:r:su:s 0",
            b"u:r:su:s0\n",
        ] {
            assert!(!valid_context(bad), "{}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn attributes_are_written_as_linux_writes_them() {
        let mut attrs = Attrs::default();
        assert_eq!(attrs.read(AttrName::Current), CONTEXT);
        assert_eq!(attrs.read(AttrName::Exec), b"");
        // A trailing newline or NUL is not part of the context.
        attrs.write(AttrName::Current, b"u:r:zygote:s0\n").unwrap();
        assert_eq!(attrs.read(AttrName::Current), b"u:r:zygote:s0\0");
        attrs
            .write(AttrName::Current, b"u:r:system_server:s0\0")
            .unwrap();
        assert_eq!(attrs.read(AttrName::Current), b"u:r:system_server:s0\0");
        assert_eq!(attrs.write(AttrName::Current, b"junk"), Err(Errno::EINVAL));
        assert_eq!(attrs.write(AttrName::Current, b""), Err(Errno::EINVAL));
        assert_eq!(attrs.write(AttrName::Current, b"\n"), Err(Errno::EINVAL));
        assert_eq!(attrs.read(AttrName::Current), b"u:r:system_server:s0\0");
        for name in [
            AttrName::Exec,
            AttrName::FsCreate,
            AttrName::KeyCreate,
            AttrName::SockCreate,
        ] {
            attrs.write(name, b"u:r:shell:s0").unwrap();
            assert_eq!(attrs.read(name), b"u:r:shell:s0\0");
            attrs.write(name, b"\0").unwrap();
            assert_eq!(attrs.read(name), b"", "a NUL clears it");
            attrs.write(name, b"u:r:shell:s0").unwrap();
            attrs.write(name, b"").unwrap();
            assert_eq!(attrs.read(name), b"", "so does nothing");
            assert_eq!(attrs.write(name, b"u:r"), Err(Errno::EINVAL));
        }
    }

    #[test]
    fn exec_runs_as_the_exec_context() {
        let mut attrs = Attrs::default();
        attrs.exec();
        assert_eq!(attrs, Attrs::default(), "nothing to change");
        for name in [
            AttrName::Exec,
            AttrName::FsCreate,
            AttrName::KeyCreate,
            AttrName::SockCreate,
        ] {
            attrs.write(name, b"u:r:shell:s0").unwrap();
        }
        attrs.exec();
        assert_eq!(attrs.read(AttrName::Current), b"u:r:shell:s0\0");
        for name in [
            AttrName::Exec,
            AttrName::FsCreate,
            AttrName::KeyCreate,
            AttrName::SockCreate,
        ] {
            assert_eq!(attrs.read(name), b"");
        }
    }

    #[test]
    fn attribute_names() {
        assert_eq!(AttrName::from_name(b"current"), Some(AttrName::Current));
        assert_eq!(AttrName::from_name(b"exec"), Some(AttrName::Exec));
        assert_eq!(AttrName::from_name(b"fscreate"), Some(AttrName::FsCreate));
        assert_eq!(AttrName::from_name(b"keycreate"), Some(AttrName::KeyCreate));
        assert_eq!(
            AttrName::from_name(b"sockcreate"),
            Some(AttrName::SockCreate)
        );
        assert_eq!(AttrName::from_name(b"prev"), None);
    }

    #[test]
    fn inherited_attributes_are_copies() {
        let parent = SharedAttrs::default();
        let child = parent.inherit();
        child
            .lock()
            .write(AttrName::Current, b"u:r:shell:s0")
            .unwrap();
        assert_eq!(parent.lock().read(AttrName::Current), CONTEXT);
        let file = AttrFile::new(
            b"/proc/self/attr/current",
            parent.clone(),
            AttrName::Current,
            true,
        );
        assert_eq!(file.write(b"u:r:zygote:s0"), Ok(13));
        assert_eq!(parent.lock().read(AttrName::Current), b"u:r:zygote:s0\0");
        assert_eq!(file.path(), b"/proc/self/attr/current");
    }

    #[test]
    fn attribute_files_read_from_their_offset() {
        let attrs = SharedAttrs::default();
        let file = AttrFile::new(
            b"/proc/self/attr/current",
            attrs.clone(),
            AttrName::Current,
            true,
        );
        let mut buf = [0u8; 4];
        assert_eq!(file.read(&mut buf), 4);
        assert_eq!(&buf, b"u:r:");
        let mut rest = [0u8; 64];
        assert_eq!(file.read(&mut rest), CONTEXT.len() - 4);
        assert_eq!(&rest[..CONTEXT.len() - 4], &CONTEXT[4..]);
        assert_eq!(file.read(&mut rest), 0, "at the end");
        let other = AttrFile::new(b"/proc/1/attr/exec", attrs.clone(), AttrName::Exec, false);
        assert_eq!(
            other.write(b"u:r:shell:s0"),
            Err(Errno::EACCES),
            "not its own"
        );
        assert_eq!(attrs.lock().read(AttrName::Exec), b"");
        assert_eq!(other.read(&mut rest), 0);
    }

    #[test]
    fn the_context_file_answers_what_was_written() {
        let query = ContextQuery::default();
        let mut buf = [0u8; 64];
        assert_eq!(query.read(&mut buf), 0, "nothing asked yet");
        assert_eq!(query.write(b"u:r:system_server:s0\0"), Ok(21));
        let answer = b"u:r:system_server:s0\0";
        assert_eq!(query.read(&mut buf), answer.len());
        assert_eq!(&buf[..answer.len()], answer);
        assert_eq!(query.read(&mut buf), 0);
        assert_eq!(query.write(b"u:r:shell:s0"), Ok(12));
        assert_eq!(query.read(&mut buf), 13, "a write starts a new answer");
        assert_eq!(query.write(b"bad"), Err(Errno::EINVAL));
        assert_eq!(query.write(b""), Err(Errno::EINVAL));
    }
}
