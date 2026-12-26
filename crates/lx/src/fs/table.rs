//! The file descriptor table.

use std::sync::Arc;

use super::description::Description;
use crate::errno::Errno;

/// The `RLIMIT_NOFILE` limit: Android raises the soft limit to this for app
/// processes.
pub const MAX_FDS: usize = 32768;

#[derive(Debug, Clone)]
struct Entry {
    file: Arc<Description>,
    cloexec: bool,
}

/// Maps descriptor numbers to open files. Duplicates share the open file
/// (and so its offset and status flags); the close-on-exec flag belongs to
/// the descriptor.
#[derive(Debug, Default, Clone)]
pub struct FdTable {
    entries: Vec<Option<Entry>>,
}

/// Interprets a system call's descriptor argument, which is a C `int`:
/// only the low 32 bits count.
pub fn fd_arg(arg: u64) -> Result<usize, Errno> {
    let fd = ((arg & 0xffff_ffff) as u32).cast_signed();
    usize::try_from(fd).map_err(|_| Errno::EBADF)
}

impl FdTable {
    /// An empty table.
    pub fn new() -> Self {
        Self::default()
    }

    /// The open file behind `fd`.
    pub fn get(&self, fd: usize) -> Result<&Arc<Description>, Errno> {
        self.entries
            .get(fd)
            .and_then(Option::as_ref)
            .map(|e| &e.file)
            .ok_or(Errno::EBADF)
    }

    /// Installs `file` at the lowest free descriptor at or above `min`.
    pub fn insert_from(
        &mut self,
        min: usize,
        file: Arc<Description>,
        cloexec: bool,
    ) -> Result<usize, Errno> {
        if min >= MAX_FDS {
            return Err(Errno::EINVAL);
        }
        let fd = (min..MAX_FDS)
            .find(|&fd| self.entries.get(fd).is_none_or(Option::is_none))
            .ok_or(Errno::EMFILE)?;
        self.set(fd, Entry { file, cloexec });
        Ok(fd)
    }

    /// Installs `file` at the lowest free descriptor.
    pub fn insert(&mut self, file: Arc<Description>, cloexec: bool) -> Result<usize, Errno> {
        self.insert_from(0, file, cloexec)
    }

    /// Installs `file` at exactly `fd`, closing what was there (`dup2`).
    pub fn insert_at(
        &mut self,
        fd: usize,
        file: Arc<Description>,
        cloexec: bool,
    ) -> Result<(), Errno> {
        if fd >= MAX_FDS {
            return Err(Errno::EBADF);
        }
        self.set(fd, Entry { file, cloexec });
        Ok(())
    }

    fn set(&mut self, fd: usize, entry: Entry) {
        if self.entries.len() <= fd {
            self.entries.resize(fd + 1, None);
        }
        self.entries[fd] = Some(entry);
    }

    /// Closes `fd`. The open file is released when its last descriptor (or
    /// mapping) goes.
    pub fn close(&mut self, fd: usize) -> Result<(), Errno> {
        self.entries
            .get_mut(fd)
            .and_then(Option::take)
            .map(drop)
            .ok_or(Errno::EBADF)
    }

    /// The close-on-exec flag of `fd`.
    pub fn cloexec(&self, fd: usize) -> Result<bool, Errno> {
        self.entries
            .get(fd)
            .and_then(Option::as_ref)
            .map(|e| e.cloexec)
            .ok_or(Errno::EBADF)
    }

    /// Sets the close-on-exec flag of `fd`.
    pub fn set_cloexec(&mut self, fd: usize, cloexec: bool) -> Result<(), Errno> {
        let entry = self
            .entries
            .get_mut(fd)
            .and_then(Option::as_mut)
            .ok_or(Errno::EBADF)?;
        entry.cloexec = cloexec;
        Ok(())
    }

    /// The open descriptors, in order.
    pub fn open_fds(&self) -> impl Iterator<Item = usize> + '_ {
        self.entries
            .iter()
            .enumerate()
            .filter_map(|(fd, slot)| slot.as_ref().map(|_| fd))
    }

    /// Number of free descriptor slots remaining below [`MAX_FDS`].
    pub fn free_slots(&self) -> usize {
        let used = self.entries.iter().filter(|slot| slot.is_some()).count();
        MAX_FDS - used
    }

    /// Closes every descriptor, as an exiting process does.
    pub fn close_all(&mut self) {
        self.entries.clear();
    }

    /// Closes every descriptor marked close-on-exec, as `execve` does:
    /// what they were open to.
    pub fn close_cloexec(&mut self) -> Vec<Arc<Description>> {
        let mut closed = Vec::new();
        for slot in &mut self.entries {
            if slot.as_ref().is_some_and(|e| e.cloexec) {
                closed.extend(slot.take().map(|e| e.file));
            }
        }
        closed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::testing::TempDir;
    use crate::fs::{OpenFile, OpenFlags, Resolved};

    fn file(dir: &TempDir) -> Arc<Description> {
        std::fs::write(dir.path().join("f"), b"0123456789").unwrap();
        let resolved = Resolved {
            guest: b"/f".to_vec(),
            host: dir.path().join("f"),
            kept: None,
        };
        Arc::new(
            OpenFile::open(&resolved, OpenFlags(OpenFlags::RDONLY), 0)
                .unwrap()
                .into(),
        )
    }

    #[test]
    fn lowest_free_descriptor() {
        let dir = TempDir::new();
        let f = file(&dir);
        let mut t = FdTable::new();
        assert_eq!(t.insert(Arc::clone(&f), false), Ok(0));
        assert_eq!(t.insert(Arc::clone(&f), true), Ok(1));
        assert_eq!(t.insert(Arc::clone(&f), false), Ok(2));
        t.close(1).unwrap();
        assert_eq!(t.insert(Arc::clone(&f), false), Ok(1), "reuses the hole");
        assert_eq!(t.insert_from(10, Arc::clone(&f), false), Ok(10));
        assert_eq!(t.insert_from(10, Arc::clone(&f), false), Ok(11));
        assert_eq!(t.insert_from(MAX_FDS, f, false), Err(Errno::EINVAL));
    }

    #[test]
    fn close_and_flags() {
        let dir = TempDir::new();
        let f = file(&dir);
        let mut t = FdTable::new();
        t.insert_at(5, Arc::clone(&f), true).unwrap();
        assert_eq!(t.free_slots(), MAX_FDS - 1);
        assert_eq!(t.cloexec(5), Ok(true));
        t.set_cloexec(5, false).unwrap();
        assert_eq!(t.cloexec(5), Ok(false));
        assert_eq!(t.close(5), Ok(()));
        assert_eq!(t.free_slots(), MAX_FDS);
        assert_eq!(t.close(5), Err(Errno::EBADF));
        assert_eq!(t.close(99_999), Err(Errno::EBADF));
        assert!(t.get(5).is_err());
        assert_eq!(t.cloexec(4), Err(Errno::EBADF));
        assert_eq!(t.set_cloexec(4, true), Err(Errno::EBADF));
        assert_eq!(t.insert_at(MAX_FDS, f, false), Err(Errno::EBADF));
    }

    #[test]
    fn duplicates_share_the_offset() {
        let dir = TempDir::new();
        let mut t = FdTable::new();
        let a = t.insert(file(&dir), false).unwrap();
        let b = t.insert(Arc::clone(t.get(a).unwrap()), false).unwrap();
        let mut buf = [0u8; 3];
        t.get(a).unwrap().read(&mut buf).unwrap();
        t.get(b).unwrap().read(&mut buf).unwrap();
        assert_eq!(&buf, b"345");
    }

    #[test]
    fn exhaustion() {
        let dir = TempDir::new();
        let f = file(&dir);
        let mut t = FdTable::new();
        t.insert_at(MAX_FDS - 1, Arc::clone(&f), false).unwrap();
        assert_eq!(t.insert_from(MAX_FDS - 1, f, false), Err(Errno::EMFILE));
    }

    #[test]
    fn descriptor_arguments_are_c_ints() {
        assert_eq!(fd_arg(3), Ok(3));
        assert_eq!(fd_arg(0xffff_ffff_0000_0004), Ok(4), "high bits ignored");
        assert_eq!(fd_arg(0xffff_ffff), Err(Errno::EBADF), "-1");
        assert_eq!(
            fd_arg((-100i64).cast_unsigned()),
            Err(Errno::EBADF),
            "AT_FDCWD is not a descriptor"
        );
    }

    #[test]
    fn clone_and_close_cloexec() {
        let dir = TempDir::new();
        let f = file(&dir);
        let mut parent = FdTable::new();
        let kept = parent.insert(Arc::clone(&f), false).unwrap();
        let closed = parent.insert(f, true).unwrap();

        let mut child = parent.clone();
        assert!(Arc::ptr_eq(
            parent.get(kept).unwrap(),
            child.get(kept).unwrap()
        ));
        assert_eq!(child.cloexec(kept), Ok(false));
        assert_eq!(child.cloexec(closed), Ok(true));

        let gone = child.close_cloexec();
        assert_eq!(gone.len(), 1);
        assert!(
            Arc::ptr_eq(&gone[0], parent.get(closed).unwrap()),
            "the one closed"
        );
        assert!(child.get(kept).is_ok());
        assert_eq!(child.get(closed).unwrap_err(), Errno::EBADF);
        assert!(parent.get(closed).is_ok(), "parent table untouched");
    }
}
