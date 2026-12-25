//! Writes the files of a file system to the Mac, each with the owner, mode and
//! label it has there.

use std::collections::HashSet;
use std::ffi::{CStr, CString, OsStr};
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, Write as _};
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{
    FileExt as _, MetadataExt as _, OpenOptionsExt as _, PermissionsExt as _, chown, symlink,
};
use std::path::{Path, PathBuf};

use super::ext4::{DIRECTORY, Ext4, Inode, KIND, LINK, REGULAR};

/// Where budwood keeps what the Mac cannot: a guest's owner, as `uid:gid`, and
/// its `security.selinux`. The Mac's owner stays the user.
const OWNER: &CStr = c"user.budwood.owner";
const LABEL: &CStr = c"user.budwood.attr.security.selinux";
const SETGID: u32 = 0o2000;

/// A file to write.
#[derive(Debug)]
pub(super) struct Node<'a> {
    system: Ext4<'a>,
    inode: Inode<'a>,
    path: PathBuf,
}

/// The files of a file system. Its directories are there already.
#[derive(Debug)]
pub(super) struct Tree<'a> {
    files: Vec<Node<'a>>,
    /// Each after the one it is in.
    directories: Vec<Node<'a>>,
}

impl<'a> Tree<'a> {
    /// Makes the directories of `system` at `to`. If `only` is given, there are
    /// just those files, and the directories they are in.
    pub(super) fn make(
        system: &Ext4<'a>,
        to: &Path,
        only: Option<&[&str]>,
    ) -> Result<Self, String> {
        let mut tree = Self {
            files: Vec::new(),
            directories: Vec::new(),
        };
        let node = |inode, path| Node {
            system: *system,
            inode,
            path,
        };
        let mut left = vec![(node(system.root()?, to.to_owned()), String::new())];
        while let Some((directory, inside)) = left.pop() {
            // One that a partition is put on is there already. It must not be
            // a link, which would lead elsewhere.
            match fs::symlink_metadata(&directory.path) {
                Ok(there) if there.is_dir() => {}
                Ok(_) => return Err(directory.failed(&"it is there already")),
                Err(_) => fs::create_dir(&directory.path).map_err(|e| directory.failed(&e))?,
            }
            let mut listed = system.list(&directory.inode)?;
            keep_last(&mut listed);
            for (name, number) in listed {
                let inside = format!("{inside}{}", String::from_utf8_lossy(name));
                let inode = system.inode(number)?;
                let is_directory = inode.mode & KIND == DIRECTORY;
                let is_wanted = |wanted: &&str| {
                    let rest = wanted.strip_prefix(&inside);
                    rest.is_some_and(|rest| {
                        rest.is_empty() || is_directory && rest.starts_with('/')
                    })
                };
                if only.is_some_and(|only| !only.iter().any(is_wanted)) {
                    continue;
                }
                let node = node(inode, directory.path.join(OsStr::from_bytes(name)));
                if is_directory {
                    left.push((node, inside + "/"));
                } else {
                    tree.files.push(node);
                }
            }
            tree.directories.push(directory);
        }
        if only.is_some_and(|only| only.len() != tree.files.len()) {
            return Err("the image does not have all files that budwood needs".into());
        }
        Ok(tree)
    }

    pub(super) fn files(&self) -> impl Iterator<Item = &Node<'a>> {
        self.files.iter()
    }

    /// Gives the directories what is theirs, once their files are written: it
    /// may be that nobody can write to them after.
    pub(super) fn finish(&self) -> Result<(), String> {
        let mut inner_first = self.directories.iter().rev();
        inner_first.try_for_each(|node| node.keep(None).map_err(|e| node.failed(&e)))
    }
}

impl Node<'_> {
    pub(super) fn size(&self) -> u64 {
        self.inode.size
    }

    fn failed(&self, why: &dyn std::fmt::Display) -> String {
        format!("cannot write {}: {why}", self.path.display())
    }

    /// Writes the file.
    pub(super) fn write(&self) -> Result<(), String> {
        let failed = |e: io::Error| self.failed(&e);
        match self.inode.mode & KIND {
            REGULAR => {
                let pieces = self.system.pieces(&self.inode)?;
                let mut options = OpenOptions::new();
                let options = options.write(true).create_new(true).mode(0o600);
                let mut file = options.open(&self.path).map_err(failed)?;
                if let [(0, all)] = pieces[..]
                    && all.len() as u64 == self.inode.size
                {
                    file.write_all(all).map_err(failed)?;
                } else {
                    file.set_len(self.inode.size).map_err(failed)?;
                    for (at, data) in pieces {
                        file.write_all_at(data, at).map_err(failed)?;
                    }
                }
                self.keep(Some(&file)).map_err(failed)
            }
            LINK => {
                let target = self.system.target(&self.inode)?;
                symlink(OsStr::from_bytes(&target), &self.path).map_err(failed)?;
                self.keep(None).map_err(failed)
            }
            _ => Err(self.failed(&"it is of a kind that the Mac has not")),
        }
    }

    /// Gives what is at the path its owner, label and mode. `file` is it, if it
    /// is open.
    fn keep(&self, file: Option<&File>) -> io::Result<()> {
        let is_link = self.inode.mode & KIND == LINK;
        if file.is_none() && !is_link {
            // The Mac lets attributes be set only on what may be written to.
            fs::set_permissions(&self.path, Permissions::from_mode(0o700))?;
        }
        let path = CString::new(self.path.as_os_str().as_bytes())?;
        // Root's too: without one, a file's owner is the Mac's.
        let (uid, gid) = self.inode.owner;
        set_attribute(&path, OWNER, format!("{uid}:{gid}").as_bytes())?;
        let label = self.system.label(&self.inode).map_err(io::Error::other)?;
        if let Some(label) = label {
            set_attribute(&path, LABEL, &[label, b"\0"].concat())?;
        }
        if is_link {
            return Ok(());
        }
        let mode = u32::from(self.inode.mode) & 0o7777;
        if mode & SETGID != 0 {
            // The Mac keeps setgid only on a file of a group of the user's, and
            // clears it without saying so otherwise.
            // SAFETY: it has no conditions.
            let own = unsafe { libc::getegid() };
            if fs::symlink_metadata(&self.path)?.gid() != own {
                chown(&self.path, None, Some(own))?;
            }
        }
        let mode = Permissions::from_mode(mode);
        match file {
            Some(file) => file.set_permissions(mode),
            None => fs::set_permissions(&self.path, mode),
        }
    }
}

/// Leaves out what the Mac takes for the same file as one after it: most of its
/// disks take capitals for small letters. Android has some ringtones twice so.
fn keep_last(files: &mut Vec<(&[u8], u32)>) {
    let mut seen = HashSet::new();
    files.reverse();
    files.retain(|(name, _)| seen.insert(name.to_ascii_lowercase()));
    files.reverse();
}

/// Sets the attribute `name` of `path`, not of where a link leads.
fn set_attribute(path: &CStr, name: &CStr, value: &[u8]) -> io::Result<()> {
    // SAFETY: both names end with a NUL, and `value` is as long as is said.
    let failed = unsafe {
        libc::setxattr(
            path.as_ptr(),
            name.as_ptr(),
            value.as_ptr().cast(),
            value.len(),
            0,
            libc::XATTR_NOFOLLOW,
        )
    };
    if failed == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_last_of_names_that_are_one_is_kept() {
        let mut files = vec![(&b"A.ogg"[..], 1), (b"b", 2), (b"a.ogg", 3)];
        keep_last(&mut files);
        assert_eq!(files, [(&b"b"[..], 2), (b"a.ogg", 3)]);
    }
}
