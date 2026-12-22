//! `bpf`: BPF maps, and the maps and programs pinned in a bpffs.
//!
//! The commands a program uses to reach maps another made, or that a
//! loader pinned, are answered: making maps, reading and writing their
//! entries, pinning and opening pinned objects, and describing them. See
//! [`crate::bpf`] for what the maps hold. Loading programs, attaching them
//! and running them are not supported, since nothing here would run them.
//!
//! The attributes are read as far as the call says they go, up to a page,
//! and fields past those a command uses are not checked.

use std::sync::Arc;

use super::fs::CWD;
use super::{SysError, SysResult};
use crate::bpf::{self, Map, MapSpec, Object};
use crate::errno::Errno;
use crate::fs::{
    Description, Follow, Object as FileObject, OpenFlags, access, fd_arg, file_id, host_stat,
};
use crate::layout::{PAGE_SIZE, to_usize};
use crate::process::Process;

/// The commands.
const MAP_CREATE: u64 = 0;
const MAP_LOOKUP_ELEM: u64 = 1;
const MAP_UPDATE_ELEM: u64 = 2;
const MAP_DELETE_ELEM: u64 = 3;
const MAP_GET_NEXT_KEY: u64 = 4;
const PROG_LOAD: u64 = 5;
const OBJ_PIN: u64 = 6;
const OBJ_GET: u64 = 7;
const OBJ_GET_INFO_BY_FD: u64 = 15;

/// `BPF_F_RDONLY`, `BPF_F_WRONLY`: how `BPF_OBJ_GET` opens a map.
const F_RDONLY: u32 = 1 << 3;
const F_WRONLY: u32 = 1 << 4;
/// `BPF_F_PATH_FD`: the path is relative to a descriptor, not the
/// working directory.
const F_PATH_FD: u32 = 1 << 14;
/// The flags that say how a map is opened.
const F_ACCESS: u32 = F_RDONLY | F_WRONLY;
/// The flags `BPF_OBJ_GET` knows.
const F_GET: u32 = F_ACCESS | F_PATH_FD;

/// `BPF_F_LOCK`: the one flag a lookup takes, for maps with a spin lock,
/// which these never have.
const F_LOCK: u64 = 4;

/// A pin's permissions before the umask, as Linux makes them.
const PIN_MODE: u32 = 0o600;

/// The attributes of a call: as many bytes as it gave, with zeroes after.
struct Attr(Vec<u8>);

impl Attr {
    fn u32(&self, at: usize) -> u32 {
        self.0
            .get(at..at + 4)
            .map_or(0, |b| u32::from_le_bytes(b.try_into().expect("4 bytes")))
    }

    fn u64(&self, at: usize) -> u64 {
        self.0
            .get(at..at + 8)
            .map_or(0, |b| u64::from_le_bytes(b.try_into().expect("8 bytes")))
    }

    fn bytes(&self, at: usize, len: usize) -> Vec<u8> {
        let mut out = vec![0; len];
        if let Some(have) = self.0.get(at..) {
            let n = have.len().min(len);
            out[..n].copy_from_slice(&have[..n]);
        }
        out
    }
}

impl Process {
    /// `bpf(cmd, attr, size)`.
    pub(super) fn sys_bpf(&mut self, cmd: u64, attr: u64, size: u64) -> SysResult {
        if size > PAGE_SIZE {
            return Err(Errno::E2BIG.into());
        }
        let mut bytes = vec![0; to_usize(size)];
        self.mm.read_user(attr, &mut bytes)?;
        let attr_bytes = Attr(bytes);
        match cmd {
            MAP_CREATE => self.bpf_map_create(&attr_bytes),
            MAP_LOOKUP_ELEM => self.bpf_lookup(&attr_bytes),
            MAP_UPDATE_ELEM => self.bpf_update(&attr_bytes),
            MAP_DELETE_ELEM => self.bpf_delete(&attr_bytes),
            MAP_GET_NEXT_KEY => self.bpf_next_key(&attr_bytes),
            OBJ_PIN => self.bpf_pin(&attr_bytes),
            OBJ_GET => self.bpf_get(&attr_bytes),
            OBJ_GET_INFO_BY_FD => self.bpf_info(attr, &attr_bytes),
            PROG_LOAD => Err(SysError::Unsupported("loading BPF programs".into())),
            _ => Err(SysError::Unsupported(format!("bpf command {cmd}"))),
        }
    }

    /// A new descriptor for `object`, open for `access`, closed on exec as
    /// every BPF descriptor is.
    fn bpf_fd(&mut self, object: Object, access: u32) -> SysResult {
        let file = Description::bpf(object, access);
        Ok(self.fds.insert(Arc::new(file), true)? as u64)
    }

    /// `BPF_MAP_CREATE`: map_type, key_size, value_size, max_entries,
    /// map_flags, then inner_map_fd and numa_node, then map_name.
    fn bpf_map_create(&mut self, attr: &Attr) -> SysResult {
        if !self.credentials().capable(crate::creds::cap::BPF)
            && !self.credentials().capable(crate::creds::cap::SYS_ADMIN)
        {
            return Err(Errno::EPERM.into());
        }
        let spec = MapSpec {
            kind: attr.u32(0),
            key_size: attr.u32(4),
            value_size: attr.u32(8),
            max_entries: attr.u32(12),
            flags: attr.u32(16),
            name: bpf::name(&attr.bytes(28, bpf::NAME_LEN))?,
        };
        let cpus = u32::try_from(crate::procfs::cpu_count()).expect("at most 64");
        let map = Map::new(spec, cpus)?;
        self.bpf_fd(Object::Map(map), OpenFlags::RDWR)
    }

    /// The map open as `fd`, if it may be read (`write` false) or written.
    fn bpf_map(&self, fd: u32, write: bool) -> Result<Arc<Map>, Errno> {
        let file = self.fds.get(fd_arg(fd.into())?)?;
        let Some(FileObject::Bpf(Object::Map(map))) = file.object_ref() else {
            return Err(Errno::EINVAL);
        };
        let allowed = if write {
            file.is_writable()
        } else {
            file.is_readable()
        };
        if !allowed {
            return Err(Errno::EPERM);
        }
        Ok(Arc::clone(map))
    }

    /// `len` bytes of the guest's at `addr`.
    fn bpf_read(&mut self, addr: u64, len: u32) -> Result<Vec<u8>, Errno> {
        let mut out = vec![0; to_usize(len.into())];
        self.mm.read_user(addr, &mut out)?;
        Ok(out)
    }

    /// `BPF_MAP_LOOKUP_ELEM`: map_fd, then key, value and flags.
    fn bpf_lookup(&mut self, attr: &Attr) -> SysResult {
        if attr.u64(24) & !F_LOCK != 0 {
            return Err(Errno::EINVAL.into());
        }
        let map = self.bpf_map(attr.u32(0), false)?;
        let key = self.bpf_read(attr.u64(8), map.spec().key_size)?;
        let value = map.lookup(&key)?;
        self.mm.write_user(attr.u64(16), &value)?;
        Ok(0)
    }

    /// `BPF_MAP_UPDATE_ELEM`: map_fd, then key, value and flags.
    fn bpf_update(&mut self, attr: &Attr) -> SysResult {
        let map = self.bpf_map(attr.u32(0), true)?;
        let key = self.bpf_read(attr.u64(8), map.spec().key_size)?;
        let value = self.bpf_read(attr.u64(16), map.value_size())?;
        map.update(&key, &value, attr.u64(24))?;
        Ok(0)
    }

    /// `BPF_MAP_DELETE_ELEM`: map_fd, then key.
    fn bpf_delete(&mut self, attr: &Attr) -> SysResult {
        let map = self.bpf_map(attr.u32(0), true)?;
        let key = self.bpf_read(attr.u64(8), map.spec().key_size)?;
        map.delete(&key)?;
        Ok(0)
    }

    /// `BPF_MAP_GET_NEXT_KEY`: map_fd, then key (none for the first) and
    /// next_key.
    fn bpf_next_key(&mut self, attr: &Attr) -> SysResult {
        let map = self.bpf_map(attr.u32(0), false)?;
        let key = match attr.u64(8) {
            0 => None,
            addr => Some(self.bpf_read(addr, map.spec().key_size)?),
        };
        let next = map.next_key(key.as_deref())?;
        self.mm.write_user(attr.u64(16), &next)?;
        Ok(0)
    }

    /// The canonical path `BPF_OBJ_PIN` and `BPF_OBJ_GET` name: pathname,
    /// then bpf_fd and file_flags.
    fn bpf_path(&mut self, attr: &Attr, follow: Follow) -> Result<crate::fs::Resolved, SysError> {
        if attr.u32(12) & F_PATH_FD != 0 {
            return Err(SysError::Unsupported("BPF_F_PATH_FD".into()));
        }
        let path = self.read_path(attr.u64(0))?;
        Ok(self.resolve_at(CWD, &path, follow)?)
    }

    /// `BPF_OBJ_PIN`: pathname, then bpf_fd, the object to pin there.
    fn bpf_pin(&mut self, attr: &Attr) -> SysResult {
        if attr.u32(12) & !F_PATH_FD != 0 {
            return Err(Errno::EINVAL.into());
        }
        let file = self.fds.get(fd_arg(attr.u32(8).into())?)?;
        let Some(FileObject::Bpf(object)) = file.object_ref() else {
            return Err(Errno::EINVAL.into());
        };
        let object = object.clone();
        let resolved = self.bpf_path(attr, Follow::No)?;
        if !self.root().in_bpffs(&resolved.guest) {
            return Err(Errno::EPERM.into());
        }
        let mode = PIN_MODE & !self.umask;
        access::check_create(self.root().ids(), self.credentials(), &resolved.host)?;
        self.kernel().pin_bpf(&resolved.host, object, mode)?;
        access::own_new(self.root().ids(), self.credentials(), &resolved.host)?;
        self.notify_created(&resolved.host);
        Ok(0)
    }

    /// `BPF_OBJ_GET`: pathname, then file_flags, how to open a map.
    fn bpf_get(&mut self, attr: &Attr) -> SysResult {
        let flags = attr.u32(12);
        if flags & !F_GET != 0 || flags & F_ACCESS == F_ACCESS {
            return Err(Errno::EINVAL.into());
        }
        let resolved = self.bpf_path(attr, Follow::Yes)?;
        let st = host_stat(&resolved.host, true)?;
        // Not a pin: not an inode of bpffs's.
        let object = self
            .kernel()
            .pinned_bpf(file_id(&st))
            .ok_or(Errno::EACCES)?;
        let asked = match flags & F_ACCESS {
            F_RDONLY => OpenFlags::RDONLY,
            F_WRONLY => OpenFlags::WRONLY,
            _ => OpenFlags::RDWR,
        };
        let (ids, asks) = (self.root().ids(), OpenFlags(asked));
        access::check_open(ids, self.credentials(), &resolved.host, asks)?;
        // Only a map's descriptor is less than read-write.
        let access = match &object {
            Object::Map(_) => asked,
            _ => OpenFlags::RDWR,
        };
        self.bpf_fd(object, access)
    }

    /// `BPF_OBJ_GET_INFO_BY_FD`: bpf_fd, then info_len and info, which
    /// get as much of the description as there is room for, and the
    /// length written.
    fn bpf_info(&mut self, addr: u64, attr: &Attr) -> SysResult {
        let file = self.fds.get(fd_arg(attr.u32(0).into())?)?;
        let Some(FileObject::Bpf(object)) = file.object_ref() else {
            return Err(Errno::EINVAL.into());
        };
        let info = object.info();
        let len = info.len().min(to_usize(attr.u32(4).into()));
        self.mm.write_user(attr.u64(8), &info[..len])?;
        let len = u32::try_from(len).expect("a page at most");
        self.mm.write_user(addr + 4, &len.to_le_bytes())?;
        Ok(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fs::Tmpfs;
    use crate::fs::testing::TempDir;
    use crate::syscall::SyscallError;
    use crate::syscall::table::nr;
    use crate::syscall::testing::{err, process_in, ret};

    /// A root process with a bpffs at `/sys/fs/bpf`, and room for
    /// arguments from its scratch page.
    struct Guest {
        p: Process,
        scratch: u64,
        dir: TempDir,
    }

    /// Where the attributes go, and the keys and values after them.
    const ATTR: u64 = 0;
    const KEY: u64 = 0x100;
    const VALUE: u64 = 0x200;
    const PATH: u64 = 0x300;
    const INFO: u64 = 0x400;

    impl Guest {
        fn new() -> Self {
            let dir = TempDir::new();
            std::fs::create_dir_all(dir.path().join("etc")).unwrap();
            std::fs::create_dir_all(dir.path().join("sys/fs/bpf")).unwrap();
            std::fs::write(dir.path().join("etc/file"), b"f").unwrap();
            let (mut p, scratch) = process_in(dir.path());
            p.set_ids_for_test(0);
            let bpffs = Tmpfs::bpf().unwrap();
            let host = bpffs.host().to_path_buf();
            p.root().mount(b"/sys/fs/bpf", host, Some(bpffs));
            Self { p, scratch, dir }
        }

        fn put(&mut self, at: u64, bytes: &[u8]) {
            self.p.mm.write_user(self.scratch + at, bytes).unwrap();
        }

        fn get(&mut self, at: u64, len: usize) -> Vec<u8> {
            let mut out = vec![0; len];
            self.p.mm.read_user(self.scratch + at, &mut out).unwrap();
            out
        }

        fn bpf(
            &mut self,
            cmd: u64,
            attr: &[u8],
        ) -> Result<crate::syscall::SyscallResult, SyscallError> {
            self.put(ATTR, attr);
            let size = attr.len() as u64;
            self.p
                .syscall(nr::BPF, [cmd, self.scratch + ATTR, size, 0, 0, 0])
        }

        fn fd(&mut self, cmd: u64, attr: &[u8]) -> u32 {
            match self.bpf(cmd, attr) {
                Ok(crate::syscall::SyscallResult::Return(fd)) => u32::try_from(fd).unwrap(),
                other => panic!("no descriptor: {other:?}"),
            }
        }

        fn create(&mut self, kind: u32, key: u32, value: u32, max: u32) -> u32 {
            let attr = create_attr(kind, key, value, max, b"m");
            self.fd(MAP_CREATE, &attr)
        }

        /// The attributes of an element call on map `fd`, with `key` and
        /// `value` placed for it.
        fn elem(&mut self, fd: u32, key: Option<&[u8]>, value: &[u8], flags: u64) -> Vec<u8> {
            let key = key.map_or(0, |key| {
                self.put(KEY, key);
                self.scratch + KEY
            });
            self.put(VALUE, value);
            [
                u64::from(fd).to_le_bytes(),
                key.to_le_bytes(),
                (self.scratch + VALUE).to_le_bytes(),
                flags.to_le_bytes(),
            ]
            .concat()
        }

        /// The attributes of a pin or get of `path`.
        fn obj(&mut self, path: &str, fd: u32, flags: u32) -> Vec<u8> {
            let mut bytes = path.as_bytes().to_vec();
            bytes.push(0);
            self.put(PATH, &bytes);
            [
                (self.scratch + PATH).to_le_bytes().as_slice(),
                &fd.to_le_bytes(),
                &flags.to_le_bytes(),
            ]
            .concat()
        }
    }

    fn create_attr(kind: u32, key: u32, value: u32, max: u32, name: &[u8]) -> Vec<u8> {
        let mut attr: Vec<u8> = [kind, key, value, max, 0, 0, 0]
            .iter()
            .flat_map(|w| w.to_le_bytes())
            .collect();
        let mut name = name.to_vec();
        name.resize(16, 0);
        attr.extend(name);
        attr
    }

    fn word(n: u32) -> [u8; 4] {
        n.to_le_bytes()
    }

    #[test]
    fn a_map_made_is_read_and_written_through_its_descriptor() {
        let mut g = Guest::new();
        let fd = g.create(bpf::map_type::HASH, 4, 8, 4);
        let attr = g.elem(fd, Some(&word(7)), b"abcdefgh", bpf::NOEXIST);
        assert_eq!(g.bpf(MAP_UPDATE_ELEM, &attr), ret(0));
        assert_eq!(g.bpf(MAP_UPDATE_ELEM, &attr), err(Errno::EEXIST));
        let attr = g.elem(fd, Some(&word(7)), &[0; 8], 0);
        assert_eq!(g.bpf(MAP_LOOKUP_ELEM, &attr), ret(0));
        assert_eq!(g.get(VALUE, 8), b"abcdefgh");
        let attr = g.elem(fd, Some(&word(7)), &[0; 8], 1);
        assert_eq!(g.bpf(MAP_LOOKUP_ELEM, &attr), err(Errno::EINVAL), "flags");
        let attr = g.elem(fd, Some(&word(7)), &[0; 8], F_LOCK);
        assert_eq!(g.bpf(MAP_LOOKUP_ELEM, &attr), ret(0), "a lock is allowed");
        // Iterated from the start, the one key; then no more.
        let attr = g.elem(fd, None, &[0; 4], 0);
        assert_eq!(g.bpf(MAP_GET_NEXT_KEY, &attr), ret(0));
        assert_eq!(g.get(VALUE, 4), word(7));
        let attr = g.elem(fd, Some(&word(7)), &[0; 4], 0);
        assert_eq!(g.bpf(MAP_GET_NEXT_KEY, &attr), err(Errno::ENOENT));
        let attr = g.elem(fd, Some(&word(7)), &[], 0);
        assert_eq!(g.bpf(MAP_DELETE_ELEM, &attr), ret(0));
        assert_eq!(g.bpf(MAP_DELETE_ELEM, &attr), err(Errno::ENOENT));
        let attr = g.elem(fd, Some(&word(7)), &[0; 8], 0);
        assert_eq!(g.bpf(MAP_LOOKUP_ELEM, &attr), err(Errno::ENOENT));
        // Its descriptor shows what it is, and is closed on exec.
        let file = g.p.fds.get(fd as usize).unwrap();
        assert_eq!(file.path(), b"anon_inode:bpf-map");
        assert!(g.p.fds.cloexec(fd as usize).unwrap());
    }

    #[test]
    fn making_maps_takes_privilege_and_a_valid_definition() {
        let mut g = Guest::new();
        let bad = create_attr(bpf::map_type::HASH, 0, 8, 4, b"m");
        assert_eq!(g.bpf(MAP_CREATE, &bad), err(Errno::EINVAL));
        let bad_name = create_attr(bpf::map_type::HASH, 4, 8, 4, b"a-b");
        assert_eq!(g.bpf(MAP_CREATE, &bad_name), err(Errno::EINVAL));
        // A short attribute block, without a name, is a nameless map.
        let short = create_attr(bpf::map_type::ARRAY, 4, 8, 4, b"")[..16].to_vec();
        g.fd(MAP_CREATE, &short);
        let too_big = vec![0; to_usize(PAGE_SIZE) + 1];
        assert_eq!(g.bpf(MAP_CREATE, &too_big), err(Errno::E2BIG));
        // A page of attributes is not too many.
        let mut a_page = create_attr(bpf::map_type::HASH, 4, 8, 4, b"m");
        a_page.resize(to_usize(PAGE_SIZE), 0);
        g.fd(MAP_CREATE, &a_page);
        let good = create_attr(bpf::map_type::HASH, 4, 8, 4, b"m");
        // Either capability will do.
        for keep in [crate::creds::cap::BPF, crate::creds::cap::SYS_ADMIN] {
            let mut g = Guest::new();
            g.p.change_credentials(|c| c.capset(1 << keep, 1 << keep, 0))
                .unwrap();
            g.fd(MAP_CREATE, &good);
        }
        g.p.set_ids_for_test(1000);
        assert_eq!(g.bpf(MAP_CREATE, &good), err(Errno::EPERM));
        assert!(matches!(
            g.bpf(PROG_LOAD, &good),
            Err(SyscallError::Unsupported(what)) if what.contains("loading BPF programs")
        ));
        assert!(matches!(
            g.bpf(99, &good),
            Err(SyscallError::Unsupported(_))
        ));
    }

    #[test]
    fn element_calls_need_a_map_opened_for_them() {
        let mut g = Guest::new();
        let attr = g.elem(99, Some(&word(0)), &[0; 8], 0);
        assert_eq!(g.bpf(MAP_LOOKUP_ELEM, &attr), err(Errno::EBADF));
        let pipe =
            g.p.fds
                .insert(
                    Arc::new(Description::epoll(crate::fs::Epoll::default())),
                    false,
                )
                .unwrap();
        let attr = g.elem(u32::try_from(pipe).unwrap(), Some(&word(0)), &[0; 8], 0);
        assert_eq!(g.bpf(MAP_LOOKUP_ELEM, &attr), err(Errno::EINVAL));
        // Pinned, and opened for reading alone or writing alone.
        let fd = g.create(bpf::map_type::ARRAY, 4, 4, 2);
        let attr = g.obj("/sys/fs/bpf/map", fd, 0);
        assert_eq!(g.bpf(OBJ_PIN, &attr), ret(0));
        let attr = g.obj("/sys/fs/bpf/map", 0, F_RDONLY);
        let reader = g.fd(OBJ_GET, &attr);
        let attr = g.obj("/sys/fs/bpf/map", 0, F_WRONLY);
        let writer = g.fd(OBJ_GET, &attr);
        let attr = g.elem(writer, Some(&word(1)), b"wxyz", 0);
        assert_eq!(g.bpf(MAP_UPDATE_ELEM, &attr), ret(0));
        let attr = g.elem(reader, Some(&word(1)), b"wxyz", 0);
        assert_eq!(g.bpf(MAP_UPDATE_ELEM, &attr), err(Errno::EPERM));
        assert_eq!(g.bpf(MAP_DELETE_ELEM, &attr), err(Errno::EPERM));
        let attr = g.elem(writer, Some(&word(1)), &[0; 4], 0);
        assert_eq!(g.bpf(MAP_LOOKUP_ELEM, &attr), err(Errno::EPERM));
        assert_eq!(g.bpf(MAP_GET_NEXT_KEY, &attr), err(Errno::EPERM));
        let attr = g.elem(reader, Some(&word(1)), &[0; 4], 0);
        assert_eq!(g.bpf(MAP_LOOKUP_ELEM, &attr), ret(0));
        assert_eq!(g.get(VALUE, 4), b"wxyz", "the pin is the same map");
        assert_eq!(g.bpf(MAP_GET_NEXT_KEY, &attr), err(Errno::ENOENT));
    }

    #[test]
    fn pins_are_files_in_a_bpffs() {
        let mut g = Guest::new();
        let fd = g.create(bpf::map_type::HASH, 4, 4, 2);
        g.p.umask = 0o027;
        let attr = g.obj("/sys/fs/bpf/stats", fd, 0);
        assert_eq!(g.bpf(OBJ_PIN, &attr), ret(0));
        assert_eq!(g.bpf(OBJ_PIN, &attr), err(Errno::EEXIST));
        let host =
            g.p.root()
                .resolve(b"/", b"/sys/fs/bpf/stats", Follow::No)
                .unwrap()
                .host;
        let st = host_stat(&host, false).unwrap();
        assert_eq!(st.st_mode & 0o7777, 0o600 & !0o027);
        // Not in a bpffs, or not a descriptor of BPF's, or bad flags.
        let attr = g.obj("/etc/stats", fd, 0);
        assert_eq!(g.bpf(OBJ_PIN, &attr), err(Errno::EPERM));
        let attr = g.obj("/sys/fs/bpf/missing/stats", fd, 0);
        assert_eq!(g.bpf(OBJ_PIN, &attr), err(Errno::ENOENT));
        let attr = g.obj("/sys/fs/bpf/other", 99, 0);
        assert_eq!(g.bpf(OBJ_PIN, &attr), err(Errno::EBADF));
        let epoll =
            g.p.fds
                .insert(
                    Arc::new(Description::epoll(crate::fs::Epoll::default())),
                    false,
                )
                .unwrap();
        let attr = g.obj("/sys/fs/bpf/other", u32::try_from(epoll).unwrap(), 0);
        assert_eq!(g.bpf(OBJ_PIN, &attr), err(Errno::EINVAL));
        let attr = g.obj("/sys/fs/bpf/other", fd, 1);
        assert_eq!(g.bpf(OBJ_PIN, &attr), err(Errno::EINVAL));
        let attr = g.obj("/sys/fs/bpf/other", fd, F_PATH_FD);
        assert!(matches!(
            g.bpf(OBJ_PIN, &attr),
            Err(SyscallError::Unsupported(_))
        ));
        // A file that is not a pin is not one to open; nor is one removed.
        let attr = g.obj("/etc/file", 0, 0);
        assert_eq!(g.bpf(OBJ_GET, &attr), err(Errno::EACCES));
        let attr = g.obj("/sys/fs/bpf/missing", 0, 0);
        assert_eq!(g.bpf(OBJ_GET, &attr), err(Errno::ENOENT));
        let attr = g.obj("/sys/fs/bpf/stats", 0, F_RDONLY | F_WRONLY);
        assert_eq!(g.bpf(OBJ_GET, &attr), err(Errno::EINVAL));
        let attr = g.obj("/sys/fs/bpf/stats", 0, 1);
        assert_eq!(g.bpf(OBJ_GET, &attr), err(Errno::EINVAL));
        let path = g.obj("/sys/fs/bpf/stats", 0, 0);
        let stats = g.fd(OBJ_GET, &path);
        assert_ne!(stats, fd);
        let unlink = g.scratch + PATH;
        assert_eq!(g.p.syscall(nr::UNLINKAT, [CWD, unlink, 0, 0, 0, 0]), ret(0));
        assert!(g.p.kernel().pinned_bpf(file_id(&st)).is_none(), "forgotten");
        assert_eq!(g.bpf(OBJ_GET, &path), err(Errno::ENOENT));
        // And pinned again where it was.
        let attr = g.obj("/sys/fs/bpf/stats", fd, 0);
        assert_eq!(g.bpf(OBJ_PIN, &attr), ret(0));
        drop(g.dir);
    }

    #[test]
    fn a_pin_opens_for_whom_its_mode_lets() {
        let dir = TempDir::new();
        std::fs::create_dir_all(dir.path().join("sys/fs/bpf")).unwrap();
        let ids = crate::fs::IdMap::current_user_as(0, 0);
        let root = crate::fs::Root::new(dir.path()).with_ids(ids);
        let kernel = crate::kernel::Kernel::new();
        let (p, scratch) =
            crate::syscall::testing::process_rooted(&kernel, crate::syscall::testing::IDS, root);
        let mut g = Guest { p, scratch, dir };
        let bpffs = Tmpfs::bpf().unwrap();
        let host = bpffs.host().to_path_buf();
        g.p.root().mount(b"/sys/fs/bpf", host.clone(), Some(bpffs));
        let program = bpf::Program::new(3, bpf::name(b"clat").unwrap());
        for (name, mode, gid) in [("read", 0o440, 10001), ("others", 0o440, 0)] {
            let pin = host.join(name);
            let object = Object::Program(Arc::clone(&program));
            kernel.pin_bpf(&pin, object, mode).unwrap();
            access::give(ids, &pin, (0, gid)).unwrap();
        }
        g.p.set_ids_for_test(10001);
        let attr = g.obj("/sys/fs/bpf/read", 0, F_RDONLY);
        g.fd(OBJ_GET, &attr);
        // Read-write unless it says otherwise.
        for (path, flags) in [
            ("/sys/fs/bpf/read", 0),
            ("/sys/fs/bpf/read", F_WRONLY),
            ("/sys/fs/bpf/others", F_RDONLY),
        ] {
            let attr = g.obj(path, 0, flags);
            assert_eq!(g.bpf(OBJ_GET, &attr), err(Errno::EACCES), "{path} {flags}");
        }
    }

    #[test]
    fn a_loaders_program_is_opened_and_described() {
        let mut g = Guest::new();
        let program = bpf::Program::new(3, bpf::name(b"clat").unwrap());
        let host =
            g.p.root()
                .resolve(b"/", b"/sys/fs/bpf/prog_clat", Follow::No)
                .unwrap()
                .host;
        g.p.kernel()
            .pin_bpf(&host, Object::Program(Arc::clone(&program)), 0o440)
            .unwrap();
        let st = host_stat(&host, false).unwrap();
        assert_eq!(st.st_mode & 0o7777, 0o440);
        // Opened for reading, as libbpf_android opens programs.
        let attr = g.obj("/sys/fs/bpf/prog_clat", 0, F_RDONLY);
        let fd = g.fd(OBJ_GET, &attr);
        assert_eq!(
            g.p.fds.get(fd as usize).unwrap().path(),
            b"anon_inode:bpf-prog"
        );
        let info = |g: &mut Guest, fd: u32, len: u32| {
            let attr = [
                fd.to_le_bytes().as_slice(),
                &len.to_le_bytes(),
                &(g.scratch + INFO).to_le_bytes(),
            ]
            .concat();
            let result = g.bpf(OBJ_GET_INFO_BY_FD, &attr);
            let written = u32::from_le_bytes(g.get(ATTR + 4, 4).try_into().unwrap());
            (result, written)
        };
        assert_eq!(info(&mut g, fd, 8), (ret(0), 8));
        assert_eq!(g.get(INFO, 8), [word(3), word(program.id())].concat());
        let size = u32::try_from(bpf::PROG_INFO_SIZE).unwrap();
        assert_eq!(info(&mut g, fd, 4096), (ret(0), size));
        assert_eq!(&g.get(INFO + 64, 5), b"clat\0");
        // A map's description; and none for what is not BPF's.
        let map = g.create(bpf::map_type::HASH, 4, 8, 3);
        let size = u32::try_from(bpf::MAP_INFO_SIZE).unwrap();
        assert_eq!(info(&mut g, map, 4096), (ret(0), size));
        assert_eq!(g.get(INFO + 8, 12), [word(4), word(8), word(3)].concat());
        let epoll =
            g.p.fds
                .insert(
                    Arc::new(Description::epoll(crate::fs::Epoll::default())),
                    false,
                )
                .unwrap();
        assert_eq!(
            info(&mut g, u32::try_from(epoll).unwrap(), 8).0,
            err(Errno::EINVAL)
        );
    }
}
