//! BPF maps and programs, as the `bpf` system call and bpffs give them.
//!
//! The runtime runs no BPF: no packet, socket or tracepoint reaches a
//! program here, since the host's kernel, not this one, carries the
//! traffic. What programs see is the rest of what a kernel keeps for them:
//!
//! - Maps hold what programs write and read back through `bpf`, with
//!   Linux's rules for each type's keys, updates and iteration. Android's
//!   network stack keeps its configuration in them (which UIDs may use the
//!   network, interface names, counters), and reads its own writes.
//! - Programs are objects a loader pins and others open, attach to
//!   nothing, and run nothing. The runtime makes them for its own loader
//!   (see [`Program::new`]); a guest's `BPF_PROG_LOAD` is not supported.
//! - Either is reached through a descriptor, or pinned in a bpffs: a host
//!   file whose identity the kernel maps to the object (see
//!   [`crate::kernel::Kernel::pin_bpf`]).

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::errno::Errno;

/// The map types the runtime keeps.
pub mod map_type {
    /// `BPF_MAP_TYPE_HASH`.
    pub const HASH: u32 = 1;
    /// `BPF_MAP_TYPE_ARRAY`.
    pub const ARRAY: u32 = 2;
    /// `BPF_MAP_TYPE_PERCPU_HASH`.
    pub const PERCPU_HASH: u32 = 5;
    /// `BPF_MAP_TYPE_PERCPU_ARRAY`.
    pub const PERCPU_ARRAY: u32 = 6;
    /// `BPF_MAP_TYPE_LRU_HASH`.
    pub const LRU_HASH: u32 = 9;
    /// `BPF_MAP_TYPE_LPM_TRIE`.
    pub const LPM_TRIE: u32 = 11;
    /// `BPF_MAP_TYPE_DEVMAP_HASH`.
    pub const DEVMAP_HASH: u32 = 25;
    /// `BPF_MAP_TYPE_RINGBUF`.
    pub const RINGBUF: u32 = 27;
}

/// `BPF_ANY`: create or replace.
pub const ANY: u64 = 0;
/// `BPF_NOEXIST`: create only.
pub const NOEXIST: u64 = 1;
/// `BPF_EXIST`: replace only.
pub const EXIST: u64 = 2;

/// `BPF_F_NO_PREALLOC`, which an LPM trie must have.
pub const F_NO_PREALLOC: u32 = 1;
/// `BPF_OBJ_NAME_LEN`: a name's room, NUL included.
pub const NAME_LEN: usize = 16;
/// The longest LPM trie key: its prefix length, and 256 bytes of data.
const LPM_KEY_SIZE_MAX: u32 = 4 + 256;
/// `KMALLOC_MAX_SIZE`'s bound on a value, as Linux checks it.
const VALUE_SIZE_MAX: u32 = 1 << 20;
/// Maximum total bytes preallocated for an array BPF map.
const ARRAY_SIZE_MAX: u64 = 64 << 20;
/// `PAGE_SIZE`: a ring buffer's size is a power of two pages.
const PAGE_SIZE: u32 = 4096;
/// `ENOTSUPP`: the kernel's own code for a map that has no such
/// operation, which reaches programs as it is.
pub const ENOTSUPP: Errno = Errno::ENOTSUPP;

/// The next map's and program's IDs, system-wide as Linux's.
static NEXT_MAP_ID: AtomicU32 = AtomicU32::new(1);
static NEXT_PROG_ID: AtomicU32 = AtomicU32::new(1);

/// What a map is made with: `BPF_MAP_CREATE`'s attributes, or a loader's
/// definition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MapSpec {
    /// Its type, one of [`map_type`]'s.
    pub kind: u32,
    /// Each key's size.
    pub key_size: u32,
    /// Each value's size, for one CPU.
    pub value_size: u32,
    /// The most entries it holds.
    pub max_entries: u32,
    /// Its `BPF_F_*` flags.
    pub flags: u32,
    /// Its name, NUL-padded.
    pub name: [u8; NAME_LEN],
}

/// A BPF map.
#[derive(Debug)]
pub struct Map {
    spec: MapSpec,
    id: u32,
    /// How many CPUs a per-CPU map keeps a value for.
    cpus: u32,
    store: Mutex<Store>,
}

/// What a map holds.
#[derive(Debug)]
enum Store {
    /// Values by key, each with when it was last written, for an LRU map
    /// to evict the oldest.
    Keyed {
        entries: BTreeMap<Vec<u8>, (u64, Vec<u8>)>,
        clock: u64,
    },
    /// `max_entries` values, each `stride` bytes, all there from the start.
    Array(Vec<u8>),
    /// A ring buffer, which programs write and readers map: nothing that
    /// calls reach.
    Ring,
}

/// A BPF program: an object only, which runs nothing.
#[derive(Debug)]
pub struct Program {
    kind: u32,
    id: u32,
    name: [u8; NAME_LEN],
}

/// A map or a program, as a descriptor or a pin holds it.
#[derive(Debug, Clone)]
pub enum Object {
    /// A map.
    Map(Arc<Map>),
    /// A program.
    Program(Arc<Program>),
}

/// A name for an object: up to 15 of the letters, digits, `_` and `.`
/// Linux allows, NUL-padded.
///
/// # Errors
///
/// `EINVAL` for a name too long or with another character.
pub fn name(text: &[u8]) -> Result<[u8; NAME_LEN], Errno> {
    let text = text.split(|&b| b == 0).next().unwrap_or_default();
    if text.len() >= NAME_LEN
        || !text
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
    {
        return Err(Errno::EINVAL);
    }
    let mut name = [0; NAME_LEN];
    name[..text.len()].copy_from_slice(text);
    Ok(name)
}

/// The size of a value of a map made as `spec` says, for `cpus` CPUs, as
/// calls read and write it: for a per-CPU map, a slot of 8-byte multiples
/// for each CPU.
fn call_value_size(spec: &MapSpec, cpus: u32) -> u32 {
    match spec.kind {
        map_type::PERCPU_HASH | map_type::PERCPU_ARRAY => spec.value_size.div_ceil(8) * 8 * cpus,
        _ => spec.value_size,
    }
}

impl Map {
    /// A new, empty map, as `spec` describes it, keeping per-CPU values
    /// for `cpus` CPUs.
    ///
    /// # Errors
    ///
    /// `EINVAL` for a type the runtime does not keep, or sizes, entries or
    /// flags the type does not allow; `ENOMEM` for an array too large to
    /// keep.
    pub fn new(spec: MapSpec, cpus: u32) -> Result<Arc<Self>, Errno> {
        use map_type::{
            ARRAY, DEVMAP_HASH, HASH, LPM_TRIE, LRU_HASH, PERCPU_ARRAY, PERCPU_HASH, RINGBUF,
        };
        let sized = spec.key_size > 0
            && spec.value_size > 0
            && spec.value_size <= VALUE_SIZE_MAX
            && spec.max_entries > 0;
        let valid = match spec.kind {
            HASH | PERCPU_HASH | LRU_HASH => sized,
            ARRAY | PERCPU_ARRAY => sized && spec.key_size == 4,
            LPM_TRIE => {
                sized
                    && spec.key_size > 4
                    && spec.key_size <= LPM_KEY_SIZE_MAX
                    && spec.flags & F_NO_PREALLOC != 0
            }
            // An interface's index, and perhaps a program's descriptor.
            DEVMAP_HASH => {
                spec.key_size == 4
                    && (spec.value_size == 4 || spec.value_size == 8)
                    && spec.max_entries > 0
            }
            RINGBUF => {
                spec.key_size == 0
                    && spec.value_size == 0
                    && spec.max_entries.is_power_of_two()
                    && spec.max_entries >= PAGE_SIZE
            }
            _ => false,
        };
        if !valid {
            return Err(Errno::EINVAL);
        }
        let cpus = cpus.max(1);
        let store = match spec.kind {
            ARRAY | PERCPU_ARRAY => {
                let stride = call_value_size(&spec, cpus);
                let size = u64::from(stride) * u64::from(spec.max_entries);
                if size > ARRAY_SIZE_MAX {
                    return Err(Errno::ENOMEM);
                }
                let size = usize::try_from(size).map_err(|_| Errno::ENOMEM)?;
                let mut bytes = Vec::new();
                bytes.try_reserve_exact(size).map_err(|_| Errno::ENOMEM)?;
                bytes.resize(size, 0);
                Store::Array(bytes)
            }
            RINGBUF => Store::Ring,
            _ => Store::Keyed {
                entries: BTreeMap::new(),
                clock: 0,
            },
        };
        Ok(Arc::new(Self {
            spec,
            id: NEXT_MAP_ID.fetch_add(1, Ordering::Relaxed),
            cpus,
            store: Mutex::new(store),
        }))
    }

    /// What it was made with.
    pub fn spec(&self) -> &MapSpec {
        &self.spec
    }

    /// Its ID.
    pub fn id(&self) -> u32 {
        self.id
    }

    /// A value's size as calls read and write it: for a per-CPU map, a
    /// slot of 8-byte multiples for each CPU.
    pub fn value_size(&self) -> u32 {
        call_value_size(&self.spec, self.cpus)
    }

    fn store(&self) -> MutexGuard<'_, Store> {
        // Each operation leaves the store whole before it can panic.
        self.store.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The array index `key` names, if it is within the array.
    fn index(&self, key: &[u8]) -> Option<usize> {
        let index = u32::from_le_bytes(key.try_into().ok()?);
        (index < self.spec.max_entries).then(|| usize::try_from(index).expect("u32 fits"))
    }

    /// The array element at `index`.
    fn element(&self, index: usize) -> std::ops::Range<usize> {
        let stride = usize::try_from(self.value_size()).expect("u32 fits");
        index * stride..(index + 1) * stride
    }

    /// The key an LPM trie keeps for `key`: its data past the prefix
    /// cleared, so that one prefix is one key.
    ///
    /// # Errors
    ///
    /// `EINVAL` for a prefix longer than the data.
    fn prefix_key(&self, key: &[u8]) -> Result<Vec<u8>, Errno> {
        let (len, data) = key.split_at(4);
        let len = u32::from_le_bytes(len.try_into().expect("4 bytes"));
        let bits = u64::try_from(data.len()).expect("small") * 8;
        if u64::from(len) > bits {
            return Err(Errno::EINVAL);
        }
        let mut kept = key.to_vec();
        for (i, byte) in kept[4..].iter_mut().enumerate() {
            let start = u32::try_from(i).expect("small") * 8;
            let keep = len.saturating_sub(start).min(8);
            *byte &= u8::MAX.checked_shl(8 - keep).unwrap_or(0);
        }
        Ok(kept)
    }

    /// The value for `key`, `key_size` bytes.
    ///
    /// # Errors
    ///
    /// `ENOENT` if there is none; `ENOTSUPP` for a ring buffer.
    pub fn lookup(&self, key: &[u8]) -> Result<Vec<u8>, Errno> {
        let store = self.store();
        match &*store {
            Store::Ring => Err(ENOTSUPP),
            Store::Array(values) => {
                let index = self.index(key).ok_or(Errno::ENOENT)?;
                Ok(values[self.element(index)].to_vec())
            }
            Store::Keyed { entries, .. } if self.spec.kind == map_type::LPM_TRIE => {
                // The longest prefix that holds the key.
                let wanted = self.prefix_key(key)?;
                let len = u32::from_le_bytes(wanted[..4].try_into().expect("4 bytes"));
                (0..=len)
                    .rev()
                    .find_map(|prefix| {
                        let mut candidate = wanted.clone();
                        candidate[..4].copy_from_slice(&prefix.to_le_bytes());
                        let candidate = self.prefix_key(&candidate).ok()?;
                        entries.get(&candidate).map(|(_, value)| value.clone())
                    })
                    .ok_or(Errno::ENOENT)
            }
            Store::Keyed { entries, .. } => entries
                .get(key)
                .map(|(_, value)| value.clone())
                .ok_or(Errno::ENOENT),
        }
    }

    /// Sets `key`'s value to `value`, as `flags` (`BPF_ANY`, `BPF_NOEXIST`
    /// or `BPF_EXIST`) allows.
    ///
    /// # Errors
    ///
    /// `EINVAL` for other flags or a bad prefix; `EEXIST` or `ENOENT` where
    /// the flags forbid it; `E2BIG` for an index past an array's end or a
    /// new key in a full map; `ENOTSUPP` for a ring buffer.
    pub fn update(&self, key: &[u8], value: &[u8], flags: u64) -> Result<(), Errno> {
        if flags > EXIST {
            return Err(Errno::EINVAL);
        }
        let mut store = self.store();
        let key = if self.spec.kind == map_type::LPM_TRIE {
            self.prefix_key(key)?
        } else {
            key.to_vec()
        };
        match &mut *store {
            Store::Ring => Err(ENOTSUPP),
            Store::Array(values) => {
                let index = self.index(&key).ok_or(Errno::E2BIG)?;
                // Every element is always there.
                if flags == NOEXIST {
                    return Err(Errno::EEXIST);
                }
                values[self.element(index)].copy_from_slice(value);
                Ok(())
            }
            Store::Keyed { entries, clock } => {
                let present = entries.contains_key(&key);
                match (flags, present) {
                    (NOEXIST, true) => return Err(Errno::EEXIST),
                    (EXIST, false) => return Err(Errno::ENOENT),
                    _ => {}
                }
                let full = entries.len() >= usize::try_from(self.spec.max_entries).expect("fits");
                if !present && full {
                    if self.spec.kind != map_type::LRU_HASH {
                        return Err(Errno::E2BIG);
                    }
                    let oldest = entries
                        .iter()
                        .min_by_key(|(_, (written, _))| *written)
                        .map(|(key, _)| key.clone())
                        .expect("a full map has entries");
                    entries.remove(&oldest);
                }
                *clock += 1;
                entries.insert(key, (*clock, value.to_vec()));
                Ok(())
            }
        }
    }

    /// Removes `key`.
    ///
    /// # Errors
    ///
    /// `ENOENT` if it is not there; `EINVAL` for an array, whose elements
    /// always are, or a bad prefix; `ENOTSUPP` for a ring buffer.
    pub fn delete(&self, key: &[u8]) -> Result<(), Errno> {
        let mut store = self.store();
        match &mut *store {
            Store::Ring => Err(ENOTSUPP),
            Store::Array(_) => Err(Errno::EINVAL),
            Store::Keyed { entries, .. } => {
                let key = if self.spec.kind == map_type::LPM_TRIE {
                    self.prefix_key(key)?
                } else {
                    key.to_vec()
                };
                entries.remove(&key).map(|_| ()).ok_or(Errno::ENOENT)
            }
        }
    }

    /// The key after `key`, or the first for `None` or a key that is not
    /// there, as iterating a map goes.
    ///
    /// # Errors
    ///
    /// `ENOENT` past the last; `ENOTSUPP` for a ring buffer.
    pub fn next_key(&self, key: Option<&[u8]>) -> Result<Vec<u8>, Errno> {
        let store = self.store();
        match &*store {
            Store::Ring => Err(ENOTSUPP),
            Store::Array(_) => {
                // Past the end, or none: the first; the last has no next.
                let next = match key.and_then(|key| self.index(key)) {
                    None => 0,
                    Some(index) => u32::try_from(index).expect("fits") + 1,
                };
                if next >= self.spec.max_entries {
                    return Err(Errno::ENOENT);
                }
                Ok(next.to_le_bytes().to_vec())
            }
            Store::Keyed { entries, .. } => {
                let after = key.filter(|key| entries.contains_key(*key));
                let next = match after {
                    None => entries.keys().next(),
                    Some(key) => entries
                        .range::<[u8], _>((
                            std::ops::Bound::Excluded(key),
                            std::ops::Bound::Unbounded,
                        ))
                        .map(|(key, _)| key)
                        .next(),
                };
                next.cloned().ok_or(Errno::ENOENT)
            }
        }
    }

    /// `struct bpf_map_info`, as `BPF_OBJ_GET_INFO_BY_FD` gives it.
    pub fn info(&self) -> Vec<u8> {
        let mut info = Vec::with_capacity(MAP_INFO_SIZE);
        for word in [
            self.spec.kind,
            self.id,
            self.spec.key_size,
            self.spec.value_size,
            self.spec.max_entries,
            self.spec.flags,
        ] {
            info.extend_from_slice(&word.to_le_bytes());
        }
        info.extend_from_slice(&self.spec.name);
        // No device, network namespace or BTF.
        info.resize(MAP_INFO_SIZE, 0);
        info
    }
}

/// `sizeof(struct bpf_map_info)`.
pub const MAP_INFO_SIZE: usize = 88;
/// `sizeof(struct bpf_prog_info)`.
pub const PROG_INFO_SIZE: usize = 232;
/// Where `struct bpf_prog_info` keeps the name.
const PROG_INFO_NAME: usize = 64;

impl Program {
    /// A program of type `kind` (a `BPF_PROG_TYPE_*`) named `name`, as a
    /// loader makes it: one that runs nothing.
    pub fn new(kind: u32, name: [u8; NAME_LEN]) -> Arc<Self> {
        Arc::new(Self {
            kind,
            id: NEXT_PROG_ID.fetch_add(1, Ordering::Relaxed),
            name,
        })
    }

    /// Its ID.
    pub fn id(&self) -> u32 {
        self.id
    }

    /// `struct bpf_prog_info`, as `BPF_OBJ_GET_INFO_BY_FD` gives it: its
    /// type, ID and name, and no instructions.
    pub fn info(&self) -> Vec<u8> {
        let mut info = vec![0; PROG_INFO_SIZE];
        info[..4].copy_from_slice(&self.kind.to_le_bytes());
        info[4..8].copy_from_slice(&self.id.to_le_bytes());
        info[PROG_INFO_NAME..PROG_INFO_NAME + NAME_LEN].copy_from_slice(&self.name);
        info
    }
}

impl Object {
    /// Its `struct bpf_*_info`.
    pub fn info(&self) -> Vec<u8> {
        match self {
            Self::Map(map) => map.info(),
            Self::Program(program) => program.info(),
        }
    }

    /// What `/proc/self/fd/N` shows for a descriptor of it.
    pub fn path(&self) -> &'static [u8] {
        match self {
            Self::Map(_) => b"anon_inode:bpf-map",
            Self::Program(_) => b"anon_inode:bpf-prog",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(kind: u32, key_size: u32, value_size: u32, max_entries: u32) -> MapSpec {
        MapSpec {
            kind,
            key_size,
            value_size,
            max_entries,
            flags: 0,
            name: name(b"m").unwrap(),
        }
    }

    fn map(kind: u32, key_size: u32, value_size: u32, max_entries: u32) -> Arc<Map> {
        Map::new(spec(kind, key_size, value_size, max_entries), 1).unwrap()
    }

    fn key(n: u32) -> Vec<u8> {
        n.to_le_bytes().to_vec()
    }

    #[test]
    fn names_are_short_and_plain() {
        assert_eq!(&name(b"clat.map_1\0junk").unwrap()[..11], b"clat.map_1\0");
        assert_eq!(name(b"").unwrap(), [0; NAME_LEN]);
        assert_eq!(name(&[b'a'; 15]).unwrap()[..15], [b'a'; 15]);
        assert_eq!(name(&[b'a'; 16]), Err(Errno::EINVAL));
        assert_eq!(name(b"a-b"), Err(Errno::EINVAL));
        assert_eq!(name(b"a/b"), Err(Errno::EINVAL));
    }

    #[test]
    fn maps_are_made_as_their_types_allow() {
        use map_type::*;
        for (kind, k, v, max, ok) in [
            (HASH, 4, 8, 1, true),
            (HASH, 0, 8, 1, false),
            (HASH, 4, 0, 1, false),
            (HASH, 4, 8, 0, false),
            (HASH, 4, VALUE_SIZE_MAX, 1, true),
            (HASH, 4, VALUE_SIZE_MAX + 1, 1, false),
            (ARRAY, 4, 8, 2, true),
            (ARRAY, 8, 8, 2, false),
            (PERCPU_ARRAY, 4, 44, 2, true),
            (PERCPU_ARRAY, 2, 44, 2, false),
            (PERCPU_HASH, 4, 4, 2, true),
            (LRU_HASH, 16, 4, 2, true),
            (DEVMAP_HASH, 4, 4, 64, true),
            (DEVMAP_HASH, 4, 8, 64, true),
            (DEVMAP_HASH, 4, 6, 64, false),
            (DEVMAP_HASH, 8, 4, 64, false),
            (DEVMAP_HASH, 4, 4, 0, false),
            (RINGBUF, 0, 0, 32768, true),
            (RINGBUF, 0, 0, 2048, false),
            (RINGBUF, 0, 0, 12288, false),
            (RINGBUF, 4, 0, 4096, false),
            (RINGBUF, 0, 4, 4096, false),
            (3, 4, 4, 1, false),
        ] {
            let made = Map::new(spec(kind, k, v, max), 2);
            assert_eq!(made.is_ok(), ok, "{kind} {k} {v} {max}");
        }
        // A trie must be made without preallocation, its key a prefix
        // length and some data.
        let mut trie = spec(LPM_TRIE, 8, 1, 4);
        assert_eq!(Map::new(trie.clone(), 1).unwrap_err(), Errno::EINVAL);
        trie.flags = F_NO_PREALLOC;
        assert!(Map::new(trie.clone(), 1).is_ok());
        trie.key_size = 4;
        assert_eq!(Map::new(trie.clone(), 1).unwrap_err(), Errno::EINVAL);
        trie.key_size = 260;
        assert!(Map::new(trie.clone(), 1).is_ok());
        trie.key_size = 261;
        assert_eq!(Map::new(trie, 1).unwrap_err(), Errno::EINVAL);
    }

    #[test]
    fn hash_maps_keep_what_they_are_given() {
        let m = map(map_type::HASH, 4, 2, 2);
        assert_eq!(m.lookup(&key(1)), Err(Errno::ENOENT));
        assert_eq!(m.update(&key(1), b"ab", EXIST), Err(Errno::ENOENT));
        m.update(&key(1), b"ab", NOEXIST).unwrap();
        assert_eq!(m.update(&key(1), b"cd", NOEXIST), Err(Errno::EEXIST));
        m.update(&key(1), b"cd", EXIST).unwrap();
        assert_eq!(m.lookup(&key(1)), Ok(b"cd".to_vec()));
        m.update(&key(2), b"ef", ANY).unwrap();
        // Full: a new key does not fit, an old one is still replaced.
        assert_eq!(m.update(&key(3), b"gh", ANY), Err(Errno::E2BIG));
        m.update(&key(2), b"gh", ANY).unwrap();
        assert_eq!(m.update(&key(2), b"gh", 3), Err(Errno::EINVAL));
        assert_eq!(m.delete(&key(3)), Err(Errno::ENOENT));
        m.delete(&key(1)).unwrap();
        assert_eq!(m.lookup(&key(1)), Err(Errno::ENOENT));
        m.update(&key(3), b"ij", ANY).unwrap();
    }

    #[test]
    fn iterating_a_hash_map_visits_each_key_once() {
        let m = map(map_type::HASH, 4, 1, 8);
        assert_eq!(m.next_key(None), Err(Errno::ENOENT));
        for n in [5, 1, 9] {
            m.update(&key(n), b"v", ANY).unwrap();
        }
        let mut seen = Vec::new();
        let mut at = m.next_key(None).unwrap();
        loop {
            seen.push(at.clone());
            match m.next_key(Some(&at)) {
                Ok(next) => at = next,
                Err(e) => {
                    assert_eq!(e, Errno::ENOENT);
                    break;
                }
            }
        }
        seen.sort();
        assert_eq!(seen, [key(1), key(5), key(9)]);
        // A key that is not there starts over.
        assert_eq!(m.next_key(Some(&key(7))), m.next_key(None));
    }

    #[test]
    fn lru_maps_make_room_by_forgetting_the_oldest() {
        let m = map(map_type::LRU_HASH, 4, 1, 2);
        m.update(&key(1), b"a", ANY).unwrap();
        m.update(&key(2), b"b", ANY).unwrap();
        m.update(&key(1), b"c", ANY).unwrap();
        // 2 was written longest ago.
        m.update(&key(3), b"d", ANY).unwrap();
        assert_eq!(m.lookup(&key(2)), Err(Errno::ENOENT));
        assert_eq!(m.lookup(&key(1)), Ok(b"c".to_vec()));
        assert_eq!(m.lookup(&key(3)), Ok(b"d".to_vec()));
    }

    #[test]
    fn arrays_hold_every_element_from_the_start() {
        let m = map(map_type::ARRAY, 4, 2, 3);
        assert_eq!(m.lookup(&key(2)), Ok(vec![0, 0]));
        assert_eq!(m.lookup(&key(3)), Err(Errno::ENOENT));
        assert_eq!(m.update(&key(1), b"ab", NOEXIST), Err(Errno::EEXIST));
        m.update(&key(1), b"ab", EXIST).unwrap();
        m.update(&key(2), b"cd", ANY).unwrap();
        assert_eq!(m.lookup(&key(1)), Ok(b"ab".to_vec()));
        assert_eq!(m.lookup(&key(0)), Ok(vec![0, 0]));
        assert_eq!(m.lookup(&key(2)), Ok(b"cd".to_vec()));
        assert_eq!(m.update(&key(3), b"ef", ANY), Err(Errno::E2BIG));
        assert_eq!(m.update(&key(1), b"ef", 4), Err(Errno::EINVAL));
        assert_eq!(m.delete(&key(1)), Err(Errno::EINVAL));
        // Iteration counts up, from the start for none or past the end.
        assert_eq!(m.next_key(None), Ok(key(0)));
        assert_eq!(m.next_key(Some(&key(0))), Ok(key(1)));
        assert_eq!(m.next_key(Some(&key(1))), Ok(key(2)));
        assert_eq!(m.next_key(Some(&key(2))), Err(Errno::ENOENT));
        assert_eq!(m.next_key(Some(&key(9))), Ok(key(0)));
    }

    #[test]
    fn per_cpu_values_have_a_slot_for_each_cpu() {
        let m = Map::new(spec(map_type::PERCPU_ARRAY, 4, 5, 2), 3).unwrap();
        // Three slots of 8.
        assert_eq!(m.value_size(), 24);
        assert_eq!(m.lookup(&key(1)), Ok(vec![0; 24]));
        let value: Vec<u8> = (0..24).collect();
        m.update(&key(1), &value, ANY).unwrap();
        assert_eq!(m.lookup(&key(1)), Ok(value));
        assert_eq!(m.lookup(&key(0)), Ok(vec![0; 24]));
        let h = Map::new(spec(map_type::PERCPU_HASH, 4, 8, 2), 2).unwrap();
        assert_eq!(h.value_size(), 16);
        let plain = map(map_type::HASH, 4, 5, 2);
        assert_eq!(plain.value_size(), 5);
        // No CPUs is taken as one.
        let one = Map::new(spec(map_type::PERCPU_ARRAY, 4, 4, 1), 0).unwrap();
        assert_eq!(one.value_size(), 8);
    }

    /// An IPv4 trie key: the prefix length, then the address.
    fn prefix(len: u32, address: [u8; 4]) -> Vec<u8> {
        [len.to_le_bytes(), address].concat()
    }

    #[test]
    fn tries_find_the_longest_prefix_that_holds_a_key() {
        let mut s = spec(map_type::LPM_TRIE, 8, 1, 8);
        s.flags = F_NO_PREALLOC;
        let m = Map::new(s, 1).unwrap();
        m.update(&prefix(8, [10, 9, 9, 9]), b"a", ANY).unwrap();
        m.update(&prefix(16, [10, 1, 0, 0]), b"b", ANY).unwrap();
        m.update(&prefix(32, [10, 1, 2, 3]), b"c", ANY).unwrap();
        assert_eq!(m.lookup(&prefix(32, [10, 1, 2, 3])), Ok(b"c".to_vec()));
        assert_eq!(m.lookup(&prefix(32, [10, 1, 2, 4])), Ok(b"b".to_vec()));
        assert_eq!(m.lookup(&prefix(32, [10, 2, 2, 4])), Ok(b"a".to_vec()));
        assert_eq!(m.lookup(&prefix(32, [11, 1, 2, 3])), Err(Errno::ENOENT));
        // A shorter lookup sees only prefixes as short.
        assert_eq!(m.lookup(&prefix(12, [10, 1, 2, 3])), Ok(b"a".to_vec()));
        // The bits past a prefix are not the key's.
        m.update(&prefix(16, [10, 1, 7, 7]), b"d", EXIST).unwrap();
        assert_eq!(m.lookup(&prefix(32, [10, 1, 9, 9])), Ok(b"d".to_vec()));
        assert_eq!(m.update(&prefix(33, [0; 4]), b"e", ANY), Err(Errno::EINVAL));
        assert_eq!(m.lookup(&prefix(33, [0; 4])), Err(Errno::EINVAL));
        assert_eq!(m.delete(&prefix(33, [0; 4])), Err(Errno::EINVAL));
        m.delete(&prefix(16, [10, 1, 0, 1])).unwrap();
        assert_eq!(m.lookup(&prefix(32, [10, 1, 9, 9])), Ok(b"a".to_vec()));
        assert_eq!(m.delete(&prefix(16, [10, 1, 0, 0])), Err(Errno::ENOENT));
        // A prefix of 0 holds every key; one with part of a byte, some.
        m.update(&prefix(0, [1, 2, 3, 4]), b"z", ANY).unwrap();
        assert_eq!(m.lookup(&prefix(32, [99, 1, 2, 3])), Ok(b"z".to_vec()));
        m.update(&prefix(12, [172, 16, 0, 0]), b"y", ANY).unwrap();
        assert_eq!(m.lookup(&prefix(32, [172, 32, 0, 1])), Ok(b"z".to_vec()));
        assert_eq!(m.lookup(&prefix(32, [172, 31, 0, 1])), Ok(b"y".to_vec()));
    }

    #[test]
    fn ring_buffers_take_no_calls() {
        let m = map(map_type::RINGBUF, 0, 0, 4096);
        assert_eq!(m.lookup(&[]), Err(ENOTSUPP));
        assert_eq!(m.update(&[], &[], ANY), Err(ENOTSUPP));
        assert_eq!(m.delete(&[]), Err(ENOTSUPP));
        assert_eq!(m.next_key(None), Err(ENOTSUPP));
        assert_eq!(ENOTSUPP.get(), 524);
    }

    #[test]
    fn info_describes_the_object() {
        let mut s = spec(map_type::HASH, 4, 8, 16);
        s.flags = F_NO_PREALLOC;
        s.name = name(b"stats").unwrap();
        let m = Map::new(s, 1).unwrap();
        let info = m.info();
        assert_eq!(info.len(), MAP_INFO_SIZE);
        let word = |i: usize| u32::from_le_bytes(info[i * 4..i * 4 + 4].try_into().unwrap());
        assert_eq!(
            [word(0), word(1), word(2), word(3), word(4), word(5)],
            [1, m.id(), 4, 8, 16, 1]
        );
        assert_eq!(&info[24..30], b"stats\0");
        assert!(info[40..].iter().all(|&b| b == 0));
        let p = Program::new(3, name(b"clat").unwrap());
        let info = Object::Program(Arc::clone(&p)).info();
        assert_eq!(info.len(), PROG_INFO_SIZE);
        assert_eq!(
            &info[..8],
            [3u32.to_le_bytes(), p.id().to_le_bytes()].concat()
        );
        assert_eq!(&info[PROG_INFO_NAME..PROG_INFO_NAME + 5], b"clat\0");
        assert!(info[8..PROG_INFO_NAME].iter().all(|&b| b == 0));
        // IDs are new for each object.
        let other = Program::new(3, name(b"clat").unwrap());
        assert_ne!(other.id(), p.id());
        let again = Map::new(spec(map_type::HASH, 4, 8, 16), 1).unwrap();
        assert_ne!(again.id(), m.id());
        assert_eq!(Object::Map(m).path(), b"anon_inode:bpf-map");
        assert_eq!(Object::Program(p).path(), b"anon_inode:bpf-prog");
    }

    #[test]
    fn oversized_array_maps_return_enomem() {
        let max_at_limit = u32::try_from(ARRAY_SIZE_MAX / u64::from(VALUE_SIZE_MAX)).unwrap();
        assert!(Map::new(spec(map_type::ARRAY, 4, VALUE_SIZE_MAX, max_at_limit), 1).is_ok());
        assert_eq!(
            Map::new(
                spec(map_type::ARRAY, 4, VALUE_SIZE_MAX, max_at_limit + 1),
                1
            )
            .unwrap_err(),
            Errno::ENOMEM
        );
        assert_eq!(
            Map::new(spec(map_type::ARRAY, 4, VALUE_SIZE_MAX, u32::MAX), 1).unwrap_err(),
            Errno::ENOMEM
        );
        assert_eq!(
            Map::new(
                spec(map_type::PERCPU_ARRAY, 4, VALUE_SIZE_MAX, max_at_limit),
                2
            )
            .unwrap_err(),
            Errno::ENOMEM
        );
    }
}
