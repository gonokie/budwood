//! Android's BPF loader, as budwood plays it: the maps and programs the
//! Connectivity module's objects define, pinned in a bpffs at
//! `/sys/fs/bpf` before anything runs.
//!
//! On a device, init mounts a bpffs and runs `netbpfload`. That loader
//! reads each ELF object the Tethering APEX ships under `etc/bpf/<dir>/`.
//! It makes the maps the object's `maps` section defines and loads the
//! programs its code sections hold. Then it pins both under
//! `/sys/fs/bpf/<dir>/`, with the owners, modes and labels the
//! definitions give. system_server and the module's daemons find them
//! there, and refuse to start without them.
//!
//! budwood reads the same objects and makes the same choices:
//!
//! - an object, a map or a program is taken only within the loader
//!   versions and kernel versions it names, and a map not on a build type
//!   or architecture it is ignored on;
//! - of the variants of one pin, the first that may be taken is, as
//!   netbpfload keeps the pin it made first;
//! - maps are named `map_<object>_<name>` (`map__<name>` if shared across
//!   objects), and programs `prog_<object>_<section>`, with the section's
//!   `/`s made `_`s and its `$variant` dropped;
//! - each directory has the label the policy's `genfscon bpf` rules give
//!   it. A pin has the label of the context its definition names, or else
//!   its directory's.
//!
//! netbpfload then runs the platform's `bpfloader`, which does the same for
//! the objects in `/system/etc/bpf` and `/vendor/etc/bpf`. budwood does
//! too, but for `timeInState.bpf`: its maps hold the CPU time each app has
//! used, which budwood does not count, and empty ones would say it is none.
//!
//! Maps are kept as [`lx::bpf`] keeps them. Programs are pinned, so that
//! those who check for them find them, but their code is not loaded: no
//! packet on a Mac passes through them.

use std::collections::HashSet;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use lx::bpf::{self, Map, MapSpec, Object, Program};
use lx::fs::{IdMap, Tmpfs};
use lx::kernel::Kernel;

/// Where the Tethering APEX keeps its objects, one directory for each
/// directory of the bpffs they pin in.
pub const OBJECTS: &str = "apex/com.android.tethering/etc/bpf";
/// Where the platform's loader looks for objects: the directory, the one of
/// the bpffs they pin in (`""` for its root), and the program types it
/// allows there. An object with a program of another type is left out, as
/// is one no kernel of Linux's own has a type for (`fuse`).
const PLATFORM: [(&str, &str, &[u32]); 3] = [
    ("system/etc/bpf", "", &[1, 2, 5, 7]),
    ("system/etc/bpf/memevents", "memevents", &[1, 5]),
    ("vendor/etc/bpf", "vendor", &[1]),
];
/// Where the policy's file system labels are.
pub const POLICY: &str = "system/etc/selinux/plat_sepolicy.cil";
/// Under it, the map of what each app may do, by its user ID, which Android
/// fills in.
pub const PERMISSIONS: &str = "netd_shared/map_netd_uid_permission_map";
/// Where the bpffs is mounted.
pub const MOUNT: &[u8] = b"/sys/fs/bpf";

/// The loader version netbpfload is on Android 16: 42, and one more each
/// for T, U, running as root, V and 25Q2.
pub const LOADER_VERSION: u32 = 0x2f;
/// The highest loader version an object that names none may be taken by.
const DEFAULT_MAX_LOADER: u32 = 0x1_0000;

/// `S_ISVTX | 0777`: each directory netbpfload makes, as the bpffs's root.
const DIRECTORY_MODE: u32 = 0o1777;
/// Each program's pin's mode.
const PROGRAM_MODE: u32 = 0o440;

/// `SHT_SYMTAB`.
const SHT_SYMTAB: u32 = 2;
/// `STT_FUNC`.
const STT_FUNC: u8 = 2;

/// A map definition's `ignore_on_*` bits, in the byte after `shared`.
const IGNORE_ON_ENG: u8 = 1;
const IGNORE_ON_USER: u8 = 1 << 1;
const IGNORE_ON_USERDEBUG: u8 = 1 << 2;
const IGNORE_ON_AARCH64: u8 = 1 << 4;

/// The program types, by the first part of their section's name.
const PROGRAM_TYPES: &[(&str, u32)] = &[
    ("skfilter", 1),
    ("kprobe", 2),
    ("schedcls", 3),
    ("schedact", 4),
    ("tracepoint", 5),
    ("xdp", 6),
    ("perf_event", 7),
    ("cgroupskb", 8),
    ("cgroupsock", 9),
    ("cgroupsockcreate", 9),
    ("cgroupsockrelease", 9),
    ("sockops", 13),
    ("bind4", 18),
    ("bind6", 18),
    ("connect4", 18),
    ("connect6", 18),
    ("recvmsg4", 18),
    ("recvmsg6", 18),
    ("sendmsg4", 18),
    ("sendmsg6", 18),
    ("getsockopt", 25),
    ("setsockopt", 25),
];

/// An ELF object's section.
struct Section<'a> {
    name: &'a [u8],
    kind: u32,
    data: &'a [u8],
}

/// An ELF object's symbol.
struct Symbol<'a> {
    name: &'a [u8],
    kind: u8,
    section: usize,
    value: usize,
}

/// A relocatable ELF object, as far as a loader reads it.
struct Elf<'a> {
    sections: Vec<Section<'a>>,
    symbols: Vec<Symbol<'a>>,
}

fn invalid(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what.to_owned())
}

/// `N` bytes of `data` at `at`.
fn bytes<const N: usize>(data: &[u8], at: usize) -> io::Result<[u8; N]> {
    data.get(at..at + N)
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| invalid("truncated"))
}

fn u16_at(data: &[u8], at: usize) -> io::Result<u16> {
    bytes(data, at).map(u16::from_le_bytes)
}

fn u32_at(data: &[u8], at: usize) -> io::Result<u32> {
    bytes(data, at).map(u32::from_le_bytes)
}

fn u64_at(data: &[u8], at: usize) -> io::Result<u64> {
    bytes(data, at).map(u64::from_le_bytes)
}

fn usize_at(data: &[u8], at: usize) -> io::Result<usize> {
    usize::try_from(u64_at(data, at)?).map_err(|_| invalid("too large"))
}

/// The NUL-terminated string at `at` in `table`.
fn string_at(table: &[u8], at: usize) -> io::Result<&[u8]> {
    let rest = table
        .get(at..)
        .ok_or_else(|| invalid("a name past its table"))?;
    let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
    Ok(&rest[..end])
}

/// `len` bytes of `data` from `at`.
fn slice(data: &[u8], at: usize, len: usize) -> io::Result<&[u8]> {
    data.get(at..at.checked_add(len).ok_or_else(|| invalid("too large"))?)
        .ok_or_else(|| invalid("past the end"))
}

impl<'a> Elf<'a> {
    /// The sections and symbols of the little-endian ELF64 object `data`.
    fn parse(data: &'a [u8]) -> io::Result<Self> {
        if data.get(..6) != Some(b"\x7fELF\x02\x01") {
            return Err(invalid("not a little-endian ELF64 object"));
        }
        let shoff = usize_at(data, 0x28)?;
        let shentsize = usize::from(u16_at(data, 0x3a)?);
        let shnum = usize::from(u16_at(data, 0x3c)?);
        let shstrndx = usize::from(u16_at(data, 0x3e)?);
        let header = |i: usize| -> io::Result<(u32, u32, &'a [u8], u32)> {
            let at = shoff + i * shentsize;
            let kind = u32_at(data, at + 4)?;
            let offset = usize_at(data, at + 0x18)?;
            let size = usize_at(data, at + 0x20)?;
            // SHT_NOBITS has no bytes in the file.
            let bytes = if kind == 8 {
                &[][..]
            } else {
                slice(data, offset, size)?
            };
            Ok((u32_at(data, at)?, kind, bytes, u32_at(data, at + 0x28)?))
        };
        let names = header(shstrndx)?.2;
        let mut sections = Vec::with_capacity(shnum);
        let mut links = Vec::with_capacity(shnum);
        for i in 0..shnum {
            let (name, kind, data, link) = header(i)?;
            sections.push(Section {
                name: string_at(names, usize::try_from(name).expect("u32 fits"))?,
                kind,
                data,
            });
            links.push(usize::try_from(link).expect("u32 fits"));
        }
        let mut symbols = Vec::new();
        if let Some(i) = sections.iter().position(|s| s.kind == SHT_SYMTAB) {
            let table = sections[i].data;
            let strings = sections
                .get(links[i])
                .ok_or_else(|| invalid("no symbol names"))?
                .data;
            for entry in table.as_chunks::<24>().0 {
                symbols.push(Symbol {
                    name: string_at(strings, usize::try_from(u32_at(entry, 0)?).expect("fits"))?,
                    kind: entry[4] & 0xf,
                    section: usize::from(u16_at(entry, 6)?),
                    value: usize_at(entry, 8)?,
                });
            }
        }
        Ok(Self { sections, symbols })
    }

    /// The section named `name`, and where it is.
    fn section(&self, name: &[u8]) -> Option<(usize, &Section<'a>)> {
        self.sections
            .iter()
            .enumerate()
            .find(|(_, s)| s.name == name)
    }

    /// The `u32` a one-value section named `name` holds, if there is one.
    fn value(&self, name: &[u8]) -> io::Result<Option<u32>> {
        self.section(name)
            .map(|(_, s)| u32_at(s.data, 0))
            .transpose()
    }
}

/// The text of a NUL-padded field.
fn field_text(field: &[u8]) -> String {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    String::from_utf8_lossy(&field[..end]).into_owned()
}

/// A definition's bytes, `size` of them from `at`, with zeroes past the
/// end of a smaller definition than this loader knows.
fn definition(section: &[u8], at: usize, size: usize, known: usize) -> io::Result<Vec<u8>> {
    let mut bytes = slice(section, at, size)?.to_vec();
    bytes.resize(known.max(size), 0);
    Ok(bytes)
}

/// What a definition asks of the loader taking it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Range {
    min_loader: u32,
    max_loader: u32,
    min_kernel: u32,
    max_kernel: u32,
}

impl Range {
    /// Whether loader version `loader` on kernel `kernel` takes it: each
    /// minimum is in the range and each maximum past it.
    fn takes(self, loader: u32, kernel: u32) -> bool {
        (self.min_loader..self.max_loader).contains(&loader)
            && (self.min_kernel..self.max_kernel).contains(&kernel)
    }
}

/// `struct bpf_map_def`'s size, as this loader knows it.
const MAP_DEF_SIZE: usize = 120;
/// `struct bpf_prog_def`'s size.
const PROG_DEF_SIZE: usize = 92;

/// `name`, as much of it as a kernel keeps of an object's name.
fn kernel_name(name: &str) -> io::Result<[u8; bpf::NAME_LEN]> {
    let name = name.as_bytes();
    bpf::name(&name[..name.len().min(bpf::NAME_LEN - 1)]).map_err(|_| invalid("an object's name"))
}

/// A map's definition: `struct bpf_map_def`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct MapDef {
    name: String,
    spec: MapSpec,
    owner: (u32, u32),
    mode: u32,
    range: Range,
    context: String,
    subdir: String,
    shared: bool,
    ignore: u8,
}

impl MapDef {
    /// The definition named `name` in `def`'s bytes.
    fn parse(name: &[u8], def: &[u8]) -> io::Result<Self> {
        let word = |i: usize| u32_at(def, i * 4);
        let name = String::from_utf8_lossy(name).into_owned();
        let spec = MapSpec {
            kind: word(0)?,
            key_size: word(1)?,
            value_size: word(2)?,
            max_entries: word(3)?,
            flags: word(4)?,
            name: kernel_name(&name)?,
        };
        let max = |w: u32, default: u32| if w == 0 { default } else { w };
        Ok(Self {
            name,
            spec,
            owner: (word(5)?, word(6)?),
            mode: word(7)?,
            range: Range {
                min_loader: word(8)?,
                max_loader: max(word(9)?, DEFAULT_MAX_LOADER),
                min_kernel: word(10)?,
                max_kernel: max(word(11)?, u32::MAX),
            },
            context: field_text(&def[48..80]),
            subdir: field_text(&def[80..112]),
            shared: def[112] != 0,
            ignore: def[113],
        })
    }

    /// Whether it is ignored on build type `build`, on this architecture.
    fn ignored(&self, build: &str) -> bool {
        let on_build = match build {
            "eng" => IGNORE_ON_ENG,
            "user" => IGNORE_ON_USER,
            "userdebug" => IGNORE_ON_USERDEBUG,
            _ => 0,
        };
        self.ignore & on_build != 0 || self.ignore & IGNORE_ON_AARCH64 != 0
    }
}

/// A program's definition: `struct bpf_prog_def`, with its section.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ProgDef {
    section: String,
    function: String,
    owner: (u32, u32),
    range: Range,
    context: String,
    subdir: String,
}

impl ProgDef {
    fn parse(section: &[u8], function: &[u8], def: &[u8]) -> io::Result<Self> {
        let word = |at: usize| u32_at(def, at);
        let max = |w: u32, default: u32| if w == 0 { default } else { w };
        Ok(Self {
            section: String::from_utf8_lossy(section).into_owned(),
            function: String::from_utf8_lossy(function).into_owned(),
            owner: (word(0)?, word(4)?),
            range: Range {
                min_loader: word(20)?,
                max_loader: max(word(24)?, DEFAULT_MAX_LOADER),
                min_kernel: word(8)?,
                max_kernel: max(word(12)?, u32::MAX),
            },
            context: field_text(&def[28..60]),
            subdir: field_text(&def[60..92]),
        })
    }

    /// Its pin's name, `prog_<object>_<section>`: the section's `/`s made
    /// `_`s, without the `$variant` after it.
    fn pin_name(&self, object: &str) -> String {
        let section = self.section.split('$').next().unwrap_or_default();
        format!("prog_{object}_{}", section.replace('/', "_"))
    }

    /// Its type, by its section's first part; 0 for a part no loader
    /// knows.
    fn kind(&self) -> u32 {
        let first = self.section.split('/').next().unwrap_or_default();
        PROGRAM_TYPES
            .iter()
            .find(|(part, _)| *part == first)
            .map_or(0, |&(_, kind)| kind)
    }
}

/// What an object defines, and the loader versions it may be taken by.
struct Defined {
    loaders: (u32, u32),
    maps: Vec<MapDef>,
    programs: Vec<ProgDef>,
}

/// The definitions in the ELF object `data`.
fn defined(data: &[u8]) -> io::Result<Defined> {
    let elf = Elf::parse(data)?;
    let size = |name: &[u8], default: usize| -> io::Result<usize> {
        Ok(elf
            .value(name)?
            .map_or(default, |n| usize::try_from(n).expect("u32 fits")))
    };
    let mut maps = Vec::new();
    if let Some((index, section)) = elf.section(b"maps") {
        let stride = size(b"size_of_bpf_map_def", MAP_DEF_SIZE)?;
        for symbol in elf.symbols.iter().filter(|s| s.section == index) {
            let def = definition(section.data, symbol.value, stride, MAP_DEF_SIZE)?;
            maps.push(MapDef::parse(symbol.name, &def)?);
        }
    }
    let mut programs = Vec::new();
    if let Some((index, section)) = elf.section(b"progs") {
        let stride = size(b"size_of_bpf_prog_def", PROG_DEF_SIZE)?;
        // A program is a function with a definition: others in the code
        // sections are what programs call.
        for (code, code_section) in elf.sections.iter().enumerate() {
            let Some(function) = elf
                .symbols
                .iter()
                .find(|s| s.section == code && s.kind == STT_FUNC)
            else {
                continue;
            };
            let def_name = [function.name, b"_def"].concat();
            let Some(def) = elf
                .symbols
                .iter()
                .find(|s| s.section == index && s.name == def_name.as_slice())
            else {
                continue;
            };
            let def = definition(section.data, def.value, stride, PROG_DEF_SIZE)?;
            programs.push(ProgDef::parse(code_section.name, function.name, &def)?);
        }
    }
    let loaders = (
        elf.value(b"bpfloader_min_ver")?.unwrap_or(0),
        elf.value(b"bpfloader_max_ver")?
            .unwrap_or(DEFAULT_MAX_LOADER),
    );
    Ok(Defined {
        loaders,
        maps,
        programs,
    })
}

/// A kernel release, `6.12.0`, as definitions give versions:
/// `major << 24 | minor << 16 | patch`.
pub fn kernel_version(release: &[u8]) -> u32 {
    let mut parts = release.split(|&b| !b.is_ascii_digit()).map(|part| {
        std::str::from_utf8(part)
            .ok()
            .and_then(|p| p.parse::<u32>().ok())
            .unwrap_or(0)
    });
    let mut next = || parts.next().unwrap_or(0).min(255);
    let (major, minor, patch) = (next(), next(), next());
    (major << 24) + (minor << 16) + patch
}

/// The policy's labels for the bpffs, from its `genfscon bpf` rules: each
/// path under the mount, and its context.
pub fn labels(policy: &str) -> Vec<(String, String)> {
    policy
        .lines()
        .filter_map(|line| {
            let rest = line.trim().strip_prefix("(genfscon bpf \"")?;
            let (path, context) = rest.split_once('"')?;
            // ` (u object_r fs_bpf ((s0) (s0))))`
            let words: Vec<&str> = context
                .split(|c: char| c.is_whitespace() || c == '(' || c == ')')
                .filter(|w| !w.is_empty())
                .collect();
            let [user, role, kind, level, ..] = words[..] else {
                return None;
            };
            Some((path.to_owned(), format!("{user}:{role}:{kind}:{level}")))
        })
        .collect()
}

/// The label of the bpffs path `path` (`/net_shared/map_x`): its longest
/// rule's.
fn label_of(labels: &[(String, String)], path: &str) -> Option<String> {
    labels
        .iter()
        .filter(|(rule, _)| {
            rule == "/"
                || path == rule
                || path
                    .strip_prefix(rule.as_str())
                    .is_some_and(|r| r.starts_with('/'))
        })
        .max_by_key(|(rule, _)| rule.len())
        .map(|(_, label)| label.clone())
}

/// A directory of the bpffs, by its path under it (`""` for the root),
/// and its label, if the policy gives one.
pub type Dir = (String, Option<String>);

/// What a pin names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pinned {
    /// A map, as it is made.
    Map(MapSpec),
    /// A program: its type and name.
    Program(u32, [u8; bpf::NAME_LEN]),
}

/// A pin to make: where in the bpffs, what, and its owner, mode and label.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pin {
    /// Its path under the bpffs: `net_shared/map_clatd_clat_egress4_map`.
    pub path: String,
    /// What it names.
    pub object: Pinned,
    /// Its owner.
    pub owner: (u32, u32),
    /// Its mode.
    pub mode: u32,
    /// Its label, if the policy gives one.
    pub label: Option<String>,
}

/// An object to load: the directory of the bpffs it pins in, its host
/// path, and the program types it may have, if not any.
type ObjectFile = (String, PathBuf, Option<&'static [u32]>);

/// The objects of the Android root at `root`, in the order they are loaded:
/// the Tethering APEX's, then the platform's.
fn objects(root: &Path) -> io::Result<Vec<ObjectFile>> {
    let in_dir = |dir: &Path| -> io::Result<Vec<PathBuf>> {
        let mut found = Vec::new();
        for file in std::fs::read_dir(dir)? {
            let path = file?.path();
            if path.extension().is_some_and(|e| e == "o") {
                found.push(path);
            }
        }
        found.sort();
        Ok(found)
    };
    let mut objects = Vec::new();
    if let Ok(dirs) = std::fs::read_dir(root.join(OBJECTS)) {
        for dir in dirs.flatten().filter(|d| d.path().is_dir()) {
            let name = dir.file_name().to_string_lossy().into_owned();
            for path in in_dir(&dir.path())? {
                objects.push((name.clone(), path, None));
            }
        }
    }
    objects.sort();
    for (dir, prefix, allowed) in PLATFORM {
        let dir = root.join(dir);
        if dir.is_dir() {
            for path in in_dir(&dir)? {
                objects.push((prefix.to_owned(), path, Some(allowed)));
            }
        }
    }
    Ok(objects)
}

/// The pins the objects of the Android root at `root` define, for loader
/// version `loader` on kernel `kernel` of build type `build`, and the
/// directories they and the policy's rules name, with their labels.
///
/// # Errors
///
/// An object cannot be read, or is not one.
pub fn plan(
    root: &Path,
    loader: u32,
    kernel: u32,
    build: &str,
) -> io::Result<(Vec<Dir>, Vec<Pin>)> {
    let policy = std::fs::read_to_string(root.join(POLICY)).unwrap_or_default();
    let labels = labels(&policy);
    let mut pins = Vec::new();
    let mut taken = HashSet::new();
    for (dir, path, allowed) in objects(root)? {
        let name = path
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        let data = std::fs::read(&path)?;
        let defined = defined(&data)
            .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", path.display())))?;
        if !(defined.loaders.0..defined.loaders.1).contains(&loader) {
            continue;
        }
        let refused = |p: &ProgDef| allowed.is_some_and(|types| !types.contains(&p.kind()));
        if defined.programs.iter().any(refused) {
            continue;
        }
        // A pin's path: in `subdir`, or else the object's directory.
        let place = |subdir: &str, pin: String| {
            let dir = if subdir.is_empty() { &dir } else { subdir };
            if dir.is_empty() {
                pin
            } else {
                format!("{dir}/{pin}")
            }
        };
        let label = |pin: &str, context: &str| {
            if context.is_empty() {
                label_of(&labels, &format!("/{pin}"))
            } else {
                Some(format!("u:object_r:{context}:s0"))
            }
        };
        for map in defined.maps {
            if !map.range.takes(loader, kernel) || map.ignored(build) {
                continue;
            }
            let object = if map.shared { "" } else { name.as_str() };
            let pin = place(&map.subdir, format!("map_{object}_{}", map.name));
            if taken.insert(pin.clone()) {
                pins.push(Pin {
                    label: label(&pin, &map.context),
                    path: pin,
                    object: Pinned::Map(map.spec),
                    owner: map.owner,
                    mode: map.mode,
                });
            }
        }
        for program in defined.programs {
            if !program.range.takes(loader, kernel) {
                continue;
            }
            let pin = place(&program.subdir, program.pin_name(&name));
            let program_name = kernel_name(&program.function)?;
            if taken.insert(pin.clone()) {
                pins.push(Pin {
                    label: label(&pin, &program.context),
                    path: pin,
                    object: Pinned::Program(program.kind(), program_name),
                    owner: program.owner,
                    mode: PROGRAM_MODE,
                });
            }
        }
    }
    let mut dirs: Vec<String> = labels
        .iter()
        .filter_map(|(rule, _)| rule.strip_prefix('/'))
        .filter(|dir| !dir.is_empty() && !dir.contains('/'))
        .map(str::to_owned)
        .chain(
            pins.iter()
                .filter_map(|p| Some(p.path.split_once('/')?.0.to_owned())),
        )
        .collect();
    dirs.sort();
    dirs.dedup();
    let mut dirs: Vec<Dir> = dirs
        .into_iter()
        .map(|dir| {
            let label = label_of(&labels, &format!("/{dir}"));
            (dir, label)
        })
        .collect();
    // The root itself first.
    dirs.insert(0, (String::new(), label_of(&labels, "/")));
    Ok((dirs, pins))
}

/// A pin made ready: its host path, and the object it names.
#[derive(Debug, Clone)]
pub struct Ready {
    host: PathBuf,
    object: Object,
    owner: (u32, u32),
    mode: u32,
    label: Option<String>,
}

impl Ready {
    /// The map at `path` under the bpffs, if this is it.
    pub fn map(&self, path: &str) -> Option<&Arc<Map>> {
        match &self.object {
            Object::Map(map) if self.host.ends_with(path) => Some(map),
            _ => None,
        }
    }
}

fn io_error(errno: lx::errno::Errno) -> io::Error {
    io::Error::from_raw_os_error(errno.get())
}

/// Makes the directories `dirs` in the bpffs at the host directory
/// `bpffs`, labelled, and the objects `pins` name, ready for
/// [`Ready::pin`].
///
/// # Errors
///
/// A directory cannot be made or labelled, or a map's definition is not
/// one the kernel takes.
pub fn prepare(bpffs: &Path, dirs: &[Dir], pins: Vec<Pin>) -> io::Result<Vec<Ready>> {
    use std::os::unix::fs::PermissionsExt as _;
    for (dir, label) in dirs {
        let host = bpffs.join(dir);
        if !dir.is_empty() {
            std::fs::create_dir(&host)?;
        }
        std::fs::set_permissions(&host, std::fs::Permissions::from_mode(DIRECTORY_MODE))?;
        if let Some(label) = label {
            lx::fs::set_label(&host, label).map_err(io_error)?;
        }
    }
    let cpus = u32::try_from(lx::procfs::cpu_count()).expect("at most 64");
    pins.into_iter()
        .map(|pin| {
            let object = match pin.object {
                Pinned::Map(spec) => {
                    let name = String::from_utf8_lossy(&spec.name).into_owned();
                    Object::Map(
                        Map::new(spec, cpus)
                            .map_err(|errno| io::Error::other(format!("map {name}: {errno:?}")))?,
                    )
                }
                Pinned::Program(kind, name) => Object::Program(Program::new(kind, name)),
            };
            Ok(Ready {
                host: bpffs.join(&pin.path),
                object,
                owner: pin.owner,
                mode: pin.mode,
                label: pin.label,
            })
        })
        .collect()
}

/// The `/sys/fs` and bpffs of the Android root at `root`, of build type
/// `build`, and the pins to make in it: what init mounts and netbpfload
/// leaves at boot.
///
/// # Errors
///
/// A file system cannot be made, or an object read.
pub fn bpffs(root: &Path, build: &str) -> io::Result<(Arc<Tmpfs>, Arc<Tmpfs>, Vec<Ready>)> {
    let tmpfs = |made: Result<Arc<Tmpfs>, lx::errno::Errno>| made.map_err(io_error);
    // An empty directory where file systems mount, as sysfs has.
    let sys_fs = tmpfs(Tmpfs::new(0o755))?;
    std::fs::create_dir(sys_fs.host().join("bpf"))?;
    std::fs::create_dir(sys_fs.host().join("cgroup"))?;
    let bpffs = tmpfs(Tmpfs::bpf())?;
    let kernel = kernel_version(lx::syscall::KERNEL_RELEASE);
    let (dirs, pins) = plan(root, LOADER_VERSION, kernel, build)?;
    let ready = prepare(bpffs.host(), &dirs, pins)?;
    Ok((sys_fs, bpffs, ready))
}

impl Ready {
    /// Pins it in `kernel`, with its owner kept as `owners` maps owners,
    /// and its label.
    ///
    /// # Errors
    ///
    /// The pin cannot be made, or its owner or label set.
    pub fn pin(&self, kernel: &Kernel, owners: IdMap) -> io::Result<()> {
        use std::os::unix::fs::PermissionsExt as _;
        // Writable until its owner and label are kept: the host keeps both
        // in attributes, which a file it may not write cannot take.
        kernel
            .pin_bpf(&self.host, self.object.clone(), 0o600)
            .map_err(io_error)?;
        lx::fs::chown_path(owners, &self.host, self.owner.0, self.owner.1).map_err(io_error)?;
        if let Some(label) = &self.label {
            lx::fs::set_label(&self.host, label).map_err(io_error)?;
        }
        std::fs::set_permissions(&self.host, std::fs::Permissions::from_mode(self.mode))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `SHT_PROGBITS`.
    const SHT_PROGBITS: u32 = 1;

    /// A section to build into an object: its name, type, flags and bytes.
    struct Part<'a>(&'a str, u32, u64, Vec<u8>);

    /// A relocatable little-endian ELF64 object of `parts`, after the null
    /// section, then its section names, symbol names and symbols:
    /// `symbols` are (name, type, section, value).
    fn elf(parts: &[Part<'_>], symbols: &[(&str, u8, u16, u64)]) -> Vec<u8> {
        let mut names = vec![0u8];
        let mut name_of = |name: &str| {
            let at = u32::try_from(names.len()).unwrap();
            names.extend_from_slice(name.as_bytes());
            names.push(0);
            at
        };
        let mut headers: Vec<(u32, u32, u64, Vec<u8>, u32)> = vec![(0, 0, 0, Vec::new(), 0)];
        for Part(name, kind, flags, data) in parts {
            headers.push((name_of(name), *kind, *flags, data.clone(), 0));
        }
        let shstrtab_name = name_of(".shstrtab");
        let strtab_name = name_of(".strtab");
        let symtab_name = name_of(".symtab");
        let mut strings = vec![0u8];
        let mut table = vec![0u8; 24];
        for &(name, kind, section, value) in symbols {
            let at = u32::try_from(strings.len()).unwrap();
            strings.extend_from_slice(name.as_bytes());
            strings.push(0);
            table.extend_from_slice(&at.to_le_bytes());
            table.push(0x10 | kind);
            table.push(0);
            table.extend_from_slice(&section.to_le_bytes());
            table.extend_from_slice(&value.to_le_bytes());
            table.extend_from_slice(&0u64.to_le_bytes());
        }
        let strtab = u32::try_from(headers.len() + 1).unwrap();
        headers.push((shstrtab_name, 3, 0, names, 0));
        headers.push((strtab_name, 3, 0, strings, 0));
        headers.push((symtab_name, SHT_SYMTAB, 0, table, strtab));
        let mut out = vec![0u8; 64];
        out[..6].copy_from_slice(b"\x7fELF\x02\x01");
        let mut offsets = Vec::new();
        for (_, _, _, data, _) in &headers {
            offsets.push(out.len() as u64);
            out.extend_from_slice(data);
        }
        let shoff = out.len() as u64;
        for (i, (name, kind, flags, data, link)) in headers.iter().enumerate() {
            let mut header = vec![0u8; 64];
            header[..4].copy_from_slice(&name.to_le_bytes());
            header[4..8].copy_from_slice(&kind.to_le_bytes());
            header[8..16].copy_from_slice(&flags.to_le_bytes());
            header[0x18..0x20].copy_from_slice(&offsets[i].to_le_bytes());
            header[0x20..0x28].copy_from_slice(&(data.len() as u64).to_le_bytes());
            header[0x28..0x2c].copy_from_slice(&link.to_le_bytes());
            out.extend(header);
        }
        out[0x28..0x30].copy_from_slice(&shoff.to_le_bytes());
        out[0x3a..0x3c].copy_from_slice(&64u16.to_le_bytes());
        let count = u16::try_from(headers.len()).unwrap();
        out[0x3c..0x3e].copy_from_slice(&count.to_le_bytes());
        out[0x3e..0x40].copy_from_slice(&(count - 3).to_le_bytes());
        out
    }

    /// A NUL-padded 32-byte field.
    fn text(s: &str) -> [u8; 32] {
        let mut field = [0; 32];
        field[..s.len()].copy_from_slice(s.as_bytes());
        field
    }

    /// `struct bpf_map_def`: its words (type, sizes, entries, flags, uid,
    /// gid, mode, loader versions, kernel versions), context, subdir,
    /// shared, and ignore bits.
    fn map_def(words: [u32; 12], context: &str, subdir: &str, shared: bool, ignore: u8) -> Vec<u8> {
        let mut def: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        def.extend(text(context));
        def.extend(text(subdir));
        def.extend([u8::from(shared), ignore, 0, 0, 0, 0, 0, 0]);
        def
    }

    /// `struct bpf_prog_def`: uid, gid, kernel versions, loader versions,
    /// context and subdir.
    fn prog_def(
        owner: (u32, u32),
        kernels: (u32, u32),
        loaders: (u32, u32),
        context: &str,
    ) -> Vec<u8> {
        let mut def = Vec::new();
        for w in [
            owner.0, owner.1, kernels.0, kernels.1, 0, loaders.0, loaders.1,
        ] {
            def.extend(w.to_le_bytes());
        }
        def.extend(text(context));
        def.extend(text(""));
        def
    }

    const KERNEL: u32 = 0x060c_0000;
    const ANY: [u32; 2] = [0, 0];

    /// A map definition of `kind`, sizes 4 and 8, with `owner`, `mode`,
    /// loader and kernel ranges.
    fn words(
        kind: u32,
        owner: (u32, u32),
        mode: u32,
        loaders: [u32; 2],
        kernels: [u32; 2],
    ) -> [u32; 12] {
        [
            kind, 4, 8, 16, 0, owner.0, owner.1, mode, loaders[0], loaders[1], kernels[0],
            kernels[1],
        ]
    }

    /// An object like clatd's: maps, a program in two kernel variants and
    /// one too new for the loader.
    fn clat_object() -> Vec<u8> {
        let maps = [
            map_def(words(1, (0, 1000), 0o660, ANY, ANY), "", "", false, 0),
            map_def(
                words(2, (0, 3007), 0o460, ANY, ANY),
                "fs_bpf_netd_readonly",
                "",
                false,
                0,
            ),
            map_def(words(1, (0, 0), 0o600, [0x30, 0], ANY), "", "", false, 0),
            map_def(
                words(1, (0, 0), 0o600, ANY, [KERNEL + 1, 0]),
                "",
                "",
                false,
                0,
            ),
            map_def(
                words(1, (0, 0), 0o600, ANY, ANY),
                "",
                "",
                false,
                IGNORE_ON_USERDEBUG,
            ),
            map_def(
                words(1, (0, 0), 0o600, ANY, ANY),
                "",
                "",
                false,
                IGNORE_ON_AARCH64,
            ),
            map_def(
                words(1, (0, 1000), 0o640, ANY, ANY),
                "",
                "tethering",
                true,
                IGNORE_ON_USER,
            ),
        ]
        .concat();
        let progs = [
            prog_def((0, 1000), (KERNEL, 0), (0, 0), ""),
            prog_def((0, 1001), (0, KERNEL), (0, 0), ""),
            prog_def((0, 1002), (0, 0), (0, 0), ""),
            prog_def((0, 0), (0, 0), (0x30, 0), "fs_bpf_loader"),
            prog_def((0, 0), (0, 0), (0, 0x30), "fs_bpf_loader"),
        ]
        .concat();
        let code =
            |name: &'static str| Part(name, SHT_PROGBITS, 6, vec![0x95, 0, 0, 0, 0, 0, 0, 0]);
        let parts = [
            code("schedcls/egress4/clat$6_12"),
            code("schedcls/egress4/clat$4_9"),
            code("xdp/drop"),
            code("skfilter/new"),
            code("skfilter/old"),
            Part(".text", SHT_PROGBITS, 6, Vec::new()),
            Part("maps", SHT_PROGBITS, 2, maps),
            Part("progs", SHT_PROGBITS, 2, progs),
            Part(
                "size_of_bpf_map_def",
                SHT_PROGBITS,
                3,
                120u64.to_le_bytes().to_vec(),
            ),
            Part(
                "size_of_bpf_prog_def",
                SHT_PROGBITS,
                3,
                92u64.to_le_bytes().to_vec(),
            ),
            Part(
                "bpfloader_min_ver",
                SHT_PROGBITS,
                3,
                0x2bu32.to_le_bytes().to_vec(),
            ),
        ];
        let symbols = [
            ("clat_6_12", STT_FUNC, 1, 0),
            ("clat_4_9", STT_FUNC, 2, 0),
            ("drop_everything_now", STT_FUNC, 3, 0),
            ("helper", STT_FUNC, 6, 0),
            ("new", STT_FUNC, 4, 0),
            ("old", STT_FUNC, 5, 0),
            ("egress4_map", 1, 7, 0),
            ("config_map", 1, 7, 120),
            ("future_map", 1, 7, 240),
            ("new_kernel_map", 1, 7, 360),
            ("debug_map", 1, 7, 480),
            ("arm_map", 1, 7, 600),
            ("shared_map", 1, 7, 720),
            ("clat_6_12_def", 1, 8, 0),
            ("clat_4_9_def", 1, 8, 92),
            ("drop_everything_now_def", 1, 8, 184),
            ("new_def", 1, 8, 276),
            ("old_def", 1, 8, 368),
        ];
        elf(&parts, &symbols)
    }

    const POLICY_TEXT: &str = "(genfscon proc \"/net\" (u object_r proc_net ((s0) (s0))))\n\
        (genfscon bpf \"/net_shared\" (u object_r fs_bpf_net_shared ((s0) (s0))))\n\
        (genfscon bpf \"/tethering\" (u object_r fs_bpf_tethering ((s0) (s0))))\n\
        (genfscon bpf \"/loader/deep\" (u object_r fs_bpf_deep ((s0) (s0))))\n\
        (genfscon bpf \"/odd\" (u object_r))\n\
        (genfscon bpf \"/\" (u object_r fs_bpf ((s0) (s0))))\n";

    fn label(kind: &str) -> Option<String> {
        Some(format!("u:object_r:{kind}:s0"))
    }

    #[test]
    fn kernel_releases_are_versions_as_definitions_give_them() {
        assert_eq!(kernel_version(b"6.12.0"), 0x060c_0000);
        assert_eq!(kernel_version(b"5.10.198-android12"), 0x050a_00c6);
        assert_eq!(
            kernel_version(b"5.4.300"),
            0x0504_00ff,
            "a patch level past 255"
        );
        assert_eq!(kernel_version(b"4"), 0x0400_0000);
        assert_eq!(kernel_version(b""), 0);
        assert_eq!(kernel_version(lx::syscall::KERNEL_RELEASE), KERNEL);
    }

    #[test]
    fn labels_are_the_policys_for_bpf_and_the_longest_wins() {
        let labels = labels(POLICY_TEXT);
        assert_eq!(
            labels,
            [
                (
                    "/net_shared".to_owned(),
                    "u:object_r:fs_bpf_net_shared:s0".to_owned()
                ),
                (
                    "/tethering".to_owned(),
                    "u:object_r:fs_bpf_tethering:s0".to_owned()
                ),
                (
                    "/loader/deep".to_owned(),
                    "u:object_r:fs_bpf_deep:s0".to_owned()
                ),
                ("/".to_owned(), "u:object_r:fs_bpf:s0".to_owned()),
            ]
        );
        assert_eq!(
            label_of(&labels, "/net_shared/map_x"),
            label("fs_bpf_net_shared")
        );
        assert_eq!(label_of(&labels, "/net_shared"), label("fs_bpf_net_shared"));
        assert_eq!(label_of(&labels, "/net_sharedx/map"), label("fs_bpf"));
        assert_eq!(label_of(&labels, "/loader/deep/x"), label("fs_bpf_deep"));
        assert_eq!(label_of(&labels, "/loader/x"), label("fs_bpf"));
        assert_eq!(label_of(&labels, "/"), label("fs_bpf"));
        assert_eq!(label_of(&labels[..2], "/other"), None, "no rule for /");
    }

    #[test]
    fn a_definition_is_taken_within_its_ranges() {
        let range = Range {
            min_loader: 0x2b,
            max_loader: 0x2f,
            min_kernel: 0x0504_0000,
            max_kernel: KERNEL,
        };
        assert!(range.takes(0x2b, 0x0504_0000));
        assert!(range.takes(0x2e, KERNEL - 1));
        assert!(!range.takes(0x2a, 0x0504_0000));
        assert!(!range.takes(0x2f, 0x0504_0000));
        assert!(!range.takes(0x2b, 0x0503_ffff));
        assert!(!range.takes(0x2b, KERNEL));
    }

    #[test]
    fn maps_are_ignored_on_the_builds_and_architectures_they_name() {
        let def = |ignore| {
            MapDef::parse(
                b"m",
                &map_def(words(1, (0, 0), 0, ANY, ANY), "", "", false, ignore),
            )
            .unwrap()
        };
        assert!(!def(0).ignored("userdebug"));
        assert!(def(IGNORE_ON_ENG).ignored("eng"));
        assert!(!def(IGNORE_ON_ENG).ignored("user"));
        assert!(def(IGNORE_ON_USER).ignored("user"));
        assert!(!def(IGNORE_ON_USER).ignored("userdebug"));
        assert!(def(IGNORE_ON_USERDEBUG).ignored("userdebug"));
        assert!(!def(IGNORE_ON_USERDEBUG).ignored("eng"));
        assert!(def(IGNORE_ON_AARCH64).ignored("user"));
        // Arm32 and x86 are not this architecture.
        assert!(!def(1 << 3 | 1 << 5 | 1 << 6 | 1 << 7).ignored("other"));
        // A long name is cut to what a kernel keeps.
        let long = MapDef::parse(
            b"a_rather_long_map_name",
            &map_def(words(1, (0, 0), 0, ANY, ANY), "", "", false, 0),
        )
        .unwrap();
        assert_eq!(&long.spec.name[..16], b"a_rather_long_m\0");
        assert_eq!(long.name, "a_rather_long_map_name");
    }

    #[test]
    fn programs_are_named_and_typed_by_their_section() {
        let def = |section: &str| {
            ProgDef::parse(
                section.as_bytes(),
                b"f",
                &prog_def((0, 0), (0, 0), (0, 0), ""),
            )
            .unwrap()
        };
        let clat = def("schedcls/ingress6/clat_ether$4_14");
        assert_eq!(
            clat.pin_name("clatd"),
            "prog_clatd_schedcls_ingress6_clat_ether"
        );
        assert_eq!(clat.kind(), 3);
        assert_eq!(
            def("cgroupskb/egress/stats$5_10_25q2").pin_name("netd"),
            "prog_netd_cgroupskb_egress_stats"
        );
        for (section, kind) in [
            ("skfilter/x", 1),
            ("xdp/x", 6),
            ("cgroupskb/x", 8),
            ("cgroupsockrelease/x", 9),
            ("connect6/x", 18),
            ("setsockopt/x", 25),
            ("schedact/x", 4),
        ] {
            assert_eq!(def(section).kind(), kind, "{section}");
        }
        assert_eq!(def("mystery/x").kind(), 0);
        // Missing maxima are none at all.
        assert_eq!(def("x").range.max_loader, DEFAULT_MAX_LOADER);
        assert_eq!(def("x").range.max_kernel, u32::MAX);
    }

    #[test]
    fn objects_define_maps_and_programs() {
        let defined = defined(&clat_object()).unwrap();
        assert_eq!(defined.loaders, (0x2b, DEFAULT_MAX_LOADER));
        let names: Vec<&str> = defined.maps.iter().map(|m| m.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "egress4_map",
                "config_map",
                "future_map",
                "new_kernel_map",
                "debug_map",
                "arm_map",
                "shared_map"
            ]
        );
        let config = &defined.maps[1];
        assert_eq!(
            (
                config.spec.kind,
                config.spec.key_size,
                config.spec.value_size,
                config.spec.max_entries
            ),
            (2, 4, 8, 16)
        );
        assert_eq!((config.owner, config.mode), ((0, 3007), 0o460));
        assert_eq!(config.context, "fs_bpf_netd_readonly");
        assert!(defined.maps[6].shared);
        assert_eq!(defined.maps[6].subdir, "tethering");
        let sections: Vec<&str> = defined
            .programs
            .iter()
            .map(|p| p.section.as_str())
            .collect();
        assert_eq!(
            sections,
            [
                "schedcls/egress4/clat$6_12",
                "schedcls/egress4/clat$4_9",
                "xdp/drop",
                "skfilter/new",
                "skfilter/old"
            ]
        );
        assert_eq!(defined.programs[1].range.max_kernel, KERNEL);
        assert_eq!(defined.programs[0].function, "clat_6_12");
        // Not an object, or one cut short.
        assert!(defined_err(b"not elf"));
        let object = clat_object();
        assert!(defined_err(&object[..object.len() - 70]));
    }

    fn defined_err(data: &[u8]) -> bool {
        defined(data).is_err()
    }

    /// An Android root with the policy and the object at
    /// `net_shared/clatd.o`, and another no loader may take.
    fn root() -> Arc<Tmpfs> {
        let root = Tmpfs::new(0o755).unwrap();
        let objects = root.host().join(OBJECTS);
        std::fs::create_dir_all(objects.join("net_shared")).unwrap();
        std::fs::create_dir_all(objects.join("empty")).unwrap();
        std::fs::write(objects.join("net_shared/clatd.o"), clat_object()).unwrap();
        std::fs::write(objects.join("net_shared/notes.txt"), b"not an object").unwrap();
        let too_new = elf(
            &[Part(
                "bpfloader_min_ver",
                SHT_PROGBITS,
                3,
                0x30u32.to_le_bytes().to_vec(),
            )],
            &[],
        );
        std::fs::write(objects.join("net_shared/future.o"), too_new).unwrap();
        let policy = root.host().join(POLICY);
        std::fs::create_dir_all(policy.parent().unwrap()).unwrap();
        std::fs::write(policy, POLICY_TEXT).unwrap();
        root
    }

    /// A pin's path, owner, mode and label.
    type Summary<'a> = (&'a str, (u32, u32), u32, Option<String>);

    #[test]
    fn the_plan_pins_what_this_loader_takes_where_netbpfload_would() {
        let root = root();
        let (dirs, pins) = plan(root.host(), LOADER_VERSION, KERNEL, "userdebug").unwrap();
        assert_eq!(
            dirs,
            [
                (String::new(), label("fs_bpf")),
                ("net_shared".to_owned(), label("fs_bpf_net_shared")),
                ("tethering".to_owned(), label("fs_bpf_tethering")),
            ]
        );
        let summary: Vec<Summary<'_>> = pins
            .iter()
            .map(|p| (p.path.as_str(), p.owner, p.mode, p.label.clone()))
            .collect();
        assert_eq!(
            summary,
            [
                (
                    "net_shared/map_clatd_egress4_map",
                    (0, 1000),
                    0o660,
                    label("fs_bpf_net_shared")
                ),
                (
                    "net_shared/map_clatd_config_map",
                    (0, 3007),
                    0o460,
                    label("fs_bpf_netd_readonly")
                ),
                (
                    "tethering/map__shared_map",
                    (0, 1000),
                    0o640,
                    label("fs_bpf_tethering")
                ),
                // The first variant this kernel takes.
                (
                    "net_shared/prog_clatd_schedcls_egress4_clat",
                    (0, 1000),
                    0o440,
                    label("fs_bpf_net_shared")
                ),
                (
                    "net_shared/prog_clatd_xdp_drop",
                    (0, 1002),
                    0o440,
                    label("fs_bpf_net_shared")
                ),
                (
                    "net_shared/prog_clatd_skfilter_old",
                    (0, 0),
                    0o440,
                    label("fs_bpf_loader")
                ),
            ]
        );
        assert_eq!(
            pins[3].object,
            Pinned::Program(3, bpf::name(b"clat_6_12").unwrap())
        );
        // A long name, as much as a kernel keeps.
        assert_eq!(
            pins[4].object,
            Pinned::Program(6, bpf::name(b"drop_everything").unwrap())
        );
        let Pinned::Map(spec) = &pins[1].object else {
            panic!("a map")
        };
        assert_eq!((spec.kind, spec.max_entries), (2, 16));
        // On an older kernel, the older variant; on a user build, the
        // shared map is ignored but the userdebug one is not.
        let (_, old) = plan(root.host(), LOADER_VERSION, 0x0409_0000, "user").unwrap();
        let paths: Vec<&str> = old.iter().map(|p| p.path.as_str()).collect();
        assert!(paths.contains(&"net_shared/map_clatd_debug_map"));
        assert!(!paths.contains(&"tethering/map__shared_map"));
        assert!(!paths.contains(&"net_shared/map_clatd_new_kernel_map"));
        assert_eq!(
            old.iter()
                .find(|p| p.path.ends_with("_clat"))
                .unwrap()
                .owner,
            (0, 1001)
        );
        // A newer loader takes the newer program and map, and not the
        // object's whose range has it.
        let (_, newer) = plan(root.host(), 0x30, KERNEL, "userdebug").unwrap();
        let paths: Vec<&str> = newer.iter().map(|p| p.path.as_str()).collect();
        assert!(paths.contains(&"net_shared/map_clatd_future_map"));
        assert!(paths.contains(&"net_shared/prog_clatd_skfilter_new"));
        assert!(!paths.contains(&"net_shared/prog_clatd_skfilter_old"));
        // A root without objects or a policy pins nothing, in a bpffs of
        // the directories they would have named.
        let empty = Tmpfs::new(0o755).unwrap();
        let (dirs, pins) = plan(empty.host(), LOADER_VERSION, KERNEL, "user").unwrap();
        assert_eq!(dirs, [(String::new(), None)]);
        assert!(pins.is_empty());
    }

    /// An object of one map, `total_map`, and a program in each of
    /// `sections`.
    fn traced(sections: &[&'static str]) -> Vec<u8> {
        let map = map_def(words(1, (0, 1003), 0o640, ANY, ANY), "", "", false, 0);
        let mut parts = vec![Part("maps", SHT_PROGBITS, 2, map)];
        let def = prog_def((0, 1003), (0, 0), (0, 0), "");
        parts.push(Part("progs", SHT_PROGBITS, 2, def));
        let mut symbols = vec![("total_map", 1, 1, 0), ("run_def", 1, 2, 0)];
        for (section, index) in sections.iter().zip(3..) {
            parts.push(Part(
                section,
                SHT_PROGBITS,
                6,
                vec![0x95, 0, 0, 0, 0, 0, 0, 0],
            ));
            symbols.push(("run", STT_FUNC, index, 0));
        }
        elf(&parts, &symbols)
    }

    #[test]
    fn the_platforms_objects_are_pinned_after_netbpfloads() {
        let root = root();
        let write = |path: &str, data: Vec<u8>| {
            let path = root.host().join(path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, data).unwrap();
        };
        let system = "system/etc/bpf";
        write(
            &format!("{system}/gpuMem.o"),
            traced(&["tracepoint/gpu_mem/total"]),
        );
        // Its maps would say that no app has used the CPU.
        write(
            &format!("{system}/timeInState.bpf"),
            traced(&["tracepoint/sched/switch"]),
        );
        // One program of a type Linux does not have, or that is not
        // allowed where it is, leaves out all of the object.
        write(
            &format!("{system}/fuseMedia.o"),
            traced(&["skfilter/ok", "fuse/media"]),
        );
        write(&format!("{system}/net.o"), traced(&["schedcls/ingress"]));
        write(
            &format!("{system}/memevents/events.o"),
            traced(&["tracepoint/oom/mark_victim"]),
        );
        write(
            &format!("{system}/memevents/probe.o"),
            traced(&["kprobe/oom"]),
        );
        write("vendor/etc/bpf/filter.o", traced(&["skfilter/drop"]));
        write("vendor/etc/bpf/trace.o", traced(&["tracepoint/a/b"]));
        let (dirs, pins) = plan(root.host(), LOADER_VERSION, KERNEL, "userdebug").unwrap();
        let summary: Vec<Summary<'_>> = pins[6..]
            .iter()
            .map(|p| (p.path.as_str(), p.owner, p.mode, p.label.clone()))
            .collect();
        let map = |path| (path, (0, 1003), 0o640, label("fs_bpf"));
        let program = |path| (path, (0, 1003), 0o440, label("fs_bpf"));
        assert_eq!(
            summary,
            [
                map("map_gpuMem_total_map"),
                program("prog_gpuMem_tracepoint_gpu_mem_total"),
                map("memevents/map_events_total_map"),
                program("memevents/prog_events_tracepoint_oom_mark_victim"),
                map("vendor/map_filter_total_map"),
                program("vendor/prog_filter_skfilter_drop"),
            ]
        );
        // A pin in the root names no directory.
        let dirs: Vec<&str> = dirs.iter().map(|(dir, _)| dir.as_str()).collect();
        assert_eq!(dirs, ["", "memevents", "net_shared", "tethering", "vendor"]);
    }

    /// `host`'s guest label.
    fn label_on(host: &Path) -> Option<String> {
        use std::os::unix::ffi::OsStrExt as _;
        let path = std::ffi::CString::new(host.as_os_str().as_bytes()).unwrap();
        let name = c"user.budwood.attr.security.selinux";
        let mut buf = [0u8; 128];
        // SAFETY: the path and name are NUL-terminated, and `buf` is valid
        // for its length.
        let n = unsafe {
            libc::getxattr(
                path.as_ptr(),
                name.as_ptr(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                0,
                0,
            )
        };
        let n = usize::try_from(n).ok()?;
        Some(
            String::from_utf8_lossy(&buf[..n])
                .trim_end_matches('\0')
                .to_owned(),
        )
    }

    fn mode_of(host: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::symlink_metadata(host)
            .unwrap()
            .permissions()
            .mode()
            & 0o7777
    }

    #[test]
    fn the_bpffs_is_laid_out_and_pinned_as_planned() {
        let root = root();
        let (sys_fs, bpffs, ready) = bpffs(root.host(), "userdebug").unwrap();
        assert!(sys_fs.host().join("bpf").is_dir());
        assert!(!sys_fs.is_bpf());
        assert!(bpffs.is_bpf());
        let host = bpffs.host();
        assert_eq!(mode_of(host), 0o1777);
        assert_eq!(label_on(host), label("fs_bpf"));
        assert_eq!(mode_of(&host.join("net_shared")), 0o1777);
        assert_eq!(
            label_on(&host.join("net_shared")),
            label("fs_bpf_net_shared")
        );
        assert_eq!(ready.len(), 6);
        let kernel = Kernel::new();
        let owners = IdMap::current_user_as(0, 0);
        for pin in &ready {
            pin.pin(&kernel, owners).unwrap();
        }
        let map = host.join("net_shared/map_clatd_config_map");
        assert_eq!(mode_of(&map), 0o460);
        assert_eq!(label_on(&map), label("fs_bpf_netd_readonly"));
        let st = lx::fs::stat_path(&map, false, owners).unwrap();
        let word = |at: usize| u32::from_le_bytes(st[at..at + 4].try_into().unwrap());
        // `struct stat`'s st_uid and st_gid.
        assert_eq!((word(24), word(28)), (0, 3007));
        let program = host.join("net_shared/prog_clatd_xdp_drop");
        assert_eq!(mode_of(&program), 0o440);
        // Pinned once only.
        assert!(ready[0].pin(&kernel, owners).is_err());
    }

    #[test]
    fn a_map_no_kernel_would_make_is_an_error() {
        let bpffs = Tmpfs::bpf().unwrap();
        let mut spec = MapSpec {
            kind: 99,
            key_size: 4,
            value_size: 4,
            max_entries: 1,
            flags: 0,
            name: bpf::name(b"odd").unwrap(),
        };
        let pin = |spec: MapSpec| Pin {
            path: "odd".to_owned(),
            object: Pinned::Map(spec),
            owner: (0, 0),
            mode: 0o600,
            label: None,
        };
        let error = prepare(bpffs.host(), &[], vec![pin(spec.clone())]).unwrap_err();
        assert!(error.to_string().contains("map odd"), "{error}");
        spec.kind = 1;
        assert_eq!(
            prepare(bpffs.host(), &[], vec![pin(spec)]).unwrap().len(),
            1
        );
    }
}
