//! Loading a static ELF executable into an address space, as `execve` does.

use core::fmt;

use crate::elf::{Elf, ElfError, ElfType, PF_R, PF_W, PF_X, ProgramHeader};
use crate::errno::Errno;
use crate::layout::{
    ET_DYN_BASE, MMAP_MIN_ADDR, PAGE_SIZE, STACK_SIZE, STACK_TOP, USER_VA_END, align_down,
    align_up, to_usize,
};
use crate::mm::{AddressSpace, Placement};
use crate::stack::{self, StackContents, StackError, auxv};
use crate::vma::{Prot, VmaKind};

/// Process identity and CPU features reported in the auxiliary vector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuxInfo {
    /// Real and effective user ID.
    pub uid: u32,
    /// Real and effective group ID.
    pub gid: u32,
    /// `AT_HWCAP`.
    pub hwcap: u64,
}

/// What to run: the image and its `execve` arguments.
#[derive(Debug)]
pub struct Exec<'a> {
    /// The executable file's contents.
    pub image: &'a [u8],
    /// The path, for `AT_EXECFN`.
    pub path: &'a [u8],
    /// `argv`.
    pub args: &'a [Vec<u8>],
    /// `envp`.
    pub env: &'a [Vec<u8>],
    /// Auxiliary vector information.
    pub aux: AuxInfo,
    /// The bytes `AT_RANDOM` points to.
    pub random: [u8; 16],
}

/// A loaded program, ready to start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Loaded {
    /// The entry point.
    pub entry: u64,
    /// The initial stack pointer.
    pub stack_pointer: u64,
    /// The offset added to every link-time address (0 for `ET_EXEC`).
    pub load_bias: u64,
}

/// Why a program could not be loaded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoadError {
    /// The file is not a valid executable.
    Elf(ElfError),
    /// The executable needs a dynamic linker, which is not supported yet.
    Dynamic {
        /// The `PT_INTERP` path.
        interpreter: String,
    },
    /// The executable's layout cannot be placed in the address space.
    Layout(&'static str),
    /// The address space refused a mapping.
    Memory(Errno),
    /// The arguments or environment cannot be placed on the stack.
    Stack(StackError),
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Elf(e) => e.fmt(f),
            Self::Dynamic { interpreter } => {
                write!(
                    f,
                    "dynamically linked executables are not supported yet (interpreter {interpreter})"
                )
            }
            Self::Layout(why) => write!(f, "cannot place executable: {why}"),
            Self::Memory(errno) => write!(f, "cannot map executable: {errno:?}"),
            Self::Stack(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for LoadError {}

impl From<ElfError> for LoadError {
    fn from(e: ElfError) -> Self {
        Self::Elf(e)
    }
}

fn segment_prot(flags: u32) -> Prot {
    Prot {
        read: flags & PF_R != 0,
        write: flags & PF_W != 0,
        exec: flags & PF_X != 0,
    }
}

/// A page-aligned range to map with one protection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Region {
    start: u64,
    end: u64,
    prot: Prot,
}

/// Computes the page-aligned regions covering `segments` (already
/// relocated). A page shared by two segments gets the union of their
/// protections, as the kernel's sequential `mmap` calls effectively give.
fn plan_regions(segments: &[Region]) -> Vec<Region> {
    let mut bounds: Vec<u64> = segments.iter().flat_map(|s| [s.start, s.end]).collect();
    bounds.sort_unstable();
    bounds.dedup();
    let mut regions: Vec<Region> = Vec::new();
    for pair in bounds.windows(2) {
        let (start, end) = (pair[0], pair[1]);
        let covering = segments.iter().filter(|s| s.start < end && start < s.end);
        let Some(prot) = covering.map(|s| s.prot).reduce(Prot::union) else {
            continue;
        };
        match regions.last_mut() {
            Some(last) if last.end == start && last.prot == prot => last.end = end,
            _ => regions.push(Region { start, end, prot }),
        }
    }
    regions
}

/// The relocated, page-aligned extent of a `PT_LOAD` segment.
fn segment_region(ph: &ProgramHeader, bias: u64) -> Result<Region, LoadError> {
    let start = ph
        .vaddr
        .checked_add(bias)
        .ok_or(LoadError::Layout("segment address overflows"))?;
    let end = start
        .checked_add(ph.memsz)
        .and_then(|end| align_up(end, PAGE_SIZE))
        .filter(|&end| end <= USER_VA_END)
        .ok_or(LoadError::Layout(
            "segment extends past the user address space",
        ))?;
    let start = align_down(start, PAGE_SIZE);
    if start < MMAP_MIN_ADDR {
        return Err(LoadError::Layout(
            "segment below the minimum mappable address",
        ));
    }
    Ok(Region {
        start,
        end,
        prot: segment_prot(ph.flags),
    })
}

/// Chooses where a position-independent executable goes.
fn load_bias(elf: &Elf) -> Result<u64, LoadError> {
    if elf.kind == ElfType::Executable {
        return Ok(0);
    }
    let align = elf.loads().map(|ph| ph.align).fold(PAGE_SIZE, u64::max);
    let lowest = elf
        .loads()
        .map(|ph| align_down(ph.vaddr, PAGE_SIZE))
        .min()
        .expect("validated: has PT_LOAD");
    align_up(ET_DYN_BASE, align)
        .and_then(|base| base.checked_sub(lowest))
        .ok_or(LoadError::Layout(
            "position-independent executable cannot be placed",
        ))
}

/// Address of the program headers in memory, as Linux computes `AT_PHDR`:
/// from the `PT_LOAD` segment whose file range contains them, or 0.
fn phdr_address(elf: &Elf, bias: u64) -> u64 {
    elf.loads()
        .find(|ph| ph.offset <= elf.phoff && elf.phoff < ph.offset + ph.filesz)
        .map_or(0, |ph| ph.vaddr + (elf.phoff - ph.offset) + bias)
}

/// Loads `exec` into `mm`, which must be empty apart from reserved regions.
pub fn load(mm: &mut AddressSpace, exec: &Exec<'_>) -> Result<Loaded, LoadError> {
    let elf = Elf::parse(exec.image)?;
    if let Some(interpreter) = elf.interpreter.clone() {
        return Err(LoadError::Dynamic { interpreter });
    }
    let bias = load_bias(&elf)?;
    let segments = elf
        .loads()
        .map(|ph| segment_region(ph, bias))
        .collect::<Result<Vec<_>, _>>()?;
    let entry = elf
        .entry
        .checked_add(bias)
        .ok_or(LoadError::Layout("entry point overflows"))?;
    if !elf.loads().any(|ph| {
        ph.flags & PF_X != 0 && ph.vaddr + bias <= entry && entry < ph.vaddr + bias + ph.memsz
    }) {
        return Err(LoadError::Layout(
            "entry point is outside every executable segment",
        ));
    }

    for region in plan_regions(&segments) {
        mm.map_anonymous(
            Placement::FixedNoReplace(region.start),
            region.end - region.start,
            region.prot,
            VmaKind::Image,
        )
        .map_err(LoadError::Memory)?;
    }
    for ph in elf.loads().filter(|ph| ph.filesz > 0) {
        // Bounds were validated by the parser.
        let data = &exec.image[to_usize(ph.offset)..to_usize(ph.offset + ph.filesz)];
        mm.write_loader(ph.vaddr + bias, data)
            .map_err(LoadError::Memory)?;
    }
    let image_end = segments
        .iter()
        .map(|s| s.end)
        .max()
        .expect("validated: has PT_LOAD");
    mm.init_brk(image_end);

    let stack_base = STACK_TOP - STACK_SIZE;
    mm.map_anonymous(
        Placement::FixedNoReplace(stack_base),
        STACK_SIZE,
        Prot::RW,
        VmaKind::Stack,
    )
    .map_err(LoadError::Memory)?;
    let aux = [
        (auxv::AT_PHDR, phdr_address(&elf, bias)),
        (auxv::AT_PHENT, 56),
        (auxv::AT_PHNUM, elf.program_headers.len() as u64),
        (auxv::AT_PAGESZ, PAGE_SIZE),
        (auxv::AT_BASE, 0),
        (auxv::AT_FLAGS, 0),
        (auxv::AT_ENTRY, entry),
        (auxv::AT_UID, exec.aux.uid.into()),
        (auxv::AT_EUID, exec.aux.uid.into()),
        (auxv::AT_GID, exec.aux.gid.into()),
        (auxv::AT_EGID, exec.aux.gid.into()),
        (auxv::AT_HWCAP, exec.aux.hwcap),
        (auxv::AT_HWCAP2, 0),
        (auxv::AT_CLKTCK, 100),
        (auxv::AT_SECURE, 0),
    ];
    let contents = StackContents {
        args: exec.args,
        env: exec.env,
        execfn: exec.path,
        auxv: &aux,
        random: exec.random,
    };
    let initial = stack::build(STACK_TOP, &contents).map_err(LoadError::Stack)?;
    mm.write_loader(initial.sp, &initial.bytes)
        .map_err(LoadError::Memory)?;

    Ok(Loaded {
        entry,
        stack_pointer: initial.sp,
        load_bias: bias,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elf::testing::{Segment, build};
    use crate::elf::{PT_INTERP, PT_LOAD};
    use crate::layout::RAM_IPA_BASE;
    use crate::mem::GuestRam;
    use crate::vma::Vma;

    const AUX: AuxInfo = AuxInfo {
        uid: 501,
        gid: 20,
        hwcap: 0b11,
    };

    fn space() -> AddressSpace {
        AddressSpace::new(GuestRam::new(RAM_IPA_BASE, 1024 * PAGE_SIZE).unwrap()).unwrap()
    }

    fn exec<'a>(image: &'a [u8], args: &'a [Vec<u8>]) -> Exec<'a> {
        Exec {
            image,
            path: b"/test",
            args,
            env: &[],
            aux: AUX,
            random: [7; 16],
        }
    }

    fn region(start: u64, end: u64, prot: Prot) -> Region {
        Region { start, end, prot }
    }

    #[test]
    fn regions_merge_shared_pages() {
        // Text ends and data begins inside page 0x2000.
        let planned = plan_regions(&[
            region(0x1000, 0x3000, Prot::RX),
            region(0x2000, 0x5000, Prot::RW),
        ]);
        assert_eq!(
            planned,
            vec![
                region(0x1000, 0x2000, Prot::RX),
                region(
                    0x2000,
                    0x3000,
                    Prot {
                        read: true,
                        write: true,
                        exec: true
                    }
                ),
                region(0x3000, 0x5000, Prot::RW),
            ]
        );
    }

    #[test]
    fn regions_keep_gaps_and_coalesce_equal_neighbours() {
        let planned = plan_regions(&[
            region(0x1000, 0x2000, Prot::R),
            region(0x2000, 0x3000, Prot::R),
            region(0x8000, 0x9000, Prot::RW),
        ]);
        assert_eq!(
            planned,
            vec![
                region(0x1000, 0x3000, Prot::R),
                region(0x8000, 0x9000, Prot::RW)
            ]
        );
    }

    #[test]
    fn loads_segments_bss_and_stack() {
        let code = [0xaa; 64];
        let data = *b"initialised";
        let image = build(
            2,
            0x40_0000,
            &[
                Segment {
                    kind: PT_LOAD,
                    flags: PF_R | PF_X,
                    vaddr: 0x40_0000,
                    data: &code,
                    memsz: 64,
                },
                Segment {
                    kind: PT_LOAD,
                    flags: PF_R | PF_W,
                    vaddr: 0x41_0000,
                    data: &data,
                    memsz: 0x2000,
                },
            ],
        );
        let mut mm = space();
        let args = vec![b"/test".to_vec(), b"arg".to_vec()];
        let loaded = load(&mut mm, &exec(&image, &args)).unwrap();
        assert_eq!(loaded.entry, 0x40_0000);
        assert_eq!(loaded.load_bias, 0);

        let mut back = [0; 64];
        mm.read_user(0x40_0000, &mut back).unwrap();
        assert_eq!(back, code);
        let mut back = [0xff; 16];
        mm.read_user(0x41_0000, &mut back).unwrap();
        assert_eq!(&back[..11], &data);
        assert_eq!(&back[11..], &[0; 5], "the rest of the page is zero");
        let mut bss = [0xff; 8];
        mm.read_user(0x41_1ff8, &mut bss).unwrap();
        assert_eq!(bss, [0; 8], "bss is zero");
        assert_eq!(
            mm.write_user(0x40_0000, b"x"),
            Err(Errno::EFAULT),
            "text is read-only"
        );

        let vmas: Vec<Vma> = mm.vmas().copied().collect();
        assert_eq!(vmas.len(), 3);
        assert_eq!(vmas[2].kind, VmaKind::Stack);
        assert_eq!(vmas[2].end, STACK_TOP);

        let mut argc = [0; 8];
        mm.read_user(loaded.stack_pointer, &mut argc).unwrap();
        assert_eq!(u64::from_le_bytes(argc), 2);
        assert_eq!(mm.brk(0), 0x41_2000, "brk starts after the image");
    }

    #[test]
    fn pie_is_relocated() {
        let code = [0; 16];
        let image = build(
            3,
            0x100,
            &[Segment {
                kind: PT_LOAD,
                flags: PF_R | PF_X,
                vaddr: 0,
                data: &code,
                memsz: 0x1000,
            }],
        );
        let mut mm = space();
        let loaded = load(&mut mm, &exec(&image, &[])).unwrap();
        assert_eq!(loaded.load_bias, ET_DYN_BASE);
        assert_eq!(loaded.entry, ET_DYN_BASE + 0x100);
    }

    #[test]
    fn reports_phdr_address() {
        let code = [0; 16];
        let image = build(
            2,
            0x40_0000,
            &[Segment {
                kind: PT_LOAD,
                flags: PF_R | PF_X,
                vaddr: 0x40_0000,
                data: &code,
                memsz: 16,
            }],
        );
        let elf = Elf::parse(&image).unwrap();
        // The test builder places the segment's data at file offset 0x1000,
        // so the headers at offset 64 are not inside any segment.
        assert_eq!(phdr_address(&elf, 0), 0);
        let covering = Elf {
            program_headers: vec![ProgramHeader {
                offset: 0,
                filesz: 0x1000,
                ..elf.program_headers[0]
            }],
            ..elf
        };
        assert_eq!(phdr_address(&covering, 0), 0x40_0000 + 64);
    }

    #[test]
    fn rejects_dynamic_executables() {
        let code = [0; 16];
        let image = build(
            3,
            0,
            &[
                Segment {
                    kind: PT_LOAD,
                    flags: PF_R | PF_X,
                    vaddr: 0,
                    data: &code,
                    memsz: 16,
                },
                Segment {
                    kind: PT_INTERP,
                    flags: PF_R,
                    vaddr: 0x1000,
                    data: b"/system/bin/linker64\0",
                    memsz: 21,
                },
            ],
        );
        let err = load(&mut space(), &exec(&image, &[])).unwrap_err();
        assert_eq!(
            err,
            LoadError::Dynamic {
                interpreter: "/system/bin/linker64".into()
            }
        );
        assert!(err.to_string().contains("linker64"));
    }

    #[test]
    fn rejects_bad_layouts() {
        let code = [0; 16];
        let low = build(
            2,
            0x1000,
            &[Segment {
                kind: PT_LOAD,
                flags: PF_R | PF_X,
                vaddr: 0x1000,
                data: &code,
                memsz: 16,
            }],
        );
        assert_eq!(
            load(&mut space(), &exec(&low, &[])),
            Err(LoadError::Layout(
                "segment below the minimum mappable address"
            ))
        );
        let outside = build(
            2,
            0x50_0000,
            &[Segment {
                kind: PT_LOAD,
                flags: PF_R | PF_X,
                vaddr: 0x40_0000,
                data: &code,
                memsz: 16,
            }],
        );
        assert_eq!(
            load(&mut space(), &exec(&outside, &[])),
            Err(LoadError::Layout(
                "entry point is outside every executable segment"
            ))
        );
        let data_only = build(
            2,
            0x40_0000,
            &[Segment {
                kind: PT_LOAD,
                flags: PF_R | PF_W,
                vaddr: 0x40_0000,
                data: &code,
                memsz: 16,
            }],
        );
        assert!(matches!(
            load(&mut space(), &exec(&data_only, &[])),
            Err(LoadError::Layout(_))
        ));
    }
}
