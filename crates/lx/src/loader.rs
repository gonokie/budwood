//! Loading an ELF executable, and its interpreter if it names one, into an
//! address space, as `execve` does.

use core::fmt;

use crate::arch::insn;
use crate::cpu::Cpu;
use crate::elf::{Elf, ElfError, ElfType, PF_R, PF_W, PF_X, ProgramHeader};
use crate::errno::Errno;
use crate::layout::{
    ET_DYN_BASE, MMAP_MIN_ADDR, PAGE_SIZE, STACK_SIZE, STACK_TOP, USER_VA_END, align_down,
    align_up, to_usize,
};
use crate::mm::{AddressSpace, Placement};
use crate::platform;
use crate::stack::{self, StackContents, StackError, auxv};
use crate::vdso;
use crate::vma::{Prot, VmaKind};

/// Process identity and CPU features reported in the auxiliary vector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuxInfo {
    /// Real user ID.
    pub uid: u32,
    /// Effective user ID.
    pub euid: u32,
    /// Real group ID.
    pub gid: u32,
    /// Effective group ID.
    pub egid: u32,
    /// What the CPU can do.
    pub cpu: Cpu,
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
    /// Where execution starts: the interpreter's entry point if there is
    /// one, else the program's.
    pub entry: u64,
    /// The initial stack pointer.
    pub stack_pointer: u64,
    /// Where the arguments' strings start and end.
    pub args: (u64, u64),
    /// The offset added to every link-time address of the program (0 for
    /// `ET_EXEC`).
    pub load_bias: u64,
    /// Where the interpreter was loaded (`AT_BASE`), if there is one.
    pub interpreter_base: Option<u64>,
    /// The `rt_sigreturn` trampoline signal handlers return to.
    pub sigreturn_trampoline: u64,
}

/// The code of the page holding the `rt_sigreturn` trampoline, which starts
/// after the `nop`. It is what Linux's vDSO has (`__kernel_rt_sigreturn`):
/// unwinders such as libunwindstack recognise a signal frame by these two
/// instructions at the return address, and the `nop` keeps the address
/// before it inside the routine for unwinders that look one instruction
/// back.
const SIGPAGE: [u32; 3] = [insn::NOP, insn::MOV_X8_RT_SIGRETURN, insn::SVC_0];
const SIGRETURN_OFFSET: u64 = 4;

/// Reads the interpreter a program names in `PT_INTERP`.
pub type ReadInterpreter<'a> = dyn FnMut(&str) -> Result<Vec<u8>, Errno> + 'a;

/// Why a program could not be loaded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoadError {
    /// The file is not a valid executable.
    Elf(ElfError),
    /// The file could not be read.
    Read(Errno),
    /// The interpreter could not be loaded.
    Interpreter {
        /// The `PT_INTERP` path.
        path: String,
        /// Why.
        error: Box<LoadError>,
    },
    /// The executable's layout cannot be placed in the address space.
    Layout(&'static str),
    /// The address space refused a mapping.
    Memory(Errno),
    /// The arguments or environment cannot be placed on the stack.
    Stack(StackError),
}

impl LoadError {
    /// Maps a load failure to the Linux errno `execve` returns.
    pub fn to_errno(&self) -> Errno {
        match self {
            Self::Read(errno) | Self::Memory(errno) => *errno,
            Self::Elf(_) | Self::Layout(_) => Errno::ENOEXEC,
            Self::Interpreter { error, .. } => error.to_errno(),
            Self::Stack(_) => Errno::E2BIG,
        }
    }
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Elf(e) => e.fmt(f),
            Self::Read(errno) => write!(f, "cannot read: {errno:?}"),
            Self::Interpreter { path, error } => write!(f, "interpreter {path}: {error}"),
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

/// An ELF image mapped into an address space.
#[derive(Debug, Clone, Copy)]
struct MappedImage {
    entry: u64,
    end: u64,
    phdr: u64,
    bias: u64,
}

/// Maps `elf` (whose file is `image`) at `bias` and copies in its contents.
fn map_image(
    mm: &mut AddressSpace,
    elf: &Elf,
    image: &[u8],
    bias: u64,
) -> Result<MappedImage, LoadError> {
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
        let data = &image[to_usize(ph.offset)..to_usize(ph.offset + ph.filesz)];
        mm.write_loader(ph.vaddr + bias, data)
            .map_err(LoadError::Memory)?;
    }
    let end = segments
        .iter()
        .map(|s| s.end)
        .max()
        .expect("validated: has PT_LOAD");
    Ok(MappedImage {
        entry,
        end,
        phdr: phdr_address(elf, bias),
        bias,
    })
}

/// Chooses where the interpreter goes: like any other mapping, top-down
/// below the stack, aligned to its largest segment alignment.
fn interpreter_bias(mm: &AddressSpace, elf: &Elf) -> Result<u64, LoadError> {
    if elf.kind == ElfType::Executable {
        return Ok(0);
    }
    let align = elf.loads().map(|ph| ph.align).fold(PAGE_SIZE, u64::max);
    let lowest = elf
        .loads()
        .map(|ph| align_down(ph.vaddr, PAGE_SIZE))
        .min()
        .expect("validated: has PT_LOAD");
    let highest = elf
        .loads()
        .map(|ph| ph.vaddr.saturating_add(ph.memsz))
        .max()
        .and_then(|end| align_up(end, PAGE_SIZE))
        .ok_or(LoadError::Layout("interpreter is too large"))?;
    let start = mm
        .find_free(highest - lowest, align)
        .ok_or(LoadError::Layout("no room for the interpreter"))?;
    start
        .checked_sub(lowest)
        .ok_or(LoadError::Layout("interpreter cannot be placed"))
}

/// Loads `exec` into `mm`, which must be empty apart from reserved regions.
/// If the program names an interpreter, `read_interpreter` supplies it.
pub fn load(
    mm: &mut AddressSpace,
    exec: &Exec<'_>,
    read_interpreter: &mut ReadInterpreter<'_>,
) -> Result<Loaded, LoadError> {
    let elf = Elf::parse(exec.image)?;
    let program = map_image(mm, &elf, exec.image, load_bias(&elf)?)?;
    mm.init_brk(program.end);

    let interpreter = match &elf.interpreter {
        None => None,
        Some(path) => {
            let wrap = |error| LoadError::Interpreter {
                path: path.clone(),
                error: Box::new(error),
            };
            let image = read_interpreter(path).map_err(|e| wrap(LoadError::Read(e)))?;
            let interp = Elf::parse(&image).map_err(|e| wrap(e.into()))?;
            if interp.interpreter.is_some() {
                return Err(wrap(LoadError::Layout("it names an interpreter itself")));
            }
            let bias = interpreter_bias(mm, &interp).map_err(wrap)?;
            Some(map_image(mm, &interp, &image, bias).map_err(wrap)?)
        }
    };

    let stack_base = STACK_TOP - STACK_SIZE;
    mm.map_anonymous(
        Placement::FixedNoReplace(stack_base),
        STACK_SIZE,
        Prot::RW,
        VmaKind::Stack,
    )
    .map_err(LoadError::Memory)?;
    let sigpage = mm
        .map_anonymous(Placement::Hint(0), PAGE_SIZE, Prot::RX, VmaKind::SigPage)
        .map_err(LoadError::Memory)?;
    let code: Vec<u8> = SIGPAGE.iter().flat_map(|word| word.to_le_bytes()).collect();
    mm.write_loader(sigpage, &code).map_err(LoadError::Memory)?;

    let [hwcap, hwcap2] = exec.aux.cpu.words();
    let mut aux = vec![
        (auxv::AT_PHDR, program.phdr),
        (auxv::AT_PHENT, 56),
        (auxv::AT_PHNUM, elf.program_headers.len() as u64),
        (auxv::AT_PAGESZ, PAGE_SIZE),
        (auxv::AT_BASE, interpreter.map_or(0, |i| i.bias)),
        (auxv::AT_FLAGS, 0),
        (auxv::AT_ENTRY, program.entry),
        (auxv::AT_UID, exec.aux.uid.into()),
        (auxv::AT_EUID, exec.aux.euid.into()),
        (auxv::AT_GID, exec.aux.gid.into()),
        (auxv::AT_EGID, exec.aux.egid.into()),
        (auxv::AT_HWCAP, hwcap),
        (auxv::AT_HWCAP2, hwcap2),
        (auxv::AT_CLKTCK, 100),
        (auxv::AT_SECURE, 0),
    ];
    if let Some(ratio) = platform::counter_ratio() {
        let vdso = mm
            .map_anonymous(Placement::Hint(0), PAGE_SIZE, Prot::RX, VmaKind::Vdso)
            .map_err(LoadError::Memory)?;
        mm.write_loader(vdso, &vdso::image(ratio))
            .map_err(LoadError::Memory)?;
        aux.push((auxv::AT_SYSINFO_EHDR, vdso));
    }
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
        entry: interpreter.map_or(program.entry, |i| i.entry),
        stack_pointer: initial.sp,
        args: (initial.args.start, initial.args.end),
        load_bias: program.bias,
        interpreter_base: interpreter.map(|i| i.bias),
        sigreturn_trampoline: sigpage + SIGRETURN_OFFSET,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elf::testing::{Segment, build};
    use crate::elf::{PT_INTERP, PT_LOAD};
    use crate::layout::{MMAP_TOP, RAM_IPA_BASE};
    use crate::mem::GuestRam;
    use crate::vma::Vma;

    const AUX: AuxInfo = AuxInfo {
        uid: 501,
        euid: 502,
        gid: 20,
        egid: 21,
        cpu: Cpu::LEAST,
    };

    fn space() -> AddressSpace {
        AddressSpace::new(std::sync::Arc::new(
            GuestRam::new(RAM_IPA_BASE, 1024 * PAGE_SIZE).unwrap(),
        ))
        .unwrap()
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

    fn no_interpreter(_: &str) -> Result<Vec<u8>, Errno> {
        Err(Errno::ENOENT)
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
        let loaded = load(&mut mm, &exec(&image, &args), &mut no_interpreter).unwrap();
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

        let vmas: Vec<Vma> = mm.vmas().cloned().collect();
        assert_eq!(vmas.len(), 5);
        assert_eq!(vmas[2].kind, VmaKind::Vdso);
        assert_eq!(vmas[3].kind, VmaKind::SigPage);
        assert_eq!(vmas[4].kind, VmaKind::Stack);
        assert_eq!(vmas[4].end, STACK_TOP);
        // The trampoline: `mov x8, #139; svc #0`, read-only and executable.
        let mut trampoline = [0; 8];
        mm.read_user(loaded.sigreturn_trampoline, &mut trampoline)
            .unwrap();
        assert_eq!(u64::from_le_bytes(trampoline), 0xd400_0001_d280_1168);
        assert!(vmas[3].prot == Prot::RX);
        // The vDSO, where the auxiliary vector says.
        assert!(vmas[2].prot == Prot::RX);
        let mut magic = [0; 4];
        mm.read_user(vmas[2].start, &mut magic).unwrap();
        assert_eq!(&magic, b"\x7fELF");
        let pairs = auxv(&mut mm, loaded.stack_pointer);
        assert_eq!(aux_value(&pairs, auxv::AT_SYSINFO_EHDR), vmas[2].start);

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
        let loaded = load(&mut mm, &exec(&image, &[]), &mut no_interpreter).unwrap();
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

    /// A position-independent image with one executable segment of `code`
    /// at `vaddr` 0, and a `PT_INTERP` naming `interpreter` if given.
    fn pie(entry: u64, interpreter: Option<&[u8]>) -> Vec<u8> {
        let code = [0u8; 64];
        let mut segments = vec![Segment {
            kind: PT_LOAD,
            flags: PF_R | PF_X,
            vaddr: 0,
            data: &code,
            memsz: 64,
        }];
        if let Some(path) = interpreter {
            segments.push(Segment {
                kind: PT_INTERP,
                flags: PF_R,
                vaddr: 0x1000,
                data: path,
                memsz: path.len() as u64,
            });
        }
        build(3, entry, &segments)
    }

    /// The auxiliary vector on the initial stack at `sp`.
    fn auxv(mm: &mut AddressSpace, sp: u64) -> Vec<(u64, u64)> {
        let word = |mm: &mut AddressSpace, at: u64| {
            let mut b = [0u8; 8];
            mm.read_user(at, &mut b).unwrap();
            u64::from_le_bytes(b)
        };
        let argc = word(mm, sp);
        let mut at = sp + 8 * (argc + 2); // argc, argv..., NULL
        while word(mm, at) != 0 {
            at += 8; // envp
        }
        at += 8;
        let mut pairs = Vec::new();
        loop {
            let (key, value) = (word(mm, at), word(mm, at + 8));
            if key == auxv::AT_NULL {
                return pairs;
            }
            pairs.push((key, value));
            at += 16;
        }
    }

    fn aux_value(pairs: &[(u64, u64)], key: u64) -> u64 {
        pairs.iter().find(|(k, _)| *k == key).unwrap().1
    }

    #[test]
    fn loads_the_interpreter() {
        let program = pie(0x10, Some(b"/lib/ld.so\0"));
        let interpreter = pie(0x20, None);
        let mut requested = Vec::new();
        let mut read = |path: &str| {
            requested.push(path.to_owned());
            Ok(interpreter.clone())
        };
        let mut mm = space();
        let loaded = load(&mut mm, &exec(&program, &[]), &mut read).unwrap();
        assert_eq!(requested, ["/lib/ld.so"]);

        let base = loaded.interpreter_base.unwrap();
        assert_eq!(base % PAGE_SIZE, 0);
        assert!(
            base < MMAP_TOP && base > loaded.load_bias,
            "placed top-down below the stack"
        );
        assert_eq!(loaded.entry, base + 0x20, "starts in the interpreter");
        assert_eq!(loaded.load_bias, ET_DYN_BASE);

        let pairs = auxv(&mut mm, loaded.stack_pointer);
        assert_eq!(aux_value(&pairs, auxv::AT_BASE), base);
        assert_eq!(
            aux_value(&pairs, auxv::AT_ENTRY),
            ET_DYN_BASE + 0x10,
            "the program's entry"
        );
        assert_eq!(
            aux_value(&pairs, auxv::AT_PHNUM),
            2,
            "the program's headers, not the interpreter's"
        );
        assert!(
            mm.vmas()
                .any(|v| v.start == base && v.kind == VmaKind::Image),
            "the interpreter's first page is at AT_BASE"
        );

        // The heap follows the program, not the interpreter.
        assert_eq!(mm.brk(0), ET_DYN_BASE + PAGE_SIZE);
    }

    #[test]
    fn static_programs_have_no_interpreter() {
        let mut mm = space();
        let loaded = load(&mut mm, &exec(&pie(0x10, None), &[]), &mut no_interpreter).unwrap();
        assert_eq!(loaded.interpreter_base, None);
        assert_eq!(loaded.entry, ET_DYN_BASE + 0x10);
        let pairs = auxv(&mut mm, loaded.stack_pointer);
        assert_eq!(aux_value(&pairs, auxv::AT_BASE), 0);
    }

    #[test]
    fn interpreter_errors() {
        let program = pie(0x10, Some(b"/lib/ld.so\0"));
        let interpreter_error =
            |read: &mut ReadInterpreter<'_>| match load(&mut space(), &exec(&program, &[]), read)
                .unwrap_err()
            {
                LoadError::Interpreter { path, error } => {
                    assert_eq!(path, "/lib/ld.so");
                    *error
                }
                other => panic!("unexpected {other:?}"),
            };
        assert_eq!(
            interpreter_error(&mut no_interpreter),
            LoadError::Read(Errno::ENOENT)
        );
        assert!(matches!(
            interpreter_error(&mut |_: &str| Ok(b"#!/bin/sh".to_vec())),
            LoadError::Elf(_)
        ));
        let nested = pie(0x10, Some(b"/lib/other.so\0"));
        assert_eq!(
            interpreter_error(&mut |_: &str| Ok(nested.clone())),
            LoadError::Layout("it names an interpreter itself")
        );
        let high_vaddr = 0x1_0000_0000_0000;
        let unplaceable = build(
            3,
            high_vaddr,
            &[Segment {
                kind: PT_LOAD,
                flags: PF_R | PF_X,
                vaddr: high_vaddr,
                data: &[0; 16],
                memsz: 16,
            }],
        );
        assert_eq!(
            interpreter_error(&mut |_: &str| Ok(unplaceable.clone())),
            LoadError::Layout("interpreter cannot be placed")
        );
        let err = load(&mut space(), &exec(&program, &[]), &mut no_interpreter).unwrap_err();
        assert_eq!(
            err.to_string(),
            "interpreter /lib/ld.so: cannot read: ENOENT"
        );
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
            load(&mut space(), &exec(&low, &[]), &mut no_interpreter),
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
            load(&mut space(), &exec(&outside, &[]), &mut no_interpreter),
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
            load(&mut space(), &exec(&data_only, &[]), &mut no_interpreter),
            Err(LoadError::Layout(_))
        ));
    }
}
