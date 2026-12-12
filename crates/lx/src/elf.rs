//! ELF64 parsing for AArch64 executables.
//!
//! Every field read from the file is treated as hostile: offsets and sizes
//! are bounds-checked and all address arithmetic is checked for overflow
//! here, so later stages can rely on the [`Elf`] they receive.

use core::fmt;

const EI_NIDENT: usize = 16;
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const EV_CURRENT: u8 = 1;
const EM_AARCH64: u16 = 183;
const EHDR_SIZE: usize = 64;
const PHDR_SIZE: usize = 56;
/// Upper bound on program headers. Linux rejects tables over 64 KiB (1170
/// entries); real binaries have about a dozen.
const MAX_PHNUM: u16 = 1024;

/// `PT_LOAD`.
pub const PT_LOAD: u32 = 1;
/// `PT_INTERP`.
pub const PT_INTERP: u32 = 3;
/// `PT_PHDR`.
pub const PT_PHDR: u32 = 6;

/// Segment flag: executable.
pub const PF_X: u32 = 1;
/// Segment flag: writable.
pub const PF_W: u32 = 2;
/// Segment flag: readable.
pub const PF_R: u32 = 4;

/// The kind of ELF file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElfType {
    /// `ET_EXEC`: loaded at its link addresses.
    Executable,
    /// `ET_DYN`: position independent, loaded at a chosen base.
    Dynamic,
}

/// A program header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProgramHeader {
    /// `p_type`.
    pub kind: u32,
    /// `p_flags`.
    pub flags: u32,
    /// `p_offset`.
    pub offset: u64,
    /// `p_vaddr`.
    pub vaddr: u64,
    /// `p_filesz`.
    pub filesz: u64,
    /// `p_memsz`.
    pub memsz: u64,
    /// `p_align`.
    pub align: u64,
}

/// A validated AArch64 ELF64 executable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Elf {
    /// `e_type`.
    pub kind: ElfType,
    /// `e_entry`, before relocation.
    pub entry: u64,
    /// `e_phoff`.
    pub phoff: u64,
    /// The program headers.
    pub program_headers: Vec<ProgramHeader>,
    /// The `PT_INTERP` path, if the executable needs a dynamic linker.
    pub interpreter: Option<String>,
}

/// Why a file is not a loadable executable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ElfError {
    /// Not an ELF file.
    BadMagic,
    /// An ELF file this runtime cannot run, with the reason.
    Unsupported(&'static str),
    /// A structurally invalid file, with the reason.
    Malformed(&'static str),
}

impl fmt::Display for ElfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadMagic => write!(f, "not an ELF file"),
            Self::Unsupported(why) => write!(f, "unsupported ELF file: {why}"),
            Self::Malformed(why) => write!(f, "malformed ELF file: {why}"),
        }
    }
}

impl std::error::Error for ElfError {}

fn u16_at(data: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([data[offset], data[offset + 1]])
}

fn u32_at(data: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(data[offset..offset + 4].try_into().expect("4 bytes"))
}

fn u64_at(data: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(data[offset..offset + 8].try_into().expect("8 bytes"))
}

impl Elf {
    /// Parses and validates `data`.
    pub fn parse(data: &[u8]) -> Result<Self, ElfError> {
        if data.len() < EI_NIDENT || data[..4] != *b"\x7fELF" {
            return Err(ElfError::BadMagic);
        }
        if data[4] != ELFCLASS64 {
            return Err(ElfError::Unsupported("not a 64-bit file"));
        }
        if data[5] != ELFDATA2LSB {
            return Err(ElfError::Unsupported("not little endian"));
        }
        if data[6] != EV_CURRENT {
            return Err(ElfError::Unsupported("unknown ELF version"));
        }
        if data.len() < EHDR_SIZE {
            return Err(ElfError::Malformed("truncated header"));
        }
        let kind = match u16_at(data, 16) {
            2 => ElfType::Executable,
            3 => ElfType::Dynamic,
            _ => return Err(ElfError::Unsupported("not an executable")),
        };
        if u16_at(data, 18) != EM_AARCH64 {
            return Err(ElfError::Unsupported("not an AArch64 binary"));
        }
        let entry = u64_at(data, 24);
        let phoff = u64_at(data, 32);
        let phentsize = u16_at(data, 54);
        let phnum = u16_at(data, 56);
        if usize::from(phentsize) != PHDR_SIZE {
            return Err(ElfError::Malformed("unexpected program header size"));
        }
        if phnum == 0 || phnum > MAX_PHNUM {
            return Err(ElfError::Malformed("bad program header count"));
        }
        let table = usize::try_from(phoff)
            .ok()
            .and_then(|start| Some(start..start.checked_add(usize::from(phnum) * PHDR_SIZE)?))
            .filter(|range| range.end <= data.len())
            .ok_or(ElfError::Malformed("program headers outside the file"))?;

        let program_headers: Vec<ProgramHeader> = data[table]
            .as_chunks::<PHDR_SIZE>()
            .0
            .iter()
            .map(|ph| ProgramHeader {
                kind: u32_at(ph, 0),
                flags: u32_at(ph, 4),
                offset: u64_at(ph, 8),
                vaddr: u64_at(ph, 16),
                filesz: u64_at(ph, 32),
                memsz: u64_at(ph, 40),
                align: u64_at(ph, 48),
            })
            .collect();

        let mut loads = 0;
        let mut interpreter = None;
        for ph in &program_headers {
            match ph.kind {
                PT_LOAD => {
                    validate_load(ph, data.len())?;
                    loads += 1;
                }
                PT_INTERP => {
                    if interpreter.is_some() {
                        return Err(ElfError::Malformed("more than one PT_INTERP"));
                    }
                    interpreter = Some(read_interpreter(ph, data)?);
                }
                _ => {}
            }
        }
        if loads == 0 {
            return Err(ElfError::Malformed("no PT_LOAD segment"));
        }
        Ok(Self {
            kind,
            entry,
            phoff,
            program_headers,
            interpreter,
        })
    }

    /// The `PT_LOAD` segments.
    pub fn loads(&self) -> impl Iterator<Item = &ProgramHeader> {
        self.program_headers.iter().filter(|ph| ph.kind == PT_LOAD)
    }
}

fn validate_load(ph: &ProgramHeader, file_len: usize) -> Result<(), ElfError> {
    if ph.filesz > ph.memsz {
        return Err(ElfError::Malformed("segment file size exceeds memory size"));
    }
    if ph.memsz == 0 {
        return Err(ElfError::Malformed("empty PT_LOAD segment"));
    }
    let file_end = ph
        .offset
        .checked_add(ph.filesz)
        .ok_or(ElfError::Malformed("segment offset overflows"))?;
    if file_end > file_len as u64 {
        return Err(ElfError::Malformed("segment data outside the file"));
    }
    ph.vaddr
        .checked_add(ph.memsz)
        .ok_or(ElfError::Malformed("segment address overflows"))?;
    if ph.align > 1 {
        if !ph.align.is_power_of_two() {
            return Err(ElfError::Malformed(
                "segment alignment is not a power of two",
            ));
        }
        if ph.vaddr % ph.align != ph.offset % ph.align {
            return Err(ElfError::Malformed(
                "segment address and offset disagree modulo alignment",
            ));
        }
    }
    Ok(())
}

fn read_interpreter(ph: &ProgramHeader, data: &[u8]) -> Result<String, ElfError> {
    let bytes = usize::try_from(ph.offset)
        .ok()
        .zip(usize::try_from(ph.filesz).ok())
        .and_then(|(start, len)| data.get(start..start.checked_add(len)?))
        .ok_or(ElfError::Malformed("PT_INTERP outside the file"))?;
    let path = bytes
        .strip_suffix(&[0])
        .ok_or(ElfError::Malformed("PT_INTERP is not NUL terminated"))?;
    String::from_utf8(path.to_vec()).map_err(|_| ElfError::Malformed("PT_INTERP is not UTF-8"))
}

/// Builds minimal ELF images for tests in this crate.
#[cfg(test)]
pub(crate) mod testing {
    use super::*;
    use crate::layout::to_usize;

    /// A segment to emit: `(type, flags, vaddr, file contents, memsz)`.
    pub(crate) struct Segment<'a> {
        pub(crate) kind: u32,
        pub(crate) flags: u32,
        pub(crate) vaddr: u64,
        pub(crate) data: &'a [u8],
        pub(crate) memsz: u64,
    }

    /// Emits an AArch64 ELF64 image. Segment data is placed at file offsets
    /// congruent to the virtual address modulo 4 KiB.
    pub(crate) fn build(kind: u16, entry: u64, segments: &[Segment<'_>]) -> Vec<u8> {
        let phoff = EHDR_SIZE as u64;
        let mut out = vec![0u8; EHDR_SIZE + segments.len() * PHDR_SIZE];
        out[..4].copy_from_slice(b"\x7fELF");
        out[4] = ELFCLASS64;
        out[5] = ELFDATA2LSB;
        out[6] = EV_CURRENT;
        out[16..18].copy_from_slice(&kind.to_le_bytes());
        out[18..20].copy_from_slice(&EM_AARCH64.to_le_bytes());
        out[24..32].copy_from_slice(&entry.to_le_bytes());
        out[32..40].copy_from_slice(&phoff.to_le_bytes());
        out[52..54].copy_from_slice(&u16::try_from(EHDR_SIZE).unwrap().to_le_bytes());
        out[54..56].copy_from_slice(&u16::try_from(PHDR_SIZE).unwrap().to_le_bytes());
        out[56..58].copy_from_slice(&u16::try_from(segments.len()).unwrap().to_le_bytes());
        for (i, seg) in segments.iter().enumerate() {
            let mut offset = out.len() as u64;
            if !seg.data.is_empty() {
                // Keep offset congruent with vaddr modulo the page size.
                let want = seg.vaddr % 0x1000;
                while offset % 0x1000 != want {
                    offset += 1;
                }
                out.resize(to_usize(offset), 0);
                out.extend_from_slice(seg.data);
            }
            let ph = EHDR_SIZE + i * PHDR_SIZE;
            out[ph..ph + 4].copy_from_slice(&seg.kind.to_le_bytes());
            out[ph + 4..ph + 8].copy_from_slice(&seg.flags.to_le_bytes());
            out[ph + 8..ph + 16].copy_from_slice(&offset.to_le_bytes());
            out[ph + 16..ph + 24].copy_from_slice(&seg.vaddr.to_le_bytes());
            out[ph + 24..ph + 32].copy_from_slice(&seg.vaddr.to_le_bytes());
            out[ph + 32..ph + 40].copy_from_slice(&(seg.data.len() as u64).to_le_bytes());
            out[ph + 40..ph + 48].copy_from_slice(&seg.memsz.to_le_bytes());
            out[ph + 48..ph + 56].copy_from_slice(&0x1000u64.to_le_bytes());
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::testing::{Segment, build};
    use super::*;

    fn text(data: &[u8]) -> Segment<'_> {
        Segment {
            kind: PT_LOAD,
            flags: PF_R | PF_X,
            vaddr: 0x40_0000,
            data,
            memsz: data.len() as u64,
        }
    }

    fn minimal() -> Vec<u8> {
        build(2, 0x40_0000, &[text(&[0; 16])])
    }

    fn set_u64(image: &mut [u8], offset: usize, value: u64) {
        image[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }

    /// Byte offset of a field in the first program header.
    fn ph_field(offset: usize) -> usize {
        EHDR_SIZE + offset
    }

    #[test]
    fn parses_a_minimal_executable() {
        let elf = Elf::parse(&minimal()).unwrap();
        assert_eq!(elf.kind, ElfType::Executable);
        assert_eq!(elf.entry, 0x40_0000);
        assert_eq!(elf.loads().count(), 1);
        assert_eq!(elf.interpreter, None);
    }

    #[test]
    fn rejects_foreign_files() {
        assert_eq!(Elf::parse(b"#!/bin/sh\n"), Err(ElfError::BadMagic));
        assert_eq!(Elf::parse(b""), Err(ElfError::BadMagic));
        let mut image = minimal();
        image[4] = 1;
        assert_eq!(
            Elf::parse(&image),
            Err(ElfError::Unsupported("not a 64-bit file"))
        );
        let mut image = minimal();
        image[18] = 62; // EM_X86_64
        assert_eq!(
            Elf::parse(&image),
            Err(ElfError::Unsupported("not an AArch64 binary"))
        );
        let mut image = minimal();
        image[16] = 1; // ET_REL
        assert_eq!(
            Elf::parse(&image),
            Err(ElfError::Unsupported("not an executable"))
        );
    }

    #[test]
    fn rejects_truncation_at_every_length() {
        let image = minimal();
        for len in 0..image.len() {
            assert!(
                Elf::parse(&image[..len]).is_err(),
                "accepted a {len}-byte prefix"
            );
        }
    }

    #[test]
    fn rejects_out_of_bounds_program_headers() {
        let mut image = minimal();
        set_u64(&mut image, 32, u64::MAX - 8);
        assert_eq!(
            Elf::parse(&image),
            Err(ElfError::Malformed("program headers outside the file"))
        );
    }

    #[test]
    fn rejects_inconsistent_segments() {
        let mut image = minimal();
        set_u64(&mut image, ph_field(32), 32); // filesz > memsz (16)
        assert_eq!(
            Elf::parse(&image),
            Err(ElfError::Malformed("segment file size exceeds memory size"))
        );

        let mut image = minimal();
        set_u64(&mut image, ph_field(8), u64::MAX); // offset
        assert_eq!(
            Elf::parse(&image),
            Err(ElfError::Malformed("segment offset overflows"))
        );

        let mut image = minimal();
        set_u64(&mut image, ph_field(16), u64::MAX - 4); // vaddr + memsz overflows
        set_u64(&mut image, ph_field(48), 0); // skip the congruence check
        assert_eq!(
            Elf::parse(&image),
            Err(ElfError::Malformed("segment address overflows"))
        );

        let mut image = minimal();
        set_u64(&mut image, ph_field(48), 0x3000); // alignment not a power of two
        assert_eq!(
            Elf::parse(&image),
            Err(ElfError::Malformed(
                "segment alignment is not a power of two"
            ))
        );

        let mut image = minimal();
        set_u64(&mut image, ph_field(16), 0x40_0010); // vaddr no longer congruent with offset
        assert!(matches!(Elf::parse(&image), Err(ElfError::Malformed(_))));
    }

    #[test]
    fn reads_the_interpreter() {
        let interp = Segment {
            kind: PT_INTERP,
            flags: PF_R,
            vaddr: 0x40_1000,
            data: b"/system/bin/linker64\0",
            memsz: 21,
        };
        let image = build(3, 0x1000, &[text(&[0; 16]), interp]);
        let elf = Elf::parse(&image).unwrap();
        assert_eq!(elf.kind, ElfType::Dynamic);
        assert_eq!(elf.interpreter.as_deref(), Some("/system/bin/linker64"));

        let bad = Segment {
            kind: PT_INTERP,
            flags: PF_R,
            vaddr: 0x40_1000,
            data: b"/no/nul",
            memsz: 7,
        };
        let image = build(3, 0x1000, &[text(&[0; 16]), bad]);
        assert_eq!(
            Elf::parse(&image),
            Err(ElfError::Malformed("PT_INTERP is not NUL terminated"))
        );
    }

    #[test]
    fn requires_a_load_segment() {
        let note = Segment {
            kind: 4,
            flags: PF_R,
            vaddr: 0x40_0000,
            data: &[0; 4],
            memsz: 4,
        };
        assert_eq!(
            Elf::parse(&build(2, 0, &[note])),
            Err(ElfError::Malformed("no PT_LOAD segment"))
        );
    }
}
