//! The library with which Android programs reach graphics buffers,
//! `mapper.budwood.so`.
//!
//! A device's vendor supplies it, and libui loads it into each process.
//! budwood writes it itself, as it starts: its functions only make budwood's
//! own system calls ([`lx::syscall::gralloc`]), so there is no guest code to
//! build, and nothing prebuilt to trust.
//!
//! The file has two segments. The first, read-only and executable, has the
//! dynamic linker's tables, the code and the strings; the second has the
//! structures programs are given, whose pointers the linker relocates, and
//! the dynamic section. Android's linker wants section headers too.

use lx::gralloc::{STANDARD_METADATA, Slot, metadata};
use lx::syscall::gralloc::Call;

/// What the library's name has after `mapper.`: the mapper's instance.
pub const SUFFIX: &str = "budwood";

/// Where programs find it: a folder the root has, for its KeyMint, as
/// Android's linker looks in no other.
pub fn path() -> String {
    format!("/vendor/lib64/{}", name())
}

fn name() -> String {
    format!("mapper.{SUFFIX}.so")
}

/// The function libui looks up.
const LOAD: &str = "AIMapper_loadIMapper";
/// `AIMAPPER_VERSION_5`.
const MAPPER_VERSION: u64 = 5;
/// `AIMAPPER_ERROR_UNSUPPORTED`.
const UNSUPPORTED: u32 = 7;
/// Where the second segment starts: a page, whatever size programs' are.
const DATA: usize = 0x4000;
/// The size of an `AIMapper_MetadataTypeDescription`.
const DESCRIPTION_SIZE: usize = 64;
/// The standard metadata types, but for the invalid one.
const TYPES: std::ops::RangeInclusive<i64> = metadata::BUFFER_ID..=metadata::STRIDE;

/// `AIMapperV5`'s functions, in order: those budwood does in a call, and
/// the others.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Function {
    Call(Call),
    ListSupportedMetadataTypes,
    /// `dumpBuffer` and `dumpAllBuffers`, which call back into the program.
    Unsupported,
}

const FUNCTIONS: [Function; 15] = [
    Function::Call(Call::ImportBuffer),
    Function::Call(Call::FreeBuffer),
    Function::Call(Call::GetTransportSize),
    Function::Call(Call::Lock),
    Function::Call(Call::Unlock),
    Function::Call(Call::FlushLockedBuffer),
    Function::Call(Call::RereadLockedBuffer),
    Function::Call(Call::GetMetadata),
    Function::Call(Call::GetStandardMetadata),
    Function::Call(Call::SetMetadata),
    Function::Call(Call::SetStandardMetadata),
    Function::ListSupportedMetadataTypes,
    Function::Unsupported,
    Function::Unsupported,
    Function::Call(Call::GetReservedRegion),
];

/// Where the descriptions are, after the `AIMapper`: its version, then its
/// functions.
const DESCRIPTIONS: usize = DATA + 8 + 8 * FUNCTIONS.len();

/// The few instructions the functions have.
mod asm {
    pub(super) const RET: u32 = 0xd65f_03c0;
    pub(super) const SVC: u32 = 0xd400_0001;

    /// `mov w<rd>, #<imm>`.
    pub(super) fn mov(rd: u32, imm: u32) -> u32 {
        assert!(imm < 1 << 16);
        0x5280_0000 | imm << 5 | rd
    }

    /// `movk w<rd>, #<imm>, lsl #16`.
    pub(super) fn movk_high(rd: u32, imm: u32) -> u32 {
        assert!(imm < 1 << 16);
        0x72a0_0000 | imm << 5 | rd
    }

    /// `str x<rt>, [x<rn>]`.
    pub(super) fn str(rt: u32, rn: u32) -> u32 {
        0xf900_0000 | rn << 5 | rt
    }

    /// `adr x<rd>, <target>` at address `pc`.
    pub(super) fn adr(rd: u32, pc: usize, target: usize) -> u32 {
        let ahead = u32::try_from(target - pc).expect("data follows code");
        assert!(ahead < 1 << 20);
        0x1000_0000 | (ahead & 3) << 29 | (ahead >> 2) << 5 | rd
    }
}

/// A file being written, whose offsets are its addresses.
#[derive(Default)]
struct Image(Vec<u8>);

impl Image {
    fn here(&self) -> usize {
        self.0.len()
    }

    fn align(&mut self, to: usize) -> usize {
        self.0.resize(self.0.len().next_multiple_of(to), 0);
        self.here()
    }

    fn half(&mut self, value: usize) {
        let value = u16::try_from(value).expect("a small count");
        self.0.extend(value.to_le_bytes());
    }

    fn word(&mut self, value: usize) {
        let value = u32::try_from(value).expect("a small file");
        self.0.extend(value.to_le_bytes());
    }

    fn long(&mut self, value: usize) {
        self.0.extend((value as u64).to_le_bytes());
    }

    fn code(&mut self, instructions: &[u32]) {
        for instruction in instructions {
            self.0.extend(instruction.to_le_bytes());
        }
    }

    /// `text` and a NUL, and where it starts.
    fn string(&mut self, text: &str) -> usize {
        let start = self.here();
        self.0.extend(text.as_bytes());
        self.0.push(0);
        start
    }
}

/// Where a table is, and its size.
#[derive(Debug, Clone, Copy, Default)]
struct Span {
    at: usize,
    size: usize,
}

impl Span {
    fn since(at: usize, image: &Image) -> Self {
        Self {
            at,
            size: image.here() - at,
        }
    }
}

const HEADER_SIZE: usize = 64;
const PROGRAM_HEADER_SIZE: usize = 56;
const PROGRAM_HEADERS: usize = 4;
const SECTION_HEADER_SIZE: usize = 64;
const SYMBOL_SIZE: usize = 24;
const RELOCATION_SIZE: usize = 24;

/// The sections, by their numbers in the file.
mod section {
    pub(super) const DYNSYM: usize = 1;
    pub(super) const DYNSTR: usize = 2;
    pub(super) const TEXT: usize = 5;
    pub(super) const NAMES: usize = 7;
    pub(super) const COUNT: usize = 8;
}

/// The library.
pub fn library() -> Vec<u8> {
    let mut image = Image::default();
    image
        .0
        .resize(HEADER_SIZE + PROGRAM_HEADERS * PROGRAM_HEADER_SIZE, 0);

    // Strings, which start with an empty one.
    let start = image.string("");
    let load_name = image.string(LOAD) - start;
    let own_name = image.string(&name()) - start;
    let strings = Span::since(start, &image);
    let type_name = image.string(STANDARD_METADATA);

    // The one symbol, whose address follows from where the code starts.
    let start = image.align(8);
    let code = start + 2 * SYMBOL_SIZE;
    let load_code = [
        asm::adr(1, code, DATA),
        asm::str(1, 0),
        asm::mov(0, 0),
        asm::RET,
    ];
    image.0.resize(start + SYMBOL_SIZE, 0);
    image.word(load_name);
    // STB_GLOBAL and STT_FUNC, with default visibility.
    image.0.extend([0x12, 0]);
    image.half(section::TEXT);
    image.long(code);
    image.long(4 * load_code.len());
    let symbols = Span::since(start, &image);
    assert_eq!(image.here(), code);

    // The code.
    image.code(&load_code);
    let functions = FUNCTIONS.map(|function| {
        let here = image.here();
        match function {
            Function::Call(call) => image.code(&[
                asm::mov(8, call.number() & 0xffff),
                asm::movk_high(8, call.number() >> 16),
                asm::SVC,
                asm::RET,
            ]),
            Function::ListSupportedMetadataTypes => image.code(&[
                asm::adr(2, here, DESCRIPTIONS),
                asm::str(2, 0),
                asm::mov(2, u32::try_from(TYPES.count()).expect("a few")),
                asm::str(2, 1),
                asm::mov(0, 0),
                asm::RET,
            ]),
            Function::Unsupported => image.code(&[asm::mov(0, UNSUPPORTED), asm::RET]),
        }
        here
    });
    let text = Span::since(code, &image);

    // The hash table: one bucket, with the one symbol.
    let start = image.align(8);
    for word in [1, 2, 1, 0, 0] {
        image.word(word);
    }
    let hash = Span::since(start, &image);

    // Each pointer in the second segment, and what it points to.
    let pointers: Vec<(usize, usize)> = functions
        .into_iter()
        .enumerate()
        .map(|(i, function)| (DATA + 8 + 8 * i, function))
        .chain((0..TYPES.count()).map(|i| (DESCRIPTIONS + i * DESCRIPTION_SIZE, type_name)))
        .collect();
    let start = image.align(8);
    for &(at, target) in &pointers {
        const RELATIVE: usize = 1027;
        image.long(at);
        image.long(RELATIVE);
        image.long(target);
    }
    let relocations = Span::since(start, &image);
    let first = Span::since(0, &image);

    // The structures, whose pointers the linker fills in.
    assert!(first.size <= DATA);
    image.0.resize(DATA, 0);
    image.0.extend(MAPPER_VERSION.to_le_bytes());
    image.0.resize(DESCRIPTIONS, 0);
    for kind in TYPES {
        let end = image.here() + DESCRIPTION_SIZE;
        // Its name, its number, no description; can be got, and set.
        image.long(0);
        image.0.extend(kind.to_le_bytes());
        image.long(0);
        image.0.extend([1, Slot::of(kind).is_some().into()]);
        image.0.resize(end, 0);
    }

    let start = image.here();
    for (tag, value) in [
        (14, own_name),        // DT_SONAME
        (4, hash.at),          // DT_HASH
        (5, strings.at),       // DT_STRTAB
        (10, strings.size),    // DT_STRSZ
        (6, symbols.at),       // DT_SYMTAB
        (11, SYMBOL_SIZE),     // DT_SYMENT
        (7, relocations.at),   // DT_RELA
        (8, relocations.size), // DT_RELASZ
        (9, RELOCATION_SIZE),  // DT_RELAENT
        (0, 0),                // DT_NULL
    ] {
        image.long(tag);
        image.long(value);
    }
    let dynamic = Span::since(start, &image);
    let second = Span::since(DATA, &image);

    let sections = put_sections(
        &mut image,
        &[
            // Their types, flags, and which section and count they go with.
            (".dynsym", 11, 2, symbols, (section::DYNSTR, 1), SYMBOL_SIZE),
            (".dynstr", 3, 2, strings, (0, 0), 0),
            (".hash", 5, 2, hash, (section::DYNSYM, 0), 4),
            (
                ".rela.dyn",
                4,
                2,
                relocations,
                (section::DYNSYM, 0),
                RELOCATION_SIZE,
            ),
            (".text", 1, 6, text, (0, 0), 0),
            (".dynamic", 6, 3, dynamic, (section::DYNSTR, 0), 16),
        ],
    );
    let headers = headers(sections, first, second, dynamic);
    image.0[..headers.len()].copy_from_slice(&headers);
    image.0
}

type Section<'a> = (&'a str, usize, usize, Span, (usize, usize), usize);

/// Writes the section headers, after their names, and gives where they are.
fn put_sections(image: &mut Image, sections: &[Section<'_>]) -> usize {
    let start = image.string("");
    let names: Vec<usize> = sections
        .iter()
        .map(|section| image.string(section.0) - start)
        .collect();
    let own = image.string(".shstrtab") - start;
    let strings = Span::since(start, image);
    let headers = image.align(8);
    image.0.resize(headers + SECTION_HEADER_SIZE, 0);
    let last = (".shstrtab", 3, 0, strings, (0, 0), 0);
    let sections = sections.iter().chain([&last]);
    for (&(_, kind, flags, span, (link, info), entry), name) in
        sections.zip(names.into_iter().chain([own]))
    {
        image.word(name);
        image.word(kind);
        image.long(flags);
        // What is not loaded has no address.
        image.long(if flags == 0 { 0 } else { span.at });
        image.long(span.at);
        image.long(span.size);
        image.word(link);
        image.word(info);
        image.long(if flags == 0 || kind == 3 { 1 } else { 8 });
        image.long(entry);
    }
    headers
}

/// The ELF header, and the program headers for the two segments and the
/// dynamic section.
fn headers(sections: usize, first: Span, second: Span, dynamic: Span) -> Vec<u8> {
    const READ: usize = 4;
    const WRITE: usize = 2;
    const EXECUTE: usize = 1;
    let mut image = Image::default();
    // 64-bit, little-endian, version 1.
    image.0.extend(b"\x7fELF\x02\x01\x01");
    image.align(16);
    image.half(3); // ET_DYN
    image.half(183); // EM_AARCH64
    image.word(1);
    image.long(0);
    image.long(HEADER_SIZE);
    image.long(sections);
    image.word(0);
    for half in [
        HEADER_SIZE,
        PROGRAM_HEADER_SIZE,
        PROGRAM_HEADERS,
        SECTION_HEADER_SIZE,
        section::COUNT,
        section::NAMES,
    ] {
        image.half(half);
    }
    for (kind, flags, span, align) in [
        (1, READ | EXECUTE, first, DATA),
        (1, READ | WRITE, second, DATA),
        (2, READ | WRITE, dynamic, 8),
        // PT_GNU_STACK: not executable.
        (0x6474_e551, READ | WRITE, Span::default(), 16),
    ] {
        image.word(kind);
        image.word(flags);
        for _ in 0..3 {
            image.long(span.at);
        }
        image.long(span.size);
        image.long(span.size);
        image.long(align);
    }
    image.0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn long(file: &[u8], at: usize) -> usize {
        usize::try_from(u64::from_le_bytes(file[at..at + 8].try_into().unwrap())).unwrap()
    }

    fn word(file: &[u8], at: usize) -> u32 {
        u32::from_le_bytes(file[at..at + 4].try_into().unwrap())
    }

    /// The library with its pointers relocated, as if loaded at 0.
    fn loaded() -> Vec<u8> {
        let mut file = library();
        let dynamic = long(&file, HEADER_SIZE + 2 * PROGRAM_HEADER_SIZE + 8);
        let entry = |tag| {
            (0..)
                .map(|i| dynamic + 16 * i)
                .find(|&at| long(&file, at) == tag)
                .map(|at| long(&file, at + 8))
                .unwrap()
        };
        let (rela, size) = (entry(7), entry(8));
        for at in (rela..rela + size).step_by(entry(9)) {
            let (to, value) = (long(&file, at), long(&file, at + 16));
            file[to..to + 8].copy_from_slice(&(value as u64).to_le_bytes());
        }
        file
    }

    #[test]
    fn instructions_are_as_clang_encodes_them() {
        assert_eq!(asm::mov(8, 0x1234), 0x5282_4688);
        assert_eq!(asm::movk_high(8, 0x6277), 0x72ac_4ee8);
        assert_eq!(asm::str(2, 1), 0xf900_0022);
        assert_eq!(asm::adr(1, 0x100, 0x4000), 0x1001_f801);
        assert_eq!(asm::adr(2, 0x100, 0x103), 0x7000_0002);
    }

    #[test]
    fn the_mapper_has_each_function_in_its_place() {
        let file = loaded();
        assert_eq!(long(&file, DATA), 5);
        for (i, function) in FUNCTIONS.into_iter().enumerate() {
            let code = long(&file, DATA + 8 + 8 * i);
            match function {
                Function::Call(call) => {
                    let number = call.number();
                    assert_eq!(word(&file, code), asm::mov(8, number & 0xffff));
                    assert_eq!(word(&file, code + 4), asm::movk_high(8, number >> 16));
                    assert_eq!(word(&file, code + 8), asm::SVC);
                    assert_eq!(word(&file, code + 12), asm::RET);
                }
                Function::ListSupportedMetadataTypes => {
                    assert_eq!(word(&file, code), asm::adr(2, code, DESCRIPTIONS));
                    assert_eq!(word(&file, code + 8), asm::mov(2, 23));
                    assert_eq!(word(&file, code + 20), asm::RET);
                }
                Function::Unsupported => assert_eq!(word(&file, code), asm::mov(0, 7)),
            }
        }
    }

    #[test]
    fn it_lists_the_standard_metadata() {
        let file = loaded();
        for (i, kind) in TYPES.enumerate() {
            let at = DESCRIPTIONS + 64 * i;
            let name = long(&file, at);
            let end = name + STANDARD_METADATA.len();
            assert_eq!(file[name..end], *STANDARD_METADATA.as_bytes());
            assert_eq!(file[end], 0);
            assert_eq!(long(&file, at + 8), usize::try_from(kind).unwrap());
            assert_eq!(long(&file, at + 16), 0);
            let settable = (16..=22).contains(&kind);
            assert_eq!(file[at + 24..at + 26], [1, settable.into()], "{kind}");
            assert!(file[at + 26..at + 64].iter().all(|&b| b == 0));
        }
    }
}
