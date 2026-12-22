//! Writes the small libraries budwood gives Android programs, as
//! `ld.lld -shared` would link them.
//!
//! A file has two segments. The first, read-only and executable, has the
//! dynamic linker's tables, the code and the strings; the second has the
//! library's structures, whose pointers the linker relocates, and the
//! dynamic section. Android's linker wants section headers too.

/// The few instructions the functions have.
pub(crate) mod asm {
    pub(crate) const RET: u32 = 0xd65f_03c0;
    pub(crate) const SVC: u32 = 0xd400_0001;

    /// `sub sp, sp, #<imm>`.
    pub(crate) fn grow_stack(imm: u32) -> u32 {
        assert!(imm < 1 << 12);
        0xd100_03ff + (imm << 10)
    }

    /// `add sp, sp, #<imm>`.
    pub(crate) fn shrink_stack(imm: u32) -> u32 {
        assert!(imm < 1 << 12);
        0x9100_03ff + (imm << 10)
    }

    /// `stp x<rt>, x<rt + 1>, [sp, #<at>]`.
    pub(crate) fn push_pair(rt: u32, at: u32) -> u32 {
        assert!(at < 512 && at.is_multiple_of(8));
        0xa900_03e0 + ((at / 8) << 15) + ((rt + 1) << 10) + rt
    }

    /// `stp s<rt>, s<rt + 1>, [sp, #<at>]`.
    pub(crate) fn push_floats(rt: u32, at: u32) -> u32 {
        assert!(at < 256 && at.is_multiple_of(4));
        0x2d00_03e0 + ((at / 4) << 15) + ((rt + 1) << 10) + rt
    }

    /// `mov w<rd>, #<imm>`.
    pub(crate) fn mov(rd: u32, imm: u32) -> u32 {
        assert!(imm < 1 << 16);
        0x5280_0000 + (imm << 5) + rd
    }

    /// `movk w<rd>, #<imm>, lsl #16`.
    pub(crate) fn movk_high(rd: u32, imm: u32) -> u32 {
        assert!(imm < 1 << 16);
        0x72a0_0000 + (imm << 5) + rd
    }

    /// `str x<rt>, [x<rn>]`.
    pub(crate) fn str(rt: u32, rn: u32) -> u32 {
        0xf900_0000 + (rn << 5) + rt
    }

    /// `adr x<rd>, <target>` at address `pc`, for a target before it.
    pub(crate) fn adr_back(rd: u32, pc: usize, target: usize) -> u32 {
        let back = u32::try_from(pc - target).expect("a small library");
        assert!(back <= 1 << 20);
        let ahead = (1 << 21) - back;
        0x1000_0000 + ((ahead & 3) << 29) + ((ahead >> 2) << 5) + rd
    }

    /// `adr x<rd>, <target>` at address `pc`.
    pub(crate) fn adr(rd: u32, pc: usize, target: usize) -> u32 {
        let ahead = u32::try_from(target - pc).expect("data follows code");
        assert!(ahead < 1 << 20);
        0x1000_0000 + ((ahead & 3) << 29) + ((ahead >> 2) << 5) + rd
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

pub(crate) const HEADER_SIZE: usize = 64;
pub(crate) const PROGRAM_HEADER_SIZE: usize = 56;
const PROGRAM_HEADERS: usize = 4;
const SECTION_HEADER_SIZE: usize = 64;
const SYMBOL_SIZE: usize = 24;
const RELOCATION_SIZE: usize = 24;

/// The sections, by their numbers in the file.
mod section {
    pub(super) const DYNSYM: usize = 1;
    pub(super) const DYNSTR: usize = 2;
    pub(super) const TEXT: usize = 5;
    pub(super) const DATA: usize = 6;
    pub(super) const NAMES: usize = 8;
    pub(super) const COUNT: usize = 9;
}

/// What a pointer in a library's structures points to.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Target {
    /// An address of the code or the structures.
    Address(usize),
    /// One of the texts.
    Text(usize),
}

/// A library's one symbol.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Symbol {
    /// The function its code starts with, and its size.
    Function(usize),
    /// Its structures, from their start, and their size.
    Data(usize),
}

/// What a library has.
#[derive(Debug)]
pub(crate) struct Library<'a> {
    /// Its file's name.
    pub(crate) name: &'a str,
    /// The name of its symbol.
    pub(crate) symbol: &'a str,
    pub(crate) kind: Symbol,
    /// Strings its structures point to.
    pub(crate) texts: &'a [&'a str],
    /// Where the second segment starts: a multiple of [`SEGMENT`].
    pub(crate) data_at: usize,
    /// The structures, with 0 for each pointer.
    pub(crate) data: Vec<u8>,
}

/// What the start of the second segment is a multiple of: a page, whatever
/// size programs' are.
pub(crate) const SEGMENT: usize = 0x4000;

impl Library<'_> {
    /// The file. `code` gives the instructions that start at an address, and
    /// the pointers in the structures: where each is, and its target.
    pub(crate) fn write(
        self,
        code: impl FnOnce(usize) -> (Vec<u32>, Vec<(usize, Target)>),
    ) -> Vec<u8> {
        assert!(self.data_at.is_multiple_of(SEGMENT));
        let mut image = Image::default();
        image
            .0
            .resize(HEADER_SIZE + PROGRAM_HEADERS * PROGRAM_HEADER_SIZE, 0);

        // Strings, which start with an empty one.
        let start = image.string("");
        let [symbol_name, own_name] =
            [self.symbol, self.name].map(|text| image.string(text) - start);
        let strings = Span::since(start, &image);
        let texts: Vec<usize> = self.texts.iter().map(|text| image.string(text)).collect();

        // The one symbol. The code follows it.
        let start = image.align(8);
        let code_at = start + 2 * SYMBOL_SIZE;
        image.0.resize(start + SYMBOL_SIZE, 0);
        image.word(symbol_name);
        // STB_GLOBAL, with default visibility: an STT_FUNC or STT_OBJECT.
        let (kind, section, address, size) = match self.kind {
            Symbol::Function(size) => (0x12, section::TEXT, code_at, size),
            Symbol::Data(size) => (0x11, section::DATA, self.data_at, size),
        };
        image.0.extend([kind, 0]);
        image.half(section);
        image.long(address);
        image.long(size);
        let symbols = Span::since(start, &image);
        assert_eq!(image.here(), code_at);

        let (code, pointers) = code(code_at);
        image.code(&code);
        let text = Span::since(code_at, &image);

        // The hash table: one bucket, with the one symbol.
        let start = image.align(8);
        for word in [1, 2, 1, 0, 0] {
            image.word(word);
        }
        let hash = Span::since(start, &image);

        let start = image.align(8);
        for (at, target) in pointers {
            const RELATIVE: usize = 1027;
            image.long(at);
            image.long(RELATIVE);
            image.long(match target {
                Target::Address(address) => address,
                Target::Text(i) => texts[i],
            });
        }
        let relocations = Span::since(start, &image);
        let first = Span::since(0, &image);

        assert!(first.size <= self.data_at);
        image.0.resize(self.data_at, 0);
        image.0.extend(&self.data);
        let data = Span::since(self.data_at, &image);
        let start = image.align(8);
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
        let second = Span::since(self.data_at, &image);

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
                (".data", 1, 3, data, (0, 0), 0),
                (".dynamic", 6, 3, dynamic, (section::DYNSTR, 0), 16),
            ],
        );
        let headers = headers(sections, first, second, dynamic);
        image.0[..headers.len()].copy_from_slice(&headers);
        image.0
    }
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
    const READ_WRITE: usize = 6;
    const READ_EXECUTE: usize = 5;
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
        (1, READ_EXECUTE, first, SEGMENT),
        (1, READ_WRITE, second, SEGMENT),
        (2, READ_WRITE, dynamic, 8),
        // PT_GNU_STACK: not executable.
        (0x6474_e551, READ_WRITE, Span::default(), 16),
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
