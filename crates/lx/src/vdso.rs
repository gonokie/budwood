//! The vDSO: a library in every program that reads the clock without a
//! system call, as Linux's does.
//!
//! Half of the calls Android's programs make are for `CLOCK_MONOTONIC`. It
//! is the Mac's counter ([`crate::platform::counter_ratio`]), which programs
//! can read, so the library needs no data that has to be kept up to date.
//! The other clocks do, or are the host's to tell, and are rare: for those
//! it makes the call.
//!
//! The library has Linux's name and its `__kernel_clock_gettime`. C libraries
//! make a call themselves for what it lacks. Android's libc counts its
//! symbols by the section headers; dynamic linkers want the hash table.

use crate::arch::insn;
use crate::layout::{PAGE_SIZE, to_usize};

/// `ret`
const RET: u32 = 0xd65f_03c0;

const NAME: &str = "linux-vdso.so.1";
const CLOCK_GETTIME: &str = "__kernel_clock_gettime";

const HEADER_SIZE: usize = 64;
const PROGRAM_HEADER_SIZE: usize = 56;
const SECTION_HEADER_SIZE: usize = 64;
const SYMBOL_SIZE: usize = 24;

/// `clock_gettime(clock, time)`: the counter times `numer / denom` for the
/// monotonic clocks (1, 4 and 6), and a system call for the others.
fn clock_gettime((numer, denom): (u16, u16)) -> [u32; 21] {
    // `mov x<d>, #<imm>`.
    let mov = |d: u32, imm: u16| 0xd280_0000 + (u32::from(imm) << 5) + d;
    [
        0x7100_041f, // cmp w0, #1
        0x7a44_1804, // ccmp w0, #4, #4, ne
        0x7a46_1804, // ccmp w0, #6, #4, ne
        0x5400_01e1, // b.ne <mov x8, ...>
        // Not before what comes before the call.
        insn::ISB,
        0xd53b_e042, // mrs x2, cntvct_el0
        mov(3, numer),
        0x9b03_7c42, // mul x2, x2, x3
        mov(3, denom),
        0x9ac3_0842, // udiv x2, x2, x3
        0xd299_4003, // mov x3, #0xca00
        0xf2a7_7343, // movk x3, #0x3b9a, lsl #16
        0x9ac3_0844, // udiv x4, x2, x3
        0x9b03_8885, // msub x5, x4, x3, x2
        0xa900_1424, // stp x4, x5, [x1]
        0x5280_0000, // mov w0, #0
        RET,
        insn::NOP,
        mov(8, 113), // clock_gettime
        insn::SVC_0,
        RET,
    ]
}

/// A part of the file: a section's name, type, flags, place, size, the
/// section it refers to and the size of its entries.
struct Section(&'static str, u32, u64, usize, usize, u32, u64);

/// The library, for a counter that times `ratio` is nanoseconds.
pub(crate) fn image(ratio: (u16, u16)) -> Vec<u8> {
    let strings = format!("\0{CLOCK_GETTIME}\0{NAME}\0");
    let name = 1 + CLOCK_GETTIME.len() + 1;
    let code = clock_gettime(ratio);

    let hash = HEADER_SIZE + 2 * PROGRAM_HEADER_SIZE;
    let symbols = (hash + 5 * 4).next_multiple_of(8);
    let names = symbols + 2 * SYMBOL_SIZE;
    let dynamic = (names + strings.len()).next_multiple_of(8);
    let entries = [
        (14, name),          // DT_SONAME
        (4, hash),           // DT_HASH
        (5, names),          // DT_STRTAB
        (6, symbols),        // DT_SYMTAB
        (10, strings.len()), // DT_STRSZ
        (11, SYMBOL_SIZE),   // DT_SYMENT
        (0, 0),              // DT_NULL
    ];
    let text = (dynamic + entries.len() * 16).next_multiple_of(16);
    let loaded = text + code.len() * 4;
    let mut sections = [
        Section("", 0, 0, 0, 0, 0, 0),
        Section(".hash", 5, 2, hash, 20, 2, 4),
        Section(".dynsym", 11, 2, symbols, 2 * SYMBOL_SIZE, 3, 24),
        Section(".dynstr", 3, 2, names, strings.len(), 0, 0),
        Section(".dynamic", 6, 2, dynamic, entries.len() * 16, 3, 16),
        Section(".text", 1, 6, text, code.len() * 4, 0, 0),
        Section(".shstrtab", 3, 0, loaded, 0, 0, 0),
    ];
    let section_names = sections.iter().map(|s| s.0.len() + 1).sum::<usize>();
    sections[6].4 = section_names;
    let headers = (loaded + section_names).next_multiple_of(8);

    let mut out = Out(Vec::with_capacity(to_usize(PAGE_SIZE)));
    // The ELF header: 64-bit, little-endian; `ET_DYN`, `EM_AARCH64`.
    out.0.extend_from_slice(b"\x7fELF\x02\x01\x01");
    out.pad(16);
    out.halves(&[3, 183]);
    out.words(&[1]);
    out.longs(&[0, HEADER_SIZE, headers]);
    out.words(&[0]);
    out.halves(&[HEADER_SIZE, PROGRAM_HEADER_SIZE, 2]);
    out.halves(&[SECTION_HEADER_SIZE, sections.len(), sections.len() - 1]);
    // `PT_LOAD`, readable and executable, and `PT_DYNAMIC`, readable.
    out.words(&[1, 5]);
    out.longs(&[0, 0, 0, loaded, loaded, to_usize(PAGE_SIZE)]);
    out.words(&[2, 4]);
    let size = entries.len() * 16;
    out.longs(&[dynamic, dynamic, dynamic, size, size, 8]);
    // One bucket with the one symbol, whose chain ends there.
    out.words(&[1, 2, 1, 0, 0]);
    // No symbol, then the function: global, in `.text`.
    out.pad(symbols + SYMBOL_SIZE);
    out.words(&[1]);
    out.halves(&[0x12, 5]);
    out.longs(&[text, code.len() * 4]);
    out.0.extend_from_slice(strings.as_bytes());
    out.pad(dynamic);
    for (tag, value) in entries {
        out.longs(&[tag, value]);
    }
    out.pad(text);
    out.words(&code);
    let mut named = Vec::new();
    for section in &sections {
        named.push(u32::try_from(out.0.len() - loaded).expect("small"));
        out.0.extend_from_slice(section.0.as_bytes());
        out.0.push(0);
    }
    out.pad(headers);
    for (section, name) in sections.iter().zip(named) {
        let &Section(_, kind, flags, at, size, link, entry) = section;
        out.words(&[name, kind]);
        out.longs(&[to_usize(flags), if flags == 0 { 0 } else { at }, at, size]);
        out.words(&[link, 0]);
        out.longs(&[usize::from(kind != 0), to_usize(entry)]);
    }
    assert!(out.0.len() <= to_usize(PAGE_SIZE), "one page");
    out.0
}

/// The file, as it is written.
struct Out(Vec<u8>);

impl Out {
    fn halves(&mut self, values: &[usize]) {
        for &value in values {
            let half = u16::try_from(value).expect("small");
            self.0.extend_from_slice(&half.to_le_bytes());
        }
    }

    fn words(&mut self, values: &[u32]) {
        for word in values {
            self.0.extend_from_slice(&word.to_le_bytes());
        }
    }

    fn longs(&mut self, values: &[usize]) {
        for &value in values {
            self.0.extend_from_slice(&(value as u64).to_le_bytes());
        }
    }

    /// Zeros up to offset `to`.
    fn pad(&mut self, to: usize) {
        assert!(self.0.len() <= to, "nothing is overwritten");
        self.0.resize(to, 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn number(image: &[u8], at: usize, size: usize) -> usize {
        let mut raw = [0; 8];
        raw[..size].copy_from_slice(&image[at..at + size]);
        usize::try_from(u64::from_le_bytes(raw)).unwrap()
    }

    fn text(image: &[u8], at: usize) -> &str {
        let end = image[at..].iter().position(|&b| b == 0).unwrap();
        std::str::from_utf8(&image[at..at + end]).unwrap()
    }

    /// The headers of kind `kind`, of the sections or the segments.
    fn header(image: &[u8], sections: bool, kind: usize) -> usize {
        let (table, size, count, at) = if sections {
            (number(image, 40, 8), 64, number(image, 60, 2), 4)
        } else {
            (number(image, 32, 8), 56, number(image, 56, 2), 0)
        };
        (0..count)
            .map(|i| table + i * size)
            .find(|header| number(image, header + at, 4) == kind)
            .unwrap()
    }

    fn dynamic(image: &[u8], tag: usize) -> usize {
        let at = number(image, header(image, false, 2) + 8, 8);
        (0..)
            .map(|i| at + i * 16)
            .take_while(|&entry| number(image, entry, 8) != 0)
            .find(|&entry| number(image, entry, 8) == tag)
            .map(|entry| number(image, entry + 8, 8))
            .unwrap()
    }

    /// What Android's libc does to find it.
    #[test]
    fn libc_finds_the_function() {
        let image = image((125, 3));
        assert_eq!(&image[..4], b"\x7fELF");
        let symbols = header(&image, true, 11);
        let count = number(&image, symbols + 32, 8) / 24;
        assert_eq!(number(&image, symbols + 24, 8), dynamic(&image, 6));
        let found = (0..count)
            .map(|i| dynamic(&image, 6) + i * 24)
            .find(|&symbol| {
                text(&image, dynamic(&image, 5) + number(&image, symbol, 4)) == CLOCK_GETTIME
            })
            .unwrap();
        let (at, size) = (number(&image, found + 8, 8), number(&image, found + 16, 8));
        let code: Vec<u8> = clock_gettime((125, 3))
            .iter()
            .flat_map(|word| word.to_le_bytes())
            .collect();
        assert_eq!(image[at..at + size], code);
        // Its segment holds it all, at the address of its offset.
        let load = header(&image, false, 1);
        assert_eq!(number(&image, load + 4, 4), 5, "readable and executable");
        assert_eq!(number(&image, load + 16, 8), 0);
        assert_eq!(number(&image, load + 32, 8), at + size);
    }

    /// As a disassembler shows it.
    #[test]
    fn the_code_is_right() {
        let code = clock_gettime((125, 3));
        let counter = [
            0x7100_041f,
            0x7a44_1804,
            0x7a46_1804,
            0x5400_01e1,
            0xd503_3fdf,
            0xd53b_e042,
        ];
        assert_eq!(code[..6], counter);
        let nanoseconds = [0xd280_0fa3, 0x9b03_7c42, 0xd280_0063, 0x9ac3_0842];
        assert_eq!(code[6..10], nanoseconds, "times 125, over 3");
        let split = [0xd299_4003, 0xf2a7_7343, 0x9ac3_0844, 0x9b03_8885];
        assert_eq!(code[10..14], split, "seconds and the rest");
        assert_eq!(code[14..17], [0xa900_1424, 0x5280_0000, 0xd65f_03c0]);
        // Where the branch goes, for the other clocks.
        assert_eq!(code[3 + 15..], [0xd280_0e28, 0xd400_0001, 0xd65f_03c0]);
    }

    /// As `objdump` shows them: type, flags, address, offset, size, link,
    /// info, alignment and entry size.
    #[test]
    fn the_tables_are_right() {
        let image = image((125, 3));
        let table = number(&image, 40, 8);
        let sections: Vec<[usize; 9]> = (0..number(&image, 60, 2))
            .map(|i| {
                let at = table + i * 64;
                let long = |field| number(&image, at + field, 8);
                let word = |field| number(&image, at + field, 4);
                let (link, info) = (word(40), word(44));
                [
                    word(4),
                    long(8),
                    long(16),
                    long(24),
                    long(32),
                    link,
                    info,
                    long(48),
                    long(56),
                ]
            })
            .collect();
        let expected = [
            [0; 9],
            [5, 2, 176, 176, 20, 2, 0, 1, 4],
            [11, 2, 200, 200, 48, 3, 0, 1, 24],
            [3, 2, 248, 248, 40, 0, 0, 1, 0],
            [6, 2, 288, 288, 112, 3, 0, 1, 16],
            [1, 6, 400, 400, 84, 0, 0, 1, 0],
            [3, 0, 0, 484, 48, 0, 0, 1, 0],
        ];
        assert_eq!(sections, expected);
        let segment = header(&image, false, 2);
        let fields = [8, 16, 32, 40, 48].map(|field| number(&image, segment + field, 8));
        assert_eq!(fields, [288, 288, 112, 112, 8], "the dynamic section");
    }

    /// What dynamic linkers need of a library.
    #[test]
    fn a_linker_can_load_it() {
        let image = image((1, 1));
        assert_eq!(text(&image, dynamic(&image, 5) + dynamic(&image, 14)), NAME);
        let hash = dynamic(&image, 4);
        let words: Vec<usize> = (0..5).map(|i| number(&image, hash + 4 * i, 4)).collect();
        assert_eq!(words, [1, 2, 1, 0, 0], "the bucket leads to the symbol");
        assert_eq!(dynamic(&image, 11), 24);
        let strings = header(&image, true, 3);
        assert_eq!(number(&image, strings + 32, 8), dynamic(&image, 10));
        // The sections' names are where the header says.
        let table = number(&image, 40, 8);
        let names = number(&image, table + number(&image, 62, 2) * 64 + 24, 8);
        let named: Vec<&str> = (1..number(&image, 60, 2))
            .map(|i| text(&image, names + number(&image, table + i * 64, 4)))
            .collect();
        let expected = [
            ".hash",
            ".dynsym",
            ".dynstr",
            ".dynamic",
            ".text",
            ".shstrtab",
        ];
        assert_eq!(named, expected);
    }
}
