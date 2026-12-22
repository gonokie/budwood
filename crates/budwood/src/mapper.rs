//! The library with which Android programs reach graphics buffers,
//! `mapper.budwood.so`.
//!
//! A device's vendor supplies it, and libui loads it into each process.
//! budwood writes it itself, as it starts: its functions only make budwood's
//! own system calls ([`lx::syscall::gralloc`]), so there is no guest code to
//! build, and nothing prebuilt to trust.

use lx::gralloc::{STANDARD_METADATA, Slot, metadata};
use lx::syscall::gralloc::Call;

use crate::elf::{Library, SEGMENT, Symbol, Target, asm};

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
/// Where the structures are.
const DATA: usize = SEGMENT;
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

/// The library.
pub fn library() -> Vec<u8> {
    // The structures: the `AIMapper`, then the descriptions.
    let mut data = MAPPER_VERSION.to_le_bytes().to_vec();
    data.resize(DESCRIPTIONS - DATA, 0);
    for kind in TYPES {
        let end = data.len() + DESCRIPTION_SIZE;
        // Its name, its number, no description; can be got, and set.
        data.extend([0; 8]);
        data.extend(kind.to_le_bytes());
        data.extend([0; 8]);
        data.extend([1, Slot::of(kind).is_some().into()]);
        data.resize(end, 0);
    }
    let own_name = name();
    let library = Library {
        name: &own_name,
        symbol: LOAD,
        kind: Symbol::Function(4 * 4),
        texts: &[STANDARD_METADATA],
        data_at: DATA,
        data,
    };
    library.write(|at| {
        let mut code = vec![
            asm::adr(1, at, DATA),
            asm::str(1, 0),
            asm::mov(0, 0),
            asm::RET,
        ];
        let mut pointers = Vec::new();
        for (i, function) in FUNCTIONS.into_iter().enumerate() {
            let here = at + 4 * code.len();
            pointers.push((DATA + 8 + 8 * i, Target::Address(here)));
            match function {
                Function::Call(call) => code.extend([
                    asm::mov(8, call.number() & 0xffff),
                    asm::movk_high(8, call.number() >> 16),
                    asm::SVC,
                    asm::RET,
                ]),
                Function::ListSupportedMetadataTypes => code.extend([
                    asm::adr(2, here, DESCRIPTIONS),
                    asm::str(2, 0),
                    asm::mov(2, u32::try_from(TYPES.count()).expect("a few")),
                    asm::str(2, 1),
                    asm::mov(0, 0),
                    asm::RET,
                ]),
                Function::Unsupported => code.extend([asm::mov(0, UNSUPPORTED), asm::RET]),
            }
        }
        // Each description's name.
        pointers.extend(
            (0..TYPES.count()).map(|i| (DESCRIPTIONS + i * DESCRIPTION_SIZE, Target::Text(0))),
        );
        (code, pointers)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::elf::{HEADER_SIZE, PROGRAM_HEADER_SIZE};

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
    fn it_is_where_the_linker_looks_for_it() {
        assert_eq!(path(), "/vendor/lib64/mapper.budwood.so");
    }

    /// The text at `at`, up to its NUL.
    fn text(file: &[u8], at: usize) -> &str {
        let end = at + file[at..].iter().position(|&b| b == 0).unwrap();
        std::str::from_utf8(&file[at..end]).unwrap()
    }

    #[test]
    fn its_headers_say_where_everything_is() {
        let file = library();
        assert_eq!(file[..16], *b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0");
        // A shared object for AArch64, with no entry point.
        assert_eq!([word(&file, 16), word(&file, 20)], [183 << 16 | 3, 1]);
        assert_eq!([long(&file, 24), long(&file, 32)], [0, 64]);
        let sections = long(&file, 40);
        assert_eq!(sections + 9 * 64, file.len());
        assert_eq!([word(&file, 48), word(&file, 52)], [0, 56 << 16 | 64]);
        assert_eq!(
            [word(&file, 56), word(&file, 60)],
            [64 << 16 | 4, 8 << 16 | 9]
        );

        let section = |i: usize| sections + 64 * i;
        assert!(file[section(0)..section(1)].iter().all(|&b| b == 0));
        let names = long(&file, section(8) + 24);
        let found: Vec<_> = (1..9)
            .map(|i| {
                let at = section(i);
                let (address, offset) = (long(&file, at + 16), long(&file, at + 24));
                assert_eq!(address, if i == 8 { 0 } else { offset });
                let name = text(&file, names + word(&file, at) as usize);
                let ints = [4, 40, 44].map(|field| word(&file, at + field));
                (name, ints, [8, 48, 56].map(|field| long(&file, at + field)))
            })
            .collect();
        // Its type, link and info; its flags, alignment and entries' size.
        assert_eq!(
            found,
            [
                (".dynsym", [11, 2, 1], [2, 8, 24]),
                (".dynstr", [3, 0, 0], [2, 1, 0]),
                (".hash", [5, 1, 0], [2, 8, 4]),
                (".rela.dyn", [4, 1, 0], [2, 8, 24]),
                (".text", [1, 0, 0], [6, 8, 0]),
                (".data", [1, 0, 0], [3, 8, 0]),
                (".dynamic", [6, 2, 0], [3, 8, 16]),
                (".shstrtab", [3, 0, 0], [0, 1, 0]),
            ]
        );
        let span = |i| [24, 32].map(|field| long(&file, section(i) + field));
        let end = |i| span(i).iter().sum::<usize>();
        assert_eq!(end(8).next_multiple_of(8), sections);

        // The tables and code in the first segment, up to the relocations;
        // then the structures and the dynamic section, up to the names.
        let segments = [0, 1, 2, 3].map(|i| {
            let at = 64 + 56 * i;
            let place = [8, 16, 24, 32, 40, 48].map(|field| long(&file, at + field));
            ([word(&file, at), word(&file, at + 4)], place)
        });
        let [dynamic, size] = span(7);
        let second = end(7) - DATA;
        assert_eq!(
            segments,
            [
                ([1, 5], [0, 0, 0, end(4), end(4), DATA]),
                ([1, 6], [DATA, DATA, DATA, second, second, DATA]),
                ([2, 6], [dynamic, dynamic, dynamic, size, size, 8]),
                ([0x6474_e551, 6], [0, 0, 0, 0, 0, 16]),
            ]
        );
        assert_eq!([span(8)[0], DESCRIPTIONS], [end(7), 0x4080]);

        // The symbol, and what the linker finds through the dynamic section.
        let ([strings, strings_size], [symbols, symbols_size]) = (span(2), span(1));
        // The strings follow the headers.
        assert_eq!(strings, 64 + 4 * 56);
        assert_eq!(symbols_size, 48);
        assert!(file[symbols..symbols + 24].iter().all(|&b| b == 0));
        let symbol = symbols + 24;
        assert_eq!(text(&file, strings + word(&file, symbol) as usize), LOAD);
        assert_eq!(word(&file, symbol + 4), 5 << 16 | 0x12);
        assert_eq!(
            [long(&file, symbol + 8), long(&file, symbol + 16)],
            [span(5)[0], 16]
        );
        let entries: Vec<_> = (dynamic..dynamic + size)
            .step_by(16)
            .map(|at| (long(&file, at), long(&file, at + 8)))
            .collect();
        let own = entries[0].1;
        assert_eq!(text(&file, strings + own), "mapper.budwood.so");
        let [relocations, relocations_size] = span(4);
        assert_eq!(
            entries,
            [
                (14, own),
                (4, span(3)[0]),
                (5, strings),
                (10, strings_size),
                (6, symbols),
                (11, 24),
                (7, relocations),
                (8, relocations_size),
                (9, 24),
                (0, 0),
            ]
        );
        assert_eq!(relocations_size, 24 * (15 + 23));
        let hash: Vec<u32> = (0..5).map(|i| word(&file, span(3)[0] + 4 * i)).collect();
        assert_eq!(hash, [1, 2, 1, 0, 0]);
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
