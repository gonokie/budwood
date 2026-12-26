//! The Vulkan driver Android programs load, `vulkan.budwood.so`, and what
//! answers it.
//!
//! A device's vendor supplies it, and Android's Vulkan loader loads it into
//! each process that draws. budwood writes it itself, as it does the mapper
//! ([`crate::mapper`]): each function leaves its arguments on the stack and
//! makes a system call, which the `vulkan` crate answers with the Mac's own
//! Vulkan library.

use std::path::Path;
use std::sync::Arc;

use lx::mm::Placement;
use lx::shared::HostMapping;
use lx::vendor::{Answer, Caller, FIRST, Later, Vendor, VendorProcess};
use lx::vma::{Prot, VmaKind};
use vulkan::build::Build;
use vulkan::driver::{Driver, FRAME_SIZE};
use vulkan::host::Library as HostLibrary;
use vulkan::marshal::{HostMemory, Memory, Pixels};
use vulkan::registry::FUNCTIONS;
use vulkan::wait::Wait;

use crate::elf::{Library, SEGMENT, Symbol, Target, asm};

/// What the library's name has after `vulkan.`.
const SUFFIX: &str = "budwood";

/// What has Android use the driver, and ANGLE's OpenGL ES on it, and tell
/// apps the version of that: 3.1, in two halves of 16 bits.
pub const PROPERTIES: &[(&str, &str)] = &[
    ("persist.graphics.egl", "angle"),
    ("ro.hardware.vulkan", SUFFIX),
    ("ro.opengles.version", "196609"),
];

/// Where the loader finds it.
pub fn path() -> String {
    format!("/vendor/lib64/{}", name())
}

fn name() -> String {
    format!("vulkan.{SUFFIX}.so")
}

/// Where the structures are, past the code of every function.
const DATA: usize = 2 * SEGMENT;
/// The size of a `hwvulkan_module_t`, which the structures start with.
const MODULE_SIZE: usize = 248;
/// Where the `hw_module_methods_t` is, with its one function.
const METHODS: usize = DATA + MODULE_SIZE;
/// Where the `hwvulkan_device_t` is.
const DEVICE: usize = METHODS + 8;
/// Its size: a `hw_device_t`, then three functions.
const DEVICE_SIZE: usize = 144;

/// The size of each function's code, in instructions and in bytes.
const STUB_LEN: usize = 16;
const STUB_SIZE: usize = 4 * STUB_LEN;

/// Whether a function gives the address of another.
fn finds(name: &str) -> bool {
    matches!(name, "vkGetDeviceProcAddr" | "vkGetInstanceProcAddr")
}

/// The code of the function numbered `index`, at `at`, where `base` is one
/// function before the first.
fn stub(index: usize, at: usize, base: usize) -> Vec<u32> {
    let number = FIRST + u32::try_from(index).expect("a few hundred");
    let frame = u32::try_from(FRAME_SIZE).expect("small");
    let mut code = vec![
        asm::grow_stack(frame),
        asm::push_pair(0, 0),
        asm::push_pair(2, 16),
        asm::push_pair(4, 32),
        asm::push_pair(6, 48),
        asm::push_floats(0, 64),
        asm::push_floats(2, 72),
        asm::mov(8, number & 0xffff),
        asm::movk_high(8, number >> 16),
        // mov x0, sp
        0x9100_03e0,
        asm::SVC,
        asm::shrink_stack(frame),
    ];
    if finds(FUNCTIONS[index].name) {
        // The answer is how far after `base` it is, or 0 for none.
        code.extend([
            // cbz x0, to the return
            0xb400_0060,
            asm::adr_back(1, at + 4 * (code.len() + 1), base),
            // add x0, x0, x1
            0x8b01_0000,
        ]);
    }
    code.resize(STUB_LEN, asm::RET);
    code
}

/// The library.
pub fn library() -> Vec<u8> {
    let mut data = Vec::new();
    // HARDWARE_MODULE_TAG, and versions 0.1 and 0.0.
    data.extend(0x4857_4d54u32.to_le_bytes());
    data.extend([1, 0, 0, 0]);
    data.resize(DEVICE - DATA, 0);
    // HARDWARE_DEVICE_TAG, and version 0.1.
    data.extend(0x4857_4454u32.to_le_bytes());
    data.extend(0x0001_0000u32.to_le_bytes());
    data.resize(DEVICE - DATA + DEVICE_SIZE, 0);

    let own_name = name();
    let library = Library {
        name: &own_name,
        symbol: "HMI",
        kind: Symbol::Data(MODULE_SIZE),
        texts: &["vulkan", "budwood"],
        data_at: DATA,
        data,
    };
    library.write(|open| {
        let mut code = vec![
            // `open`, whose third argument is where the device goes.
            asm::adr(1, open, DEVICE),
            asm::str(1, 2),
            asm::mov(0, 0),
            asm::RET,
        ];
        let close = open + 4 * code.len();
        code.extend([asm::mov(0, 0), asm::RET]);
        let functions = open + 4 * code.len();
        for index in 0..FUNCTIONS.len() {
            let at = functions + STUB_SIZE * index;
            code.extend(stub(index, at, functions - STUB_SIZE));
        }
        let function = |name: &str| {
            let index = FUNCTIONS
                .binary_search_by_key(&name, |function| function.name)
                .expect("one of Vulkan's first");
            Target::Address(functions + STUB_SIZE * index)
        };
        let pointers = vec![
            // The module's ID, name, author and methods.
            (DATA + 8, Target::Text(0)),
            (DATA + 16, Target::Text(1)),
            (DATA + 24, Target::Text(1)),
            (DATA + 32, Target::Address(METHODS)),
            (METHODS, Target::Address(open)),
            // The device's module and functions.
            (DEVICE + 8, Target::Address(DATA)),
            (DEVICE + 112, Target::Address(close)),
            (
                DEVICE + 120,
                function("vkEnumerateInstanceExtensionProperties"),
            ),
            (DEVICE + 128, function("vkCreateInstance")),
            (DEVICE + 136, function("vkGetInstanceProcAddr")),
        ];
        (code, pointers)
    })
}

/// The Mac's Vulkan library, answering the driver.
#[derive(Debug)]
pub struct Host(HostLibrary);

impl Host {
    /// Loads the library at `path`.
    pub fn open(path: &Path) -> Result<Self, String> {
        HostLibrary::open(path).map(Self)
    }
}

impl Vendor for Host {
    fn connect(&self) -> Box<dyn VendorProcess> {
        Box::new(Process(Driver::new(self.0)))
    }
}

/// One process's use of the driver.
#[derive(Debug)]
struct Process(Driver);

impl VendorProcess for Process {
    fn call(&mut self, caller: Caller<'_>, number: u32, [frame, ..]: [u64; 6]) -> Answer {
        let mut memory = Guest(caller);
        let index = number as usize;
        if !FUNCTIONS.get(index).is_some_and(|f| finds(f.name)) {
            let gives = self.0.call(&mut memory, index, frame);
            if let Some((number, build)) = self.0.build() {
                return Answer::Later(Arc::new(Pipelines { number, build }));
            }
            return match self.0.wait() {
                Some(wait) => Answer::Later(Arc::new(Gpu { wait, gives })),
                None => Answer::Now(gives),
            };
        }
        // An instance or a device, then the name.
        let (mut of, mut name) = ([0; 8], [0; 8]);
        if !memory.read(frame, &mut of) || !memory.read(frame + 8, &mut name) {
            return Answer::Now(0);
        }
        let [of, name] = [of, name].map(u64::from_le_bytes);
        let found = self.0.offered(&mut memory, of, name);
        Answer::Now(found.map_or(0, |found| (STUB_SIZE * (found + 1)) as u64))
    }

    fn finish(&mut self, caller: Caller<'_>, value: u64) -> u64 {
        self.0.finish(&mut Guest(caller), value)
    }
}

/// A call that makes pipelines, which the driver knows by `number`.
#[derive(Debug)]
struct Pipelines {
    number: u64,
    build: Arc<Build>,
}

impl Later for Pipelines {
    fn run(&self) -> u64 {
        self.build.run();
        self.number
    }

    fn finishes(&self) -> bool {
        true
    }
}

/// A call that gives `gives` once the GPU is done.
#[derive(Debug)]
struct Gpu {
    wait: Wait,
    gives: u64,
}

impl Later for Gpu {
    fn run(&self) -> u64 {
        if self.wait.run() {
            self.gives
        } else {
            Driver::failed()
        }
    }
}

/// A program's memory.
struct Guest<'a>(Caller<'a>);

impl Memory for Guest<'_> {
    fn read(&mut self, at: u64, to: &mut [u8]) -> bool {
        self.0.mm.read_user(at, to).is_ok()
    }

    fn write(&mut self, at: u64, bytes: &[u8]) -> bool {
        self.0.mm.write_user(at, bytes).is_ok()
    }

    fn allocate(&mut self, size: u64) -> Option<u64> {
        let anywhere = Placement::Hint(0);
        self.0
            .mm
            .map_anonymous(anywhere, size, Prot::RW, VmaKind::Anonymous)
            .ok()
    }

    fn share(&mut self, size: u64) -> Option<(u64, Box<dyn HostMemory>)> {
        let (at, host) = self.0.share(size).ok()?;
        Some((at, Box::new(Mapped(host))))
    }

    fn unshare(&mut self, at: u64, size: u64) {
        // The program may have unmapped it itself.
        let _ = self.0.mm.unmap(at, size);
    }

    fn buffer(&mut self, handle: u64) -> Option<Pixels> {
        let (buffer, host) = self.0.buffer(handle)?;
        Some(Pixels {
            format: buffer.descriptor.format,
            width: buffer.stride().into(),
            height: buffer.descriptor.height.unsigned_abs().into(),
            row: buffer.row_size(),
            host: Box::new(Mapped(host)),
        })
    }
}

/// Memory the program shares with the host.
#[derive(Debug)]
struct Mapped(HostMapping);

impl HostMemory for Mapped {
    fn address(&self) -> u64 {
        self.0.base().as_ptr().expose_provenance() as u64
    }

    fn size(&self) -> u64 {
        self.0.len() as u64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn long(file: &[u8], at: usize) -> usize {
        usize::try_from(u64::from_le_bytes(file[at..at + 8].try_into().unwrap())).unwrap()
    }

    fn words(file: &[u8], at: usize, count: usize) -> Vec<u32> {
        let bytes = file[at..at + 4 * count].as_chunks::<4>().0;
        bytes.iter().map(|word| u32::from_le_bytes(*word)).collect()
    }

    fn text(file: &[u8], at: usize) -> &str {
        let end = at + file[at..].iter().position(|&b| b == 0).unwrap();
        std::str::from_utf8(&file[at..end]).unwrap()
    }

    /// The library with its pointers relocated, as if loaded at 0, and its
    /// dynamic section's entries.
    fn loaded() -> (Vec<u8>, impl Fn(usize) -> usize) {
        let mut file = library();
        let dynamic = long(&file, 64 + 2 * 56 + 8);
        let entries: Vec<(usize, usize)> = (0..10)
            .map(|i| {
                (
                    long(&file, dynamic + 16 * i),
                    long(&file, dynamic + 16 * i + 8),
                )
            })
            .collect();
        let entry = move |tag| entries.iter().find(|e| e.0 == tag).unwrap().1;
        for at in (entry(7)..entry(7) + entry(8)).step_by(24) {
            let (to, value) = (long(&file, at), long(&file, at + 16));
            file[to..to + 8].copy_from_slice(&(value as u64).to_le_bytes());
        }
        (file, entry)
    }

    #[test]
    fn the_loader_finds_the_module_and_its_device() {
        let (file, entry) = loaded();
        assert_eq!(path(), "/vendor/lib64/vulkan.budwood.so");
        assert_eq!(text(&file, entry(5) + entry(14)), "vulkan.budwood.so");
        // Its symbol: a global object, in `.data`.
        let symbol = entry(6) + 24;
        let [name, info] = words(&file, symbol, 2)[..] else {
            unreachable!()
        };
        assert_eq!(text(&file, entry(5) + name as usize), "HMI");
        assert_eq!(info, 6 << 16 | 0x11);
        assert_eq!(
            [long(&file, symbol + 8), long(&file, symbol + 16)],
            [DATA, 248]
        );

        // "HWMT", then its versions.
        assert_eq!(words(&file, DATA, 2), [0x4857_4d54, 1]);
        assert_eq!(text(&file, long(&file, DATA + 8)), "vulkan");
        assert_eq!(text(&file, long(&file, DATA + 16)), "budwood");
        assert_eq!(text(&file, long(&file, DATA + 24)), "budwood");
        assert_eq!(long(&file, DATA + 32), DATA + 248);
        let open = long(&file, DATA + 248);
        let device = DATA + 256;
        assert_eq!(
            words(&file, open, 4),
            [
                asm::adr(1, open, device),
                asm::str(1, 2),
                asm::mov(0, 0),
                asm::RET
            ]
        );
        // "HWDT", its version and module.
        assert_eq!(words(&file, device, 2), [0x4857_4454, 0x1_0000]);
        assert_eq!(long(&file, device + 8), DATA);
        let close = long(&file, device + 112);
        assert_eq!(words(&file, close, 2), [asm::mov(0, 0), asm::RET]);
        // Its functions, by the numbers of their calls.
        for (at, name) in [
            (120, "vkEnumerateInstanceExtensionProperties"),
            (128, "vkCreateInstance"),
            (136, "vkGetInstanceProcAddr"),
        ] {
            let code = words(&file, long(&file, device + at), 16);
            let index = code[7..9].iter().map(|word| word >> 5 & 0xffff);
            let index: Vec<u32> = index.collect();
            assert_eq!(index[1], FIRST >> 16);
            assert_eq!(FUNCTIONS[index[0] as usize].name, name);
        }
    }

    #[test]
    fn functions_pass_their_arguments_on_the_stack() {
        let index = |name| FUNCTIONS.iter().position(|f| f.name == name).unwrap();
        // As clang encodes them.
        let end = index("vkEndCommandBuffer");
        let number = u32::try_from(end).unwrap();
        let mut expected = vec![
            0xd101_43ff, // sub sp, sp, #80
            0xa900_07e0, // stp x0, x1, [sp]
            0xa901_0fe2,
            0xa902_17e4,
            0xa903_1fe6, // stp x6, x7, [sp, #48]
            0x2d08_07e0,
            0x2d09_0fe2, // stp s2, s3, [sp, #72]
            0x5280_0008 + (number << 5),
            0x72ac_4f08, // movk w8, #0x6278, lsl #16
            0x9100_03e0, // mov x0, sp
            0xd400_0001,
            0x9101_43ff, // add sp, sp, #80
        ];
        let shared = expected.clone();
        expected.resize(16, asm::RET);
        assert_eq!(stub(end, 0x1000, 0x40), expected);
        // Those that find others add where the functions are.
        let find = stub(index("vkGetDeviceProcAddr"), 0x100, 0x100 + 52 - 64);
        assert_eq!(find[9..12], shared[9..]);
        // cbz x0, .+12; adr x1, .-64; add x0, x0, x1; ret
        assert_eq!(
            find[12..],
            [0xb400_0060, 0x10ff_fe01, 0x8b01_0000, asm::RET]
        );
        assert_eq!(asm::adr_back(1, 1 << 20, 0), 0x1080_0001);
    }
}
