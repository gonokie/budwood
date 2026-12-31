//! Copies a call's arguments from the guest to the host, and its results
//! back.
//!
//! What the host reads is a copy, checked as it is made: a program that
//! changes its memory during a call changes nothing the host sees. Counts
//! are read from the copies for the same reason, so that the host finds as
//! many items as were copied.

use std::collections::BTreeMap;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::driver::OWN;
use crate::host::Arguments;
use crate::registry::{Object, STRUCTS};
use crate::table::{Function, Kind, Len, Param, Struct, To};
use crate::template::Entry;

/// The most one call may copy: far more than programs pass in one.
const MOST: usize = 64 << 20;
/// How deep a structure's chain may go, with the chains of the structures
/// that those in it point to. Structures nest endlessly in no other way.
const DEEPEST: usize = 64;
/// The longest string.
const LONGEST: usize = 4096;

/// The extension that budwood answers itself, so that the host's library
/// must not be asked to enable it, and one to ask for in its place: part of
/// every Vulkan since 1.1.
const HARMLESS: &[u8] = b"VK_KHR_maintenance1\0";

/// `VkWriteDescriptorSet`'s `sType`, and where its descriptors' type is.
const WRITE_DESCRIPTOR_SET: u32 = 35;
const DESCRIPTOR_TYPE: usize = 36;
/// Where its set is.
const DESCRIPTOR_SET: usize = 16;
/// Its pointers to images, buffers and texel buffers.
const DESCRIPTORS: [usize; 3] = [40, 48, 56];
/// Where a `VkDescriptorImageInfo` has its sampler, and its view.
const SAMPLER: usize = 0;
const VIEW: usize = 8;

/// `VkDescriptorUpdateTemplateCreateInfo`'s `sType`, where it says whether
/// the template is for sets or for command buffers, and what it has for each
/// alone: the layout of the set, and that of the pipeline.
const TEMPLATE: u32 = 1_000_085_000;
const TEMPLATE_TYPE: usize = 32;
const TEMPLATE_LAYOUTS: [usize; 2] = [40, 56];

/// The type of descriptors that are plain bytes.
const INLINE_BYTES: u64 = 1_000_138_000;

/// Which of [`DESCRIPTORS`] a descriptor of type `kind` uses, if any, and
/// which part of a `VkDescriptorImageInfo` it does not.
const fn descriptor(kind: u64) -> (Option<usize>, Option<usize>) {
    match kind {
        // Samplers; images with one; images alone.
        0 => (Some(40), Some(VIEW)),
        1 => (Some(40), None),
        2 | 3 | 10 => (Some(40), Some(SAMPLER)),
        4 | 5 => (Some(56), None),
        6..=9 => (Some(48), None),
        _ => (None, None),
    }
}

/// A program's memory, with its own rights.
pub trait Memory {
    /// Reads `to.len()` bytes at `at`; whether it could.
    fn read(&mut self, at: u64, to: &mut [u8]) -> bool;
    /// Writes `bytes` at `at`; whether it could.
    fn write(&mut self, at: u64, bytes: &[u8]) -> bool;
    /// Memory for objects, of `size` bytes, which starts as 0.
    fn allocate(&mut self, size: u64) -> Option<u64>;
    /// Memory of at least `size` bytes that the host has too, which starts
    /// as 0: where the program has it, and the host.
    fn share(&mut self, size: u64) -> Option<(u64, Box<dyn HostMemory>)>;
    /// Takes the `size` bytes at `at`, from [`Memory::share`], from the
    /// program.
    fn unshare(&mut self, at: u64, size: u64);
    /// The pixels of the graphics buffer whose `native_handle_t` is at
    /// `handle`.
    fn buffer(&mut self, handle: u64) -> Option<Pixels>;
}

/// Memory of a program's, or of several, as the host has it, until dropped.
/// It is on whole pages of the host's.
pub trait HostMemory: Send + std::fmt::Debug {
    /// Where it is, as an address whose provenance is exposed.
    fn address(&self) -> u64;
    /// Its size in bytes.
    fn size(&self) -> u64;
}

/// A graphics buffer's pixels.
#[derive(Debug)]
pub struct Pixels {
    /// Android's number of their format.
    pub format: i32,
    /// The pixels in each row, with those past the buffer's width.
    pub width: u64,
    /// Its height.
    pub height: u64,
    /// Where each plane starts, and the bytes in each of its rows. There is
    /// one, but for a video's: how bright its pixels are, and then their
    /// colours, in one or two.
    pub planes: Vec<(u64, u64)>,
    /// The memory, which starts with the first pixel.
    pub host: Box<dyn HostMemory>,
}

/// A call the program got wrong: a pointer to nothing, an object it does not
/// have, or too much of anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refused;

/// The host's objects, by what the program calls them.
pub trait Handles {
    /// The host's handle of the program's `guest`, if that is a live
    /// `object`.
    fn host(&self, object: Object, guest: u64) -> Option<u64>;
    /// What the program is to call the host's `host`, which came from its
    /// object `parent`.
    fn guest(
        &mut self,
        memory: &mut dyn Memory,
        object: Object,
        host: u64,
        parent: u64,
    ) -> Option<u64>;
}

/// Memory of the host's that a Vulkan function may write.
#[derive(Debug)]
pub(crate) struct Block(Box<[AtomicU64]>);

impl Block {
    pub(crate) fn new(bytes: &[u8]) -> Self {
        // Never empty, so that it has an address.
        let mut words: Vec<AtomicU64> = bytes
            .chunks(8)
            .map(|chunk| {
                let mut word = [0; 8];
                word[..chunk.len()].copy_from_slice(chunk);
                AtomicU64::new(u64::from_ne_bytes(word))
            })
            .collect();
        if words.is_empty() {
            words.push(AtomicU64::new(0));
        }
        Self(words.into())
    }

    pub(crate) fn address(&self) -> u64 {
        self.0.as_ptr().expose_provenance() as u64
    }

    /// The number at `at`, of 32 bits or 64.
    pub(crate) fn number(&self, at: usize, wide: bool) -> u64 {
        number(&self.bytes(usize::MAX), at, wide)
    }

    fn bytes(&self, len: usize) -> Vec<u8> {
        let words = self.0.iter().map(|word| word.load(Ordering::Relaxed));
        let mut bytes: Vec<u8> = words.flat_map(u64::to_ne_bytes).collect();
        bytes.truncate(len);
        bytes
    }
}

/// Something the host may write, for the program.
#[derive(Debug)]
struct Result_ {
    guest: u64,
    block: usize,
    to: To,
    count: usize,
    /// The copy whose number says how many the host wrote, and whether it is
    /// 64 bits.
    wrote: Option<(usize, bool)>,
}

/// What a call has left to do once the host has done it.
#[derive(Debug, Default)]
pub(crate) struct Copies {
    blocks: Vec<Block>,
    results: Vec<Result_>,
    /// As [`Call::passed`].
    pub passed: Vec<(Object, u64)>,
}

impl Copies {
    /// The handles the host wrote, outside structures.
    pub(crate) fn written(&self) -> Vec<u64> {
        let handles = |result: &&Result_| matches!(result.to, To::Handles(..));
        let handles = self.results.iter().filter(handles).flat_map(|result| {
            let block = &self.blocks[result.block];
            (0..result.count).map(|i| block.number(8 * i, true))
        });
        handles.filter(|&handle| handle != 0).collect()
    }
}

/// A call's copies.
pub struct Call<'a> {
    memory: &'a mut dyn Memory,
    handles: &'a mut dyn Handles,
    blocks: Vec<Block>,
    results: Vec<Result_>,
    left: usize,
    /// Where the images of the descriptors being copied have what Vulkan
    /// does not look at.
    unused: Option<usize>,
    /// Whether the descriptors go to a command buffer, and to no set.
    pushes: bool,
    /// The program's names of the objects it passed itself, in order.
    pub passed: Vec<(Object, u64)>,
    /// And of those it was given.
    pub made: Vec<(Object, u64)>,
}

impl std::fmt::Debug for Call<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Call")
            .field("blocks", &self.blocks)
            .field("results", &self.results)
            .finish_non_exhaustive()
    }
}

/// The number at `at`, of 32 bits or 64.
fn number(bytes: &[u8], at: usize, wide: bool) -> u64 {
    if wide {
        u64::from_ne_bytes(bytes[at..at + 8].try_into().expect("8 bytes"))
    } else {
        u32::from_ne_bytes(bytes[at..at + 4].try_into().expect("4 bytes")).into()
    }
}

fn put(bytes: &mut [u8], at: usize, value: u64) {
    bytes[at..at + 8].copy_from_slice(&value.to_ne_bytes());
}

/// What the pointer at `at` in a `VkWriteDescriptorSet` points to.
fn descriptors(at: usize) -> Option<To> {
    let fields = STRUCTS[structure(WRITE_DESCRIPTOR_SET)?].fields;
    fields.iter().find_map(|&(field, kind)| match kind {
        Kind::Pointer(to, _, _) if field == at => Some(to),
        _ => None,
    })
}

/// The structure whose `sType` is `kind`, by its index.
fn structure(kind: u32) -> Option<usize> {
    static KINDS: OnceLock<BTreeMap<u32, usize>> = OnceLock::new();
    let kinds = KINDS.get_or_init(|| {
        let numbered = STRUCTS.iter().enumerate();
        numbered
            .filter_map(|(i, structure)| Some((structure.kind?, i)))
            .collect()
    });
    kinds.get(&kind).copied()
}

impl<'a> Call<'a> {
    /// Copies nothing yet.
    pub fn new(memory: &'a mut dyn Memory, handles: &'a mut dyn Handles) -> Self {
        Self {
            memory,
            handles,
            blocks: Vec::new(),
            results: Vec::new(),
            left: MOST,
            unused: None,
            pushes: false,
            passed: Vec::new(),
            made: Vec::new(),
        }
    }

    /// Goes on with a call that [`Call::leave`] left.
    pub(crate) fn again(
        memory: &'a mut dyn Memory,
        handles: &'a mut dyn Handles,
        copies: Copies,
    ) -> Self {
        Self {
            blocks: copies.blocks,
            results: copies.results,
            passed: copies.passed,
            ..Self::new(memory, handles)
        }
    }

    /// Leaves the call, for another thread to have the host do it.
    pub(crate) fn leave(self) -> Copies {
        Copies {
            blocks: self.blocks,
            results: self.results,
            passed: self.passed,
        }
    }

    /// The program's memory.
    pub(crate) fn memory(&mut self) -> &mut dyn Memory {
        self.memory
    }

    /// The copy that starts at `address`, if it has `len` bytes.
    fn at(&self, address: u64, len: usize) -> Result<&Block, Refused> {
        let block = self.blocks.iter().find(|b| b.address() == address);
        block.filter(|b| len <= 8 * b.0.len()).ok_or(Refused)
    }

    /// The number at `at` in the copy that starts at `address`.
    pub(crate) fn number(&self, address: u64, at: usize, wide: bool) -> Result<u64, Refused> {
        let len = at + if wide { 8 } else { 4 };
        Ok(self.at(address, len)?.number(at, wide))
    }

    /// The NUL-terminated UTF-8 string in the copy that starts at `address`.
    pub(crate) fn string(&self, address: u64) -> Result<String, Refused> {
        let bytes = self.at(address, 1)?.bytes(usize::MAX);
        let len = bytes.iter().position(|&b| b == 0).ok_or(Refused)?;
        String::from_utf8(bytes[..len].to_vec()).map_err(|_| Refused)
    }

    /// Changes it.
    pub(crate) fn set(
        &mut self,
        address: u64,
        at: usize,
        value: u64,
        wide: bool,
    ) -> Result<(), Refused> {
        let len = if wide { 8 } else { 4 };
        let word = &self.at(address, at + len)?.0[at / 8];
        let mut bytes = word.load(Ordering::Relaxed).to_ne_bytes();
        bytes[at % 8..at % 8 + len].copy_from_slice(&value.to_ne_bytes()[..len]);
        word.store(u64::from_ne_bytes(bytes), Ordering::Relaxed);
        Ok(())
    }

    /// Keeps `block` with the copies, and gives its address.
    pub(crate) fn add(&mut self, block: Block) -> u64 {
        let address = block.address();
        self.blocks.push(block);
        address
    }

    /// The host's arguments for `function`, whose parameters the program
    /// gave as `given`: `float`s as their bits.
    pub fn arguments(&mut self, function: &Function, given: &[u64]) -> Result<Arguments, Refused> {
        self.pushes = function.name.starts_with("vkCmdPushDescriptorSet");
        let mut copied = vec![None; given.len()];
        for i in 0..given.len() {
            self.parameter(function.params, given, i, &mut copied)?;
        }
        let mut arguments = Arguments::default();
        let (mut whole, mut floats) = (0, 0);
        for ((&param, &value), copy) in function.params.iter().zip(given).zip(copied) {
            if param == Param::Float {
                arguments.floats[floats] = low(value);
                floats += 1;
                continue;
            }
            arguments.whole[whole] = match param {
                Param::Word => low(value).into(),
                Param::Long => value,
                Param::Handle(object, null) => {
                    self.passed.push((object, value));
                    self.handle(object, null, value)?
                }
                Param::In(..) | Param::Out(..) => {
                    copy.map_or(0, |copy: usize| self.blocks[copy].address())
                }
                Param::Nothing => 0,
                Param::Float | Param::Unknown => return Err(Refused),
            };
            whole += 1;
        }
        Ok(arguments)
    }

    /// Copies what parameter `i` points to, if it is a pointer, after what
    /// says how many that is.
    fn parameter(
        &mut self,
        params: &[Param],
        given: &[u64],
        i: usize,
        copied: &mut [Option<usize>],
    ) -> Result<(), Refused> {
        let (to, len, written, null) = match params[i] {
            Param::In(to, len, null) => (to, len, false, null),
            Param::Out(to, len, null) => (to, len, true, null),
            _ => return Ok(()),
        };
        if copied[i].is_some() || (given[i] == 0 && null) {
            return Ok(());
        }
        let mut wrote = None;
        let count = match len {
            Len::Fixed(count) => count as u64,
            Len::Text => {
                copied[i] = Some(self.text(given[i])?);
                return Ok(());
            }
            Len::Param(other) if params[other] == Param::Word => low(given[other]).into(),
            Len::Param(other) => given[other],
            Len::At(other, wide) => {
                self.parameter(params, given, other, copied)?;
                let block = copied[other].ok_or(Refused)?;
                wrote = Some((block, wide));
                self.blocks[block].number(0, wide)
            }
            Len::Within(other, at) => {
                self.parameter(params, given, other, copied)?;
                let block = copied[other].ok_or(Refused)?;
                self.blocks[block].number(at, false)
            }
            Len::Field(..) => return Err(Refused),
        };
        if given[i] == 0 {
            return if count == 0 { Ok(()) } else { Err(Refused) };
        }
        let results = self.results.len();
        copied[i] = Some(self.copy(given[i], to, count, written, 0)?);
        if written {
            self.results[results].wrote = wrote;
        }
        Ok(())
    }

    fn handle(&self, object: Object, null: bool, guest: u64) -> Result<u64, Refused> {
        if guest == 0 && null {
            return Ok(0);
        }
        self.handles.host(object, guest).ok_or(Refused)
    }

    fn read(&mut self, at: u64, len: usize) -> Result<Vec<u8>, Refused> {
        self.left = self.left.checked_sub(len).ok_or(Refused)?;
        let mut bytes = vec![0; len];
        if self.memory.read(at, &mut bytes) {
            Ok(bytes)
        } else {
            Err(Refused)
        }
    }

    fn keep(&mut self, bytes: &[u8]) -> usize {
        self.blocks.push(Block::new(bytes));
        self.blocks.len() - 1
    }

    /// Copies the descriptors at `at`, which are laid out as `entries` say,
    /// and gives the copy's address. What is between them is copied as it is.
    pub(crate) fn descriptors(&mut self, at: u64, entries: &[Entry]) -> Result<u64, Refused> {
        let mut parts = Vec::with_capacity(entries.len());
        let mut end = 0;
        for entry in entries.iter().filter(|entry| entry.count > 0) {
            let (used, unused) = descriptor(entry.kind);
            let to = match (used, entry.kind) {
                (Some(at), _) => Some(descriptors(at).ok_or(Refused)?),
                (None, INLINE_BYTES) => None,
                (None, _) => return Err(Refused),
            };
            // Of plain bytes, the count is of those, and there is no stride.
            let last = match to {
                Some(to) => (entry.count - 1)
                    .checked_mul(entry.stride)
                    .and_then(|last| last.checked_add(size(to) as u64)),
                None => Some(entry.count),
            };
            let last = last.and_then(|last| last.checked_add(entry.offset));
            end = end.max(last.ok_or(Refused)?);
            // All may be in one place, so what is copied does not bound them.
            let most = entry.count.saturating_mul(to.map_or(1, size) as u64);
            if most > MOST as u64 {
                return Err(Refused);
            }
            parts.extend(to.map(|to| (entry, to, unused)));
        }
        let mut bytes = self.read(at, usize::try_from(end).map_err(|_| Refused)?)?;
        for (entry, to, unused) in parts {
            self.unused = unused;
            for i in 0..entry.count {
                // Within the copy, whose size is a `usize`.
                let at = usize::try_from(entry.offset + i * entry.stride).map_err(|_| Refused)?;
                match to {
                    To::Structs(index) => {
                        let structure = &STRUCTS[index];
                        self.fix(&mut bytes[at..at + structure.size], structure, false, 0)?;
                    }
                    To::Handles(object, null) => {
                        let host = self.handle(object, null, number(&bytes, at, true))?;
                        put(&mut bytes, at, host);
                    }
                    To::Bytes(_) | To::Texts => return Err(Refused),
                }
            }
        }
        let block = self.keep(&bytes);
        Ok(self.blocks[block].address())
    }

    /// Copies the string at `at`, with its NUL.
    fn text(&mut self, at: u64) -> Result<usize, Refused> {
        if at == 0 {
            return Err(Refused);
        }
        let mut text = Vec::new();
        while text.last() != Some(&0) {
            if text.len() == LONGEST {
                return Err(Refused);
            }
            let next = at.checked_add(text.len() as u64).ok_or(Refused)?;
            text.extend(self.read(next, 1)?);
        }
        Ok(self.keep(&text))
    }

    /// Copies `count` of what is at `at`, and gives the block with the copy.
    /// What is `written` is to be copied back. Nothing copied before its own
    /// result is.
    fn copy(
        &mut self,
        at: u64,
        to: To,
        count: u64,
        written: bool,
        depth: usize,
    ) -> Result<usize, Refused> {
        let count = usize::try_from(count).map_err(|_| Refused)?;
        let size = size(to);
        let len = count.checked_mul(size).ok_or(Refused)?;
        let mut bytes = self.read(at, len)?;
        let result = self.results.len();
        if written {
            self.results.push(Result_ {
                guest: at,
                block: 0,
                to,
                count,
                wrote: None,
            });
        }
        match to {
            To::Bytes(_) => {}
            // What was there is not the host's to read.
            To::Handles(..) if written => bytes.fill(0),
            To::Handles(object, null) => {
                for at in (0..len).step_by(8) {
                    let guest = number(&bytes, at, true);
                    self.passed.push((object, guest));
                    put(&mut bytes, at, self.handle(object, null, guest)?);
                }
            }
            To::Structs(index) => {
                for bytes in bytes.chunks_mut(size) {
                    self.fix(bytes, &STRUCTS[index], written, depth)?;
                }
            }
            To::Texts => {
                for at in (0..len).step_by(8) {
                    let mut text = self.text(number(&bytes, at, true))?;
                    let own = |(name, _): &(&str, u32)| {
                        self.blocks[text].bytes(name.len() + 1) == [name.as_bytes(), b"\0"].concat()
                    };
                    if OWN.iter().any(own) {
                        text = self.keep(HARMLESS);
                    }
                    put(&mut bytes, at, self.blocks[text].address());
                }
            }
        }
        let block = self.keep(&bytes);
        if written {
            self.results[result].block = block;
        }
        Ok(block)
    }

    /// Makes `bytes`, a copy of the program's `structure`, the host's.
    fn fix(
        &mut self,
        bytes: &mut [u8],
        structure: &Struct,
        written: bool,
        depth: usize,
    ) -> Result<(), Refused> {
        // What the other kind of template would have may be anything.
        if structure.kind == Some(TEMPLATE) {
            let sets = number(bytes, TEMPLATE_TYPE, false) == 0;
            put(bytes, TEMPLATE_LAYOUTS[usize::from(sets)], 0);
        }
        // So may what a descriptor of another type would, and the set of one
        // that goes to none.
        let active_descriptor = if structure.kind == Some(WRITE_DESCRIPTOR_SET) {
            let (used, unused) = descriptor(number(bytes, DESCRIPTOR_TYPE, false));
            for at in DESCRIPTORS {
                if used != Some(at) {
                    put(bytes, at, 0);
                }
            }
            if self.pushes {
                put(bytes, DESCRIPTOR_SET, 0);
            }
            self.unused = unused;
            used
        } else {
            if structure.name == "VkDescriptorImageInfo"
                && let Some(at) = self.unused
            {
                put(bytes, at, 0);
            }
            None
        };
        for &(at, kind) in structure.fields {
            let value = match kind {
                Kind::Handles(object, null, count) => {
                    for at in (at..at + 8 * count).step_by(8) {
                        let guest = number(bytes, at, true);
                        let host = if written {
                            0
                        } else {
                            self.passed.push((object, guest));
                            self.handle(object, null, guest)?
                        };
                        put(bytes, at, host);
                    }
                    continue;
                }
                Kind::Structs(index, count) => {
                    let inner = &STRUCTS[index];
                    let end = at + inner.size * count;
                    for bytes in bytes[at..end].chunks_mut(inner.size) {
                        self.fix(bytes, inner, written, depth)?;
                    }
                    continue;
                }
                Kind::Next => self.chain(number(bytes, at, true), written, depth + 1)?,
                Kind::Pointer(to, len, null) => {
                    let null = null && active_descriptor != Some(at);
                    self.follow(bytes, at, (to, len, null), false, depth)?
                }
                Kind::Filled(to, len, null) => {
                    self.follow(bytes, at, (to, len, null), true, depth)?
                }
                Kind::Unknown => 0,
            };
            put(bytes, at, value);
        }
        Ok(())
    }

    /// Copies what the pointer at `at` in a structure points to, and gives
    /// the copy's address.
    fn follow(
        &mut self,
        bytes: &[u8],
        at: usize,
        (to, len, null): (To, Len, bool),
        written: bool,
        depth: usize,
    ) -> Result<u64, Refused> {
        let guest = number(bytes, at, true);
        if guest == 0 && null {
            return Ok(0);
        }
        let count = match len {
            Len::Fixed(count) => count as u64,
            Len::Field(at, wide, unit) => unit.items(number(bytes, at, wide)),
            Len::Text => {
                let text = self.text(guest)?;
                return Ok(self.blocks[text].address());
            }
            Len::Param(_) | Len::At(..) | Len::Within(..) => return Err(Refused),
        };
        // Vulkan does not look at a pointer to nothing.
        if count == 0 {
            return Ok(0);
        }
        if guest == 0 {
            return Err(Refused);
        }
        let block = self.copy(guest, to, count, written, depth)?;
        Ok(self.blocks[block].address())
    }

    /// Copies the chain of structures at `at`, but for those the tables do
    /// not have, and gives its address.
    fn chain(&mut self, at: u64, written: bool, depth: usize) -> Result<u64, Refused> {
        if at == 0 {
            return Ok(0);
        }
        if depth > DEEPEST {
            return Err(Refused);
        }
        let start = self.read(at, 16)?;
        let Some(index) = structure(low(number(&start, 0, false))) else {
            return self.chain(number(&start, 8, true), written, depth + 1);
        };
        let block = self.copy(at, To::Structs(index), 1, written, depth)?;
        Ok(self.blocks[block].address())
    }

    /// Copies what the host wrote to the program. New objects come from its
    /// object `parent`.
    pub fn finish(&mut self, parent: u64) -> Result<(), Refused> {
        for result in std::mem::take(&mut self.results) {
            let wrote = result.wrote.map_or(usize::MAX, |(block, wide)| {
                let count = self.blocks[block].number(0, wide);
                usize::try_from(count).unwrap_or(usize::MAX)
            });
            let size = size(result.to);
            let len = result.count.min(wrote) * size;
            let mut bytes = self.blocks[result.block].bytes(len);
            match result.to {
                To::Bytes(_) => {}
                To::Handles(object, _) => {
                    for at in (0..len).step_by(8) {
                        self.name(&mut bytes, at, object, parent)?;
                    }
                }
                To::Structs(index) => {
                    let mut own = vec![0; len];
                    if !self.memory.read(result.guest, &mut own) {
                        return Err(Refused);
                    }
                    for (bytes, own) in bytes.chunks_mut(size).zip(own.chunks(size)) {
                        self.unfix(bytes, own, &STRUCTS[index], parent)?;
                    }
                }
                To::Texts => continue,
            }
            if !self.memory.write(result.guest, &bytes) {
                return Err(Refused);
            }
        }
        Ok(())
    }

    /// Makes the host's handle at `at` the program's.
    fn name(
        &mut self,
        bytes: &mut [u8],
        at: usize,
        object: Object,
        parent: u64,
    ) -> Result<(), Refused> {
        let host = number(bytes, at, true);
        if host != 0 {
            let guest = self.handles.guest(self.memory, object, host, parent);
            let guest = guest.ok_or(Refused)?;
            self.made.push((object, guest));
            put(bytes, at, guest);
        }
        Ok(())
    }

    /// Makes `bytes`, which the host wrote, the program's, with the pointers
    /// it has in `own`.
    fn unfix(
        &mut self,
        bytes: &mut [u8],
        own: &[u8],
        structure: &Struct,
        parent: u64,
    ) -> Result<(), Refused> {
        for &(at, kind) in structure.fields {
            match kind {
                Kind::Handles(object, _, count) => {
                    for at in (at..at + 8 * count).step_by(8) {
                        self.name(bytes, at, object, parent)?;
                    }
                }
                Kind::Structs(index, count) => {
                    let inner = &STRUCTS[index];
                    let all = at..at + inner.size * count;
                    let own = own[all.clone()].chunks(inner.size);
                    for (bytes, own) in bytes[all].chunks_mut(inner.size).zip(own) {
                        self.unfix(bytes, own, inner, parent)?;
                    }
                }
                Kind::Next | Kind::Pointer(..) | Kind::Filled(..) | Kind::Unknown => {
                    bytes[at..at + 8].copy_from_slice(&own[at..at + 8]);
                }
            }
        }
        Ok(())
    }
}

/// The size of one item.
fn size(to: To) -> usize {
    match to {
        To::Bytes(size) => size,
        To::Handles(..) | To::Texts => 8,
        To::Structs(index) => STRUCTS[index].size,
    }
}

/// The low half of a register, which is all a 32-bit argument has.
fn low(value: u64) -> u32 {
    let [a, b, c, d, ..] = value.to_le_bytes();
    u32::from_le_bytes([a, b, c, d])
}
