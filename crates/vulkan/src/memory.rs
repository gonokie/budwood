//! Memory that both a program and the host's Vulkan use: what programs map,
//! and the graphics buffers Android's windows are made of.
//!
//! The host's library cannot put its memory in a program's, so it is the
//! other way about: the memory is made where the program sees it, and
//! Vulkan is given it (`VK_EXT_external_memory_host`). Nothing is copied.

use crate::host::{Arguments, Library};
use crate::marshal::{Block, Call, HostMemory, Memory, Pixels, Refused};
use crate::registry::Object;

/// The extension by which the host's library takes memory.
const HOST_MEMORY: &[u8] = b"VK_EXT_external_memory_host\0";
/// `VK_EXTERNAL_MEMORY_HANDLE_TYPE_HOST_ALLOCATION_BIT_EXT`.
const HOST_ALLOCATION: u32 = 0x80;
/// `VkStructureType`s.
const SUBMIT_INFO: u32 = 4;
const MEMORY_ALLOCATE_INFO: u32 = 5;
const NATIVE_BUFFER: u32 = 1_000_010_000;
const EXTERNAL_MEMORY_IMAGE: u32 = 1_000_072_001;
const IMPORT_HOST_POINTER: u32 = 1_000_178_000;

/// `VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT`.
const HOST_VISIBLE: u32 = 2;
/// The size of a `VkPhysicalDeviceMemoryProperties`.
const PROPERTIES_SIZE: usize = 520;
/// `VK_PIPELINE_STAGE_ALL_COMMANDS_BIT`.
const ALL_COMMANDS: u32 = 0x1_0000;
/// `VK_IMAGE_TILING_LINEAR`.
const LINEAR: u64 = 1;
/// `VK_IMAGE_ASPECT_COLOR_BIT`.
const COLOR: u32 = 1;
/// The longest chain to look for a graphics buffer in.
const LONGEST_CHAIN: usize = 64;

/// A structure as C lays it out.
#[derive(Debug, Default)]
pub(crate) struct Record(Vec<u8>);

impl Record {
    pub(crate) fn int(mut self, value: u32) -> Self {
        self.0.extend(value.to_ne_bytes());
        self
    }

    /// 64 bits, aligned to them.
    pub(crate) fn long(mut self, value: u64) -> Self {
        self.0.resize(self.0.len().next_multiple_of(8), 0);
        self.0.extend(value.to_ne_bytes());
        self
    }

    pub(crate) fn block(&self) -> Block {
        Block::new(&self.0)
    }
}

/// The host's library, for calls of budwood's own.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Host {
    pub(crate) library: Library,
    pub(crate) instance: u64,
}

impl Host {
    /// Calls the host's `name`, if it has it.
    ///
    /// # Safety
    ///
    /// As for [`Library::call`].
    pub(crate) unsafe fn call(self, name: &str, whole: &[u64]) -> Option<u64> {
        let entry = self.library.find(self.instance, name)?;
        let mut arguments = Arguments::default();
        arguments.whole[..whole.len()].copy_from_slice(whole);
        // SAFETY: as the caller promises.
        Some(unsafe { self.library.call(entry, &arguments) })
    }

    /// Which types of memory of `physical` programs may map, by their bits.
    pub(crate) fn mappable(self, physical: u64) -> u32 {
        let properties = Block::new(&[0; PROPERTIES_SIZE]);
        let name = "vkGetPhysicalDeviceMemoryProperties";
        // SAFETY: the device is a live one, and the block is of the size the
        // function writes.
        unsafe { self.call(name, &[physical, properties.address()]) };
        let count = properties.number(0, false).min(32);
        (0..32)
            .filter(|&i| i < count)
            .filter(|&i| {
                let at = 4 + 8 * usize::try_from(i).expect("small");
                properties.number(at, false) & u64::from(HOST_VISIBLE) != 0
            })
            .map(|i| 1 << i)
            .sum()
    }

    /// Submits nothing to `queue` but to wait for the semaphores at `waits`
    /// and signal `signal` and `fence`, those that are not 0. Whether it
    /// could.
    fn submit(self, queue: u64, waits: (u64, u32), signal: u64, fence: u64) -> bool {
        let stages = vec![ALL_COMMANDS; waits.1 as usize];
        let stages: Vec<u8> = stages.iter().flat_map(|s| s.to_ne_bytes()).collect();
        let stages = Block::new(&stages);
        let signals = Block::new(&signal.to_ne_bytes());
        let info = Record::default()
            .int(SUBMIT_INFO)
            .long(0)
            .int(waits.1)
            .long(waits.0)
            .long(stages.address())
            // No commands.
            .int(0)
            .long(0)
            .int((signal != 0).into())
            .long(signals.address())
            .block();
        // SAFETY: the queue, semaphores and fence are live ones of one
        // device, and the structure and what it points to are whole.
        let done = unsafe { self.call("vkQueueSubmit", &[queue, 1, info.address(), fence]) };
        succeeded(done)
    }

    /// Has `semaphore` and `fence` signalled, those that are not 0.
    pub(crate) fn signal(self, queue: u64, semaphore: u64, fence: u64) -> bool {
        self.submit(queue, (0, 0), semaphore, fence)
    }

    /// Waits for the `count` semaphores at `semaphores`, and for all that
    /// `queue` has to do.
    pub(crate) fn settle(self, queue: u64, semaphores: u64, count: u32) -> bool {
        (count == 0 || self.submit(queue, (semaphores, count), 0, 0))
            // SAFETY: the queue is a live one.
            && succeeded(unsafe { self.call("vkQueueWaitIdle", &[queue]) })
    }

    /// Gives the host's new `image`, of `device`, the memory of `pixels`,
    /// and gives that memory's handle. `types` are those programs may map.
    pub(crate) fn bind(self, device: u64, image: u64, pixels: &Pixels, types: u32) -> Option<u64> {
        let layout = Block::new(&[0; 40]);
        let part = Record::default().int(COLOR).int(0).int(0).block();
        let requirements = Block::new(&[0; 24]);
        let name = "vkGetImageSubresourceLayout";
        let asked = [device, image, part.address(), layout.address()];
        // SAFETY: the image is a live, linear one of the device's, and each
        // structure is of its size.
        unsafe { self.call(name, &asked) }?;
        let name = "vkGetImageMemoryRequirements";
        // SAFETY: as above.
        unsafe { self.call(name, &[device, image, requirements.address()]) }?;
        let (offset, row) = (layout.number(0, true), layout.number(16, true));
        let size = requirements.number(0, true);
        let types = u32::try_from(requirements.number(16, false)).ok()? & types;
        // The host must have the pixels where every other user does.
        if offset != 0 || row != pixels.row || size > pixels.host.size() || types == 0 {
            return None;
        }
        let import = import(0, pixels.host.as_ref());
        let info = Record::default()
            .int(MEMORY_ALLOCATE_INFO)
            .long(import.address())
            .long(pixels.host.size())
            .int(types.trailing_zeros())
            .block();
        let made = Block::new(&[0; 8]);
        // SAFETY: the structures are whole, and the memory stays mapped for
        // as long as its owner keeps `pixels`.
        let done = unsafe {
            self.call(
                "vkAllocateMemory",
                &[device, info.address(), 0, made.address()],
            )
        };
        if !succeeded(done) {
            return None;
        }
        let memory = made.number(0, true);
        // SAFETY: both are live, and the memory is large enough.
        let bound = unsafe { self.call("vkBindImageMemory", &[device, image, memory, 0]) };
        if !succeeded(bound) {
            self.free(device, memory);
            return None;
        }
        Some(memory)
    }

    /// Frees `memory` of `device`, which nothing uses any more.
    pub(crate) fn free(self, device: u64, memory: u64) {
        // SAFETY: both are live, and nothing uses the memory after.
        unsafe { self.call("vkFreeMemory", &[device, memory, 0]) };
    }
}

/// Whether a function that gives a `VkResult` gave `VK_SUCCESS`.
pub(crate) fn succeeded(returned: Option<u64>) -> bool {
    returned.is_some_and(|result| result & 0xffff_ffff == 0)
}

/// A `VkImportMemoryHostPointerInfoEXT` for all of `memory`, before `next`.
fn import(next: u64, memory: &dyn HostMemory) -> Block {
    Record::default()
        .int(IMPORT_HOST_POINTER)
        .long(next)
        .int(HOST_ALLOCATION)
        .long(memory.address())
        .block()
}

/// What a program maps of a `VkDeviceMemory`.
#[derive(Debug)]
pub(crate) struct Shared {
    /// Where the program has it.
    pub(crate) at: u64,
    pub(crate) host: Box<dyn HostMemory>,
}

impl Shared {
    /// Where the program finds the `size` bytes from `offset`, if there are
    /// so many. The most a `size` can be is all the rest.
    pub(crate) fn part(&self, offset: u64, size: u64) -> Option<u64> {
        let rest = self
            .host
            .size()
            .checked_sub(offset)
            .filter(|&rest| rest > 0)?;
        (size == u64::MAX || size <= rest).then_some(self.at + offset)
    }
}

/// Has `vkCreateDevice`, whose arguments are copied, enable
/// `VK_EXT_external_memory_host` too.
pub(crate) fn enable(call: &mut Call<'_>, info: u64) -> Result<(), Refused> {
    let count = call.number(info, 48, false)?;
    let names = call.number(info, 56, true)?;
    let mut list = Record::default();
    for i in 0..usize::try_from(count).map_err(|_| Refused)? {
        list = list.long(call.number(names, 8 * i, true)?);
    }
    let name = call.add(Block::new(HOST_MEMORY));
    let list = call.add(list.long(name).block());
    call.set(info, 48, count + 1, false)?;
    call.set(info, 56, list, true)
}

/// Makes the memory `vkAllocateMemory`, whose arguments are copied, asks
/// for, if it is of one of the `types` that programs may map.
pub(crate) fn share(call: &mut Call<'_>, info: u64, types: u32) -> Result<Option<Shared>, Refused> {
    let kind = u32::try_from(call.number(info, 24, false)?).map_err(|_| Refused)?;
    if types.checked_shr(kind).unwrap_or(0) & 1 == 0 {
        return Ok(None);
    }
    let size = call.number(info, 16, true)?;
    let (at, host) = call.memory().share(size).ok_or(Refused)?;
    let next = call.number(info, 8, true)?;
    let import = import(next, host.as_ref());
    let import = call.add(import);
    call.set(info, 8, import, true)?;
    call.set(info, 16, host.size(), true)?;
    Ok(Some(Shared { at, host }))
}

/// The graphics buffer that `vkCreateImage` is to make an image of, if any.
/// The program's `VkImageCreateInfo` is at `at`.
pub(crate) fn pixels(memory: &mut dyn Memory, at: u64) -> Result<Option<Pixels>, Refused> {
    let mut long = |at: u64| {
        let mut bytes = [0; 8];
        let read = memory.read(at, &mut bytes);
        read.then(|| u64::from_le_bytes(bytes)).ok_or(Refused)
    };
    let mut next = at;
    for _ in 0..LONGEST_CHAIN {
        next = long(next.checked_add(8).ok_or(Refused)?)?;
        if next == 0 {
            return Ok(None);
        }
        if long(next)? & 0xffff_ffff == u64::from(NATIVE_BUFFER) {
            let handle = long(next.checked_add(16).ok_or(Refused)?)?;
            return memory.buffer(handle).ok_or(Refused).map(Some);
        }
    }
    Err(Refused)
}

/// Has `vkCreateImage`, whose arguments are copied, make an image that can
/// have the memory of `pixels`.
///
/// Vulkan has no say in how long a linear image's rows are, but those of
/// buffers are whole pixels: so the image is as wide as a row, and nobody
/// draws in what is past the buffer's width.
pub(crate) fn lay(call: &mut Call<'_>, info: u64, pixels: &Pixels) -> Result<(), Refused> {
    let int = |at| call.number(info, at, false);
    let (width, height) = (int(28)?, int(32)?);
    // Two dimensions; one deep, one level, one layer and one sample.
    let plain = int(20)? == 1 && [36, 40, 44, 48].iter().all(|&at| int(at) == Ok(1));
    if !plain || width > pixels.width || height > pixels.height {
        return Err(Refused);
    }
    call.set(info, 28, pixels.width, false)?;
    call.set(info, 52, LINEAR, false)?;
    let external = Record::default()
        .int(EXTERNAL_MEMORY_IMAGE)
        .long(call.number(info, 8, true)?)
        .int(HOST_ALLOCATION)
        .long(0);
    let external = call.add(external.block());
    call.set(info, 8, external, true)
}

/// Which of a process's objects has memory of its own here.
pub(crate) const fn has_memory(object: Object) -> bool {
    matches!(object, Object::DeviceMemory | Object::Image)
}
