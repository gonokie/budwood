//! Memory that both a program and the host's Vulkan use: what programs map,
//! and Android's graphics buffers, which its windows and pictures are in.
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
const EXTERNAL_IMAGE_FORMAT_INFO: u32 = 1_000_071_000;
const EXTERNAL_IMAGE_FORMAT: u32 = 1_000_071_001;
const EXTERNAL_MEMORY_BUFFER: u32 = 1_000_072_000;
const EXTERNAL_MEMORY_IMAGE: u32 = 1_000_072_001;
const DEDICATED_ALLOCATE_INFO: u32 = 1_000_127_001;
const HARDWARE_BUFFER_USAGE: u32 = 1_000_129_000;
const HARDWARE_BUFFER_FORMAT: u32 = 1_000_129_002;
const IMPORT_HARDWARE_BUFFER: u32 = 1_000_129_003;
const EXTERNAL_FORMAT: u32 = 1_000_129_005;
const HARDWARE_BUFFER_FORMAT_2: u32 = 1_000_129_006;
const IMPORT_HOST_POINTER: u32 = 1_000_178_000;

/// `VK_EXTERNAL_MEMORY_HANDLE_TYPE_ANDROID_HARDWARE_BUFFER_BIT_ANDROID`.
const HARDWARE_BUFFER: u64 = 0x400;
/// `VK_EXTERNAL_MEMORY_FEATURE_DEDICATED_ONLY_BIT | ..._IMPORTABLE_BIT`: what
/// programs can do with images of hardware buffers.
const IMPORTABLE: u64 = 4;
const DEDICATED_ONLY: u64 = 1;
/// `VK_IMAGE_USAGE_SAMPLED_BIT` and `VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT`,
/// with the `AHARDWAREBUFFER_USAGE_*` of each.
const USAGES: [(u64, u64); 2] = [(4, 0x100), (0x10, 0x200)];

/// Where an `AHardwareBuffer`, which is a `GraphicBuffer`, has its
/// `ANativeWindowBuffer`'s magic number, `_bfr`, and its `native_handle_t`.
const BUFFER_MAGIC: (u64, u64) = (0x10, 0x5f62_6672);
const BUFFER_HANDLE: u64 = 0x70;

/// `VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT`.
const HOST_VISIBLE: u32 = 2;
/// The size of a `VkPhysicalDeviceMemoryProperties`.
const PROPERTIES_SIZE: usize = 520;
/// `VK_PIPELINE_STAGE_ALL_COMMANDS_BIT`.
const ALL_COMMANDS: u32 = 0x1_0000;
/// Android's `YV12`: a video's pixels in three planes.
const YV12: i32 = 0x3231_5659;
/// `VK_SAMPLER_YCBCR_MODEL_CONVERSION_YCBCR_709`,
/// `VK_SAMPLER_YCBCR_RANGE_ITU_NARROW` and `VK_CHROMA_LOCATION_MIDPOINT`.
const MODEL_709: u32 = 2;
const NARROW: u32 = 1;
const MIDPOINT: u32 = 1;
/// `VK_COMPONENT_SWIZZLE_R` and `VK_COMPONENT_SWIZZLE_B`.
const SWIZZLE_R: u32 = 3;
const SWIZZLE_B: u32 = 5;
/// `VK_IMAGE_TILING_LINEAR`.
const LINEAR: u64 = 1;
/// `VK_IMAGE_ASPECT_COLOR_BIT`.
const COLOR: u32 = 1;
/// `VK_IMAGE_ASPECT_PLANE_0_BIT`: the next planes' follow.
const PLANE_0: u32 = 0x10;
/// In a buffer's external format: that Vulkan has none for its pixels.
const NO_FORMAT: u64 = 1 << 32;
/// `VK_FORMAT_X8_D24_UNORM_PACK32` to `VK_FORMAT_D32_SFLOAT_S8_UINT`.
const DEPTH_FORMATS: std::ops::RangeInclusive<u32> = 125..=130;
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
    /// could. The fence comes after all that was submitted before, too.
    pub(crate) fn submit(self, queue: u64, waits: (u64, u32), signal: u64, fence: u64) -> bool {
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

    /// What `physical` can do with linear images of `format`, as
    /// `VkFormatFeatureFlags`.
    pub(crate) fn features(self, physical: u64, format: u32) -> u64 {
        self.all_features(physical, format) & 0xffff_ffff
    }

    /// Whether `physical` can have images of `format`. Metal ends the process
    /// when asked for one of a format that Apple's GPUs know nothing of. For
    /// depth of 24 bits, which they lack too, `MoltenVK` takes another.
    pub(crate) fn has_format(self, physical: u64, format: u32) -> bool {
        DEPTH_FORMATS.contains(&format) || self.all_features(physical, format) != 0
    }

    /// That, and in the upper half what it can do with other images.
    fn all_features(self, physical: u64, format: u32) -> u64 {
        let properties = Block::new(&[0; 16]);
        let asked = [physical, format.into(), properties.address()];
        // SAFETY: the device is a live one, and the block is no smaller than
        // what the function writes.
        unsafe { self.call("vkGetPhysicalDeviceFormatProperties", &asked) };
        properties.number(0, true)
    }

    /// Whether the host has the pixels of `image`, a linear one of `device`,
    /// where every other user of `pixels` does: then, which types of memory
    /// the image can have.
    fn fits(self, device: u64, image: u64, pixels: &Pixels) -> Option<u32> {
        for (plane, &(offset, row)) in (0..).zip(&pixels.planes) {
            let layout = Block::new(&[0; 40]);
            let aspect = if pixels.planes.len() == 1 {
                COLOR
            } else {
                PLANE_0 << plane
            };
            let part = Record::default().int(aspect).int(0).int(0).block();
            let name = "vkGetImageSubresourceLayout";
            let asked = [device, image, part.address(), layout.address()];
            // SAFETY: the image is a live, linear one of the device's, and each
            // structure is of its size.
            unsafe { self.call(name, &asked) }?;
            if (layout.number(0, true), layout.number(16, true)) != (offset, row) {
                return None;
            }
        }
        let requirements = Block::new(&[0; 24]);
        let name = "vkGetImageMemoryRequirements";
        // SAFETY: as above.
        unsafe { self.call(name, &[device, image, requirements.address()]) }?;
        let fits = requirements.number(0, true) <= pixels.host.size();
        fits.then_some(u32::try_from(requirements.number(16, false)).ok()?)
    }

    /// Gives the host's new `image`, of `device`, the memory of `pixels`,
    /// and gives that memory's handle. `types` are those programs may map.
    pub(crate) fn bind(self, device: u64, image: u64, pixels: &Pixels, types: u32) -> Option<u64> {
        let types = self.fits(device, image, pixels)? & types;
        if types == 0 {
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

/// The program's 64 bits at `offset` from `at`.
fn long(memory: &mut dyn Memory, at: u64, offset: u64) -> Result<u64, Refused> {
    let mut bytes = [0; 8];
    let read = memory.read(at.checked_add(offset).ok_or(Refused)?, &mut bytes);
    read.then(|| u64::from_le_bytes(bytes)).ok_or(Refused)
}

/// Where the program has the structure of type `kind` in the chain of the
/// one at `at`, if there is any.
fn chained(memory: &mut dyn Memory, at: u64, kind: u32) -> Result<Option<u64>, Refused> {
    let mut next = at;
    for _ in 0..LONGEST_CHAIN {
        next = long(memory, next, 8)?;
        if next == 0 {
            return Ok(None);
        }
        if long(memory, next, 0)? & 0xffff_ffff == u64::from(kind) {
            return Ok(Some(next));
        }
    }
    Err(Refused)
}

/// Where the copy of the structure of type `kind` is in the chain of the
/// copy at `at`, if there is any.
fn copied(call: &Call<'_>, at: u64, kind: u32) -> Result<Option<u64>, Refused> {
    let mut next = call.number(at, 8, true)?;
    while next != 0 && call.number(next, 0, false)? != u64::from(kind) {
        next = call.number(next, 8, true)?;
    }
    Ok((next != 0).then_some(next))
}

/// The graphics buffer that `vkCreateImage` is to make an image of, if any.
/// The program's `VkImageCreateInfo` is at `at`.
pub(crate) fn pixels(memory: &mut dyn Memory, at: u64) -> Result<Option<Pixels>, Refused> {
    let Some(native) = chained(memory, at, NATIVE_BUFFER)? else {
        return Ok(None);
    };
    let handle = long(memory, native, 16)?;
    memory.buffer(handle).ok_or(Refused).map(Some)
}

/// The pixels of the program's `AHardwareBuffer` at `at`.
fn hardware_buffer(memory: &mut dyn Memory, at: u64) -> Result<Pixels, Refused> {
    let (offset, magic) = BUFFER_MAGIC;
    if long(memory, at, offset)? & 0xffff_ffff != magic {
        return Err(Refused);
    }
    let handle = long(memory, at, BUFFER_HANDLE)?;
    memory.buffer(handle).ok_or(Refused)
}

/// The hardware buffer whose memory `vkAllocateMemory` is to give, if any.
/// The program's `VkMemoryAllocateInfo` is at `at`.
pub(crate) fn imported(memory: &mut dyn Memory, at: u64) -> Result<Option<Pixels>, Refused> {
    let Some(import) = chained(memory, at, IMPORT_HARDWARE_BUFFER)? else {
        return Ok(None);
    };
    let buffer = long(memory, import, 16)?;
    hardware_buffer(memory, buffer).map(Some)
}

/// Has `vkAllocateMemory`, whose arguments are copied, give the memory of
/// `pixels`, for the image it names if it names one. It is to be of one of
/// the `types` that programs may map.
pub(crate) fn take(
    call: &mut Call<'_>,
    host: Host,
    (device, info): (u64, u64),
    pixels: &Pixels,
    types: u32,
) -> Result<(), Refused> {
    let kind = u32::try_from(call.number(info, 24, false)?).map_err(|_| Refused)?;
    let mut types = types;
    if let Some(dedicated) = copied(call, info, DEDICATED_ALLOCATE_INFO)? {
        let image = call.number(dedicated, 16, true)?;
        if image != 0 {
            types &= host.fits(device, image, pixels).ok_or(Refused)?;
        }
    }
    if types.checked_shr(kind).unwrap_or(0) & 1 == 0 {
        return Err(Refused);
    }
    // The host takes no memory for one image only.
    let import = call.add(import(0, pixels.host.as_ref()));
    call.set(info, 8, import, true)?;
    call.set(info, 16, pixels.host.size(), true)
}

/// Vulkan's number for the format of `pixels`, or 0 (`VK_FORMAT_UNDEFINED`).
fn vulkan_format(pixels: &Pixels) -> u32 {
    match pixels.format {
        // A video's: in two planes, or three; or two of 10 bits.
        0x11 | 0x23 => 1_000_156_003,
        0x22 if pixels.planes.len() == 2 => 1_000_156_003,
        YV12 => 1_000_156_002,
        0x36 => 1_000_156_013,
        // RGBA, with and without alpha; and where the program does not say.
        0x1 | 0x2 | 0x22 => 37,
        // RGB.
        0x3 => 23,
        // RGB in 16 bits.
        0x4 => 4,
        // BGRA.
        0x5 => 44,
        // RGBA in 64 bits.
        0x16 => 97,
        // RGBA with 2 bits of alpha.
        0x2b => 64,
        // One component.
        0x38 => 9,
        _ => 0,
    }
}

/// `vkGetAndroidHardwareBufferPropertiesANDROID`: tells the program, at `to`,
/// what the hardware buffer at `at` is to Vulkan. Its memory is of the
/// `types` that programs may map.
pub(crate) fn describe(
    memory: &mut dyn Memory,
    (host, physical, types): (Host, u64, u32),
    at: u64,
    to: u64,
) -> Result<(), Refused> {
    let pixels = hardware_buffer(memory, at)?;
    let format = vulkan_format(&pixels);
    let features = match format {
        0 => 0,
        _ => host.features(physical, format),
    };
    let about = Record::default().long(pixels.host.size()).int(types);
    let mut write = vec![(to, about)];
    // How to have its colours: they are as they are, and all there; or as most
    // video has them, in high definition's standard and from 16 to 235, each
    // in the middle of its two by two pixels.
    let mut colors = [0; 8];
    if pixels.planes.len() > 1 {
        colors[4..].copy_from_slice(&[MODEL_709, NARROW, MIDPOINT, MIDPOINT]);
    }
    // Red comes before blue, which Vulkan has first.
    if matches!(pixels.format, 0x11 | YV12) {
        (colors[0], colors[2]) = (SWIZZLE_B, SWIZZLE_R);
    }
    let colored = |record: Record| colors.iter().fold(record, |record, &word| record.int(word));
    // The program may name the format in Vulkan's way, or by a number that
    // only the driver knows ([`own_format`]) and that is never 0: Vulkan's.
    let external = match format {
        0 => NO_FORMAT + u64::from(pixels.format.unsigned_abs()),
        _ => format.into(),
    };
    let common = || Record::default().int(format).long(external);
    if let Some(at) = chained(memory, to, HARDWARE_BUFFER_FORMAT)? {
        let features = u32::try_from(features).map_err(|_| Refused)?;
        write.push((at, colored(common().int(features))));
    }
    if let Some(at) = chained(memory, to, HARDWARE_BUFFER_FORMAT_2)? {
        write.push((at, colored(common().long(features))));
    }
    // Each after its type and its pointer to the next.
    let written = |(at, record): (u64, Record)| memory.write(at + 16, &record.0);
    write.into_iter().all(written).then_some(()).ok_or(Refused)
}

/// The image that `vkCreateImageView` is to make a view of, by the program's
/// name. The program's `VkImageViewCreateInfo` is at `at`.
pub(crate) fn viewed(memory: &mut dyn Memory, at: u64) -> Result<u64, Refused> {
    long(memory, at, 24)
}

/// Has a call whose arguments are copied, and whose `info` has a format at
/// `offset`, use the one that the program gives as a hardware buffer's
/// external format, if it does: then, which.
pub(crate) fn own_format(
    call: &mut Call<'_>,
    info: u64,
    offset: usize,
) -> Result<Option<u32>, Refused> {
    let Some(external) = copied(call, info, EXTERNAL_FORMAT)? else {
        return Ok(None);
    };
    let external = call.number(external, 16, true)?;
    if external == 0 {
        return Ok(None);
    }
    let format = u32::try_from(external).map_err(|_| Refused)?;
    call.set(info, offset, external, false)?;
    Ok(Some(format))
}

/// Has `vkCreateImageView`, whose arguments are copied, use `format`, which
/// its image was made with as an external one, if the program names none.
pub(crate) fn view(call: &mut Call<'_>, info: u64, format: u32) -> Result<(), Refused> {
    if call.number(info, 36, false)? == 0 {
        call.set(info, 36, format.into(), false)?;
    }
    Ok(())
}

/// Has `vkCreateImage` or `vkCreateBuffer`, whose arguments are copied, make
/// one that can have the memory of a hardware buffer, if it is to have it.
///
/// The host has the rows of a linear image as budwood has those of buffers.
/// [`take`] makes sure of it, once the program says which buffer it is.
pub(crate) fn prepare(call: &mut Call<'_>, info: u64) -> Result<(), Refused> {
    for kind in [EXTERNAL_MEMORY_IMAGE, EXTERNAL_MEMORY_BUFFER] {
        let Some(external) = copied(call, info, kind)? else {
            continue;
        };
        if call.number(external, 16, false)? & HARDWARE_BUFFER == 0 {
            continue;
        }
        call.set(external, 16, HOST_ALLOCATION.into(), false)?;
        if kind == EXTERNAL_MEMORY_IMAGE {
            if !is_plain(call, info)? {
                return Err(Refused);
            }
            call.set(info, 52, LINEAR, false)?;
        }
    }
    Ok(())
}

/// Has `vkGetPhysicalDeviceImageFormatProperties2`, whose arguments are
/// copied, tell of the images that [`prepare`] makes, if it is asked about
/// images of hardware buffers. Whether it is.
pub(crate) fn ask(call: &mut Call<'_>, info: u64) -> Result<bool, Refused> {
    let Some(external) = copied(call, info, EXTERNAL_IMAGE_FORMAT_INFO)? else {
        return Ok(false);
    };
    if call.number(external, 16, false)? != HARDWARE_BUFFER {
        return Ok(false);
    }
    call.set(external, 16, HOST_ALLOCATION.into(), false)?;
    call.set(info, 24, LINEAR, false)?;
    Ok(true)
}

/// Makes the host's answer to that, at `to`, one about hardware buffers.
pub(crate) fn answer(call: &mut Call<'_>, info: u64, to: u64) -> Result<(), Refused> {
    if let Some(external) = copied(call, to, EXTERNAL_IMAGE_FORMAT)? {
        let can = call.number(external, 16, false)? & IMPORTABLE;
        let features = if can == 0 { 0 } else { can | DEDICATED_ONLY };
        // What can be done; what such memory can be had as; and with.
        call.set(external, 16, features, false)?;
        call.set(external, 20, 0, false)?;
        call.set(external, 24, HARDWARE_BUFFER, false)?;
    }
    if let Some(usage) = copied(call, to, HARDWARE_BUFFER_USAGE)? {
        let asked = call.number(info, 28, false)?;
        let used = USAGES.iter().filter(|(vulkan, _)| asked & vulkan != 0);
        call.set(usage, 16, used.map(|(_, android)| android).sum(), true)?;
    }
    Ok(())
}

/// Whether the image that `vkCreateImage`, whose arguments are copied, is to
/// make has two dimensions, one level, one layer and one sample.
fn is_plain(call: &Call<'_>, info: u64) -> Result<bool, Refused> {
    let one = |at| Ok(call.number(info, at, false)? == 1);
    [20, 36, 40, 44, 48]
        .into_iter()
        .try_fold(true, |all, at| Ok(all && one(at)?))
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
    if !is_plain(call, info)? || width > pixels.width || height > pixels.height {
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
