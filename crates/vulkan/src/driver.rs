//! What the guest's driver has budwood do, for each process.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use crate::build::{Build, builds};
use crate::host::{Arguments, Entry, Library};
use crate::marshal::{Call, Handles, HostMemory, Memory, Refused};
use crate::memory::{self, Host, Shared, has_memory};
use crate::registry::{EXTENSIONS, FUNCTIONS, Object};
use crate::table::{Function, Gives, Param, To};
use crate::template;
use crate::wait::{Wait, Waits};

/// `VK_SUCCESS`.
const SUCCESS: i32 = 0;
/// The type of `VkPhysicalDevicePortabilitySubsetFeaturesKHR`.
const PORTABILITY_FEATURES: u32 = 1_000_163_000;
/// Where its `triangleFans` is.
const TRIANGLE_FANS: u64 = 68;
/// `VK_INCOMPLETE`.
const INCOMPLETE: i32 = 5;
/// `VK_ERROR_MEMORY_MAP_FAILED`.
const MAP_FAILED: i32 = -5;
/// `VK_ERROR_EXTENSION_NOT_PRESENT`.
const EXTENSION_NOT_PRESENT: i32 = -7;
/// `VK_ERROR_INVALID_EXTERNAL_HANDLE`.
const INVALID_HANDLE: i32 = -1_000_072_003;
/// `VK_ERROR_FORMAT_NOT_SUPPORTED`.
const FORMAT_NOT_SUPPORTED: i32 = -11;
/// `VK_ERROR_UNKNOWN`: what a call gets that Vulkan leaves undefined.
const UNKNOWN: i32 = -13;

/// The newest Vulkan the driver offers, 1.3, with the host's patch.
const NEWEST: u32 = 1 << 22 | 3 << 12 | 0xfff;

/// The size of a `VkExtensionProperties`: a name, then its version.
const EXTENSION_SIZE: usize = 260;
const NAME_SIZE: usize = 256;

/// The extension through which Android's Vulkan loader makes swapchains,
/// which budwood answers itself, and the version of it.
const NATIVE_BUFFER: &str = "VK_ANDROID_native_buffer";
/// The extensions of devices that budwood answers itself, with their
/// versions: that; the one through which programs have images of Android's
/// hardware buffers; and what that needs, by which they say that others use
/// them too, which changes nothing here.
pub(crate) const OWN: [(&str, u32); 3] = [
    (NATIVE_BUFFER, 8),
    ("VK_ANDROID_external_memory_android_hardware_buffer", 5),
    ("VK_EXT_queue_family_foreign", 1),
];
/// `GRALLOC_USAGE_HW_TEXTURE | GRALLOC_USAGE_HW_RENDER`: what a swapchain's
/// buffers are for.
const SWAPCHAIN_USAGE: u32 = 0x100 + 0x200;

/// What the Vulkan loader expects a new object's memory to start with
/// (`HWVULKAN_DISPATCH_MAGIC`), before it puts its own pointer there.
const DISPATCH_MAGIC: u64 = 0x01cd_c0de;
/// The memory of one object the program holds as a pointer.
const CELL_SIZE: u64 = 16;
/// How much of it is allocated at a time.
const CELLS_SIZE: u64 = 0x4000;

/// Where the driver's registers and stack arguments are in what its
/// functions pass: `x0`-`x7`, `s0`-`s3`, then the stack.
pub const FRAME_SIZE: usize = 80;
const FLOATS: usize = 64;

/// An object of a process's.
#[derive(Debug, Clone, Copy)]
struct Owned {
    object: Object,
    host: u64,
    /// The program's name of the object it goes with.
    parent: u64,
}

/// A process's objects, by what the program calls them.
#[derive(Debug, Default)]
struct Objects {
    owned: HashMap<u64, Owned>,
    /// Those that go with each, by its name.
    children: HashMap<u64, HashSet<u64>>,
    /// How many were ever made.
    made: u64,
    /// Where the next object the program holds as a pointer goes, and how
    /// much memory is left there.
    cells: (u64, u64),
}

impl Handles for Objects {
    fn host(&self, object: Object, guest: u64) -> Option<u64> {
        let owned = self.owned.get(&guest)?;
        (owned.object == object).then_some(owned.host)
    }

    fn guest(
        &mut self,
        memory: &mut dyn Memory,
        object: Object,
        host: u64,
        parent: u64,
    ) -> Option<u64> {
        let guest = if object.is_dispatchable() {
            // Vulkan gives these more than once, always the same.
            let same = |(_, owned): &(&u64, &Owned)| owned.object == object && owned.host == host;
            if let Some((&guest, _)) = self.owned.iter().find(same) {
                return Some(guest);
            }
            let (at, left) = self.cells;
            let (at, left) = if left == 0 {
                (memory.allocate(CELLS_SIZE)?, CELLS_SIZE)
            } else {
                (at, left)
            };
            self.cells = (at + CELL_SIZE, left - CELL_SIZE);
            if !memory.write(at, &DISPATCH_MAGIC.to_le_bytes()) {
                return None;
            }
            at
        } else {
            // Past every address.
            (1 << 60) + self.made
        };
        self.made += 1;
        let owned = Owned {
            object,
            host,
            parent,
        };
        self.owned.insert(guest, owned);
        self.children.entry(parent).or_default().insert(guest);
        Some(guest)
    }
}

impl Objects {
    /// Forgets `guest`, and all that went with it; those that more is kept
    /// of here are added to `gone`.
    fn forget(&mut self, guest: u64, gone: &mut Vec<u64>) {
        // Such as 0, which a program may destroy too: instances go with that.
        let Some(owned) = self.owned.remove(&guest) else {
            return;
        };
        if let Some(others) = self.children.get_mut(&owned.parent) {
            others.remove(&guest);
        }
        if has_memory(owned.object) || owned.object == Object::DescriptorUpdateTemplate {
            gone.push(guest);
        }
        self.empty(guest, gone);
    }

    /// Forgets all that goes with `parent`, as [`Objects::forget`] does.
    fn empty(&mut self, parent: u64, gone: &mut Vec<u64>) {
        for child in self.children.remove(&parent).unwrap_or_default() {
            self.forget(child, gone);
        }
    }

    /// The host's `object`, if the program has it, or 0 if it gave none.
    fn optional(&self, object: Object, guest: u64) -> Option<u64> {
        if guest == 0 {
            Some(0)
        } else {
            self.host(object, guest)
        }
    }
}

/// The host's instance that the program's object `guest` came from, or 0 if
/// it is none of `owned`.
fn instance_of(owned: &HashMap<u64, Owned>, mut guest: u64) -> u64 {
    while let Some(own) = owned.get(&guest) {
        if own.object == Object::Instance {
            return own.host;
        }
        guest = own.parent;
    }
    0
}

/// Whether function `name` does what must wait until no pipelines are made
/// with its objects.
fn changes(name: &str) -> bool {
    name.starts_with("vkDestroy") || name == "vkMergePipelineCaches"
}

/// The function `name`, by its index.
fn index(name: &str) -> Option<usize> {
    FUNCTIONS
        .binary_search_by_key(&name, |function| function.name)
        .ok()
}

/// A process's use of Vulkan.
#[derive(Debug)]
pub struct Driver {
    library: Library,
    /// The host's instance that the call is of, for its functions, or 0.
    instance: u64,
    /// The functions looked up, by the instance they are of.
    found: HashMap<(u64, usize), Option<Entry>>,
    objects: Objects,
    /// The memory that programs may map, by its `VkDeviceMemory`.
    shared: HashMap<u64, Shared>,
    /// The graphics buffers that images are of, by the image, with the
    /// host's `VkDeviceMemory` of each.
    buffers: HashMap<u64, (u64, Box<dyn HostMemory>)>,
    /// The hardware buffers whose memory the program has as Vulkan's, by its
    /// `VkDeviceMemory`.
    imports: HashMap<u64, Box<dyn HostMemory>>,
    /// The formats of the images whose program knows them only as external
    /// ones, by the image.
    formats: HashMap<u64, u32>,
    /// How each template of descriptors lays them out, by its
    /// `VkDescriptorUpdateTemplate`.
    templates: HashMap<u64, Vec<template::Entry>>,
    /// What the last call has still to wait for.
    wait: Option<Wait>,
    /// The pipelines being made, by the number of the call.
    builds: HashMap<u64, Arc<Build>>,
    /// The number of the last such call, if it is still to be started.
    build: Option<u64>,
    /// How many there were.
    built: u64,
    /// Those waits and pipelines that go on.
    waits: Arc<Waits>,
}

impl Driver {
    /// A process that has not used `library` yet.
    pub fn new(library: Library) -> Self {
        Self {
            library,
            instance: 0,
            found: HashMap::new(),
            objects: Objects::default(),
            shared: HashMap::new(),
            buffers: HashMap::new(),
            imports: HashMap::new(),
            formats: HashMap::new(),
            templates: HashMap::new(),
            wait: None,
            builds: HashMap::new(),
            build: None,
            built: 0,
            waits: Arc::default(),
        }
    }

    fn host(&self) -> Host {
        Host {
            library: self.library,
            instance: self.instance,
        }
    }

    /// Which types of memory of `device`, by the program's name of it,
    /// programs may map.
    fn mappable(&self, device: u64) -> Option<u32> {
        let physical = self.objects.owned.get(&device)?.parent;
        let physical = self.objects.host(Object::PhysicalDevice, physical)?;
        Some(self.host().mappable(physical))
    }

    /// The index of the function whose name is at `name`, if the driver
    /// offers it for the instance or device `of`, or with neither (0).
    pub fn offered(&mut self, memory: &mut dyn Memory, of: u64, name: u64) -> Option<usize> {
        self.instance = instance_of(&self.objects.owned, of);
        let index = index(&text(memory, name)?)?;
        let whole = !FUNCTIONS[index]
            .params
            .iter()
            .any(|&param| matches!(param, Param::Unknown));
        let whole = whole || template::updates(FUNCTIONS[index].name);
        let own = matches!(
            FUNCTIONS[index].name,
            "vkGetSwapchainGrallocUsageANDROID"
                | "vkAcquireImageANDROID"
                | "vkGetAndroidHardwareBufferPropertiesANDROID"
                | "vkGetMemoryAndroidHardwareBufferANDROID"
                | "vkMapMemory"
                | "vkQueueSignalReleaseImageANDROID"
        );
        (own || whole && self.entry(index).is_some()).then_some(index)
    }

    /// The host's function. Before there is an instance, it has few.
    fn entry(&mut self, index: usize) -> Option<Entry> {
        let (library, instance) = (self.library, self.instance);
        let find = || library.find(instance, FUNCTIONS[index].name);
        *self.found.entry((instance, index)).or_insert_with(find)
    }

    /// Does the function numbered `index`, whose arguments the program left
    /// at `frame`, and gives what it returns.
    pub fn call(&mut self, memory: &mut dyn Memory, index: usize, frame: u64) -> u64 {
        let Some(function) = FUNCTIONS.get(index) else {
            return 0;
        };
        self.done(memory, index, function, frame)
            .unwrap_or(match function.gives {
                Gives::Result => result(UNKNOWN),
                Gives::Nothing | Gives::Value => 0,
            })
    }

    /// What the last call has still to wait for, if anything, before it
    /// returns. The process may go on meanwhile. If it fails, the call gives
    /// [`Driver::failed`] and not what it gave.
    pub fn wait(&mut self) -> Option<Wait> {
        self.wait.take()
    }

    /// The pipelines the last call is to make, if any, before it returns,
    /// and its number. The process may go on meanwhile. What it gives is then
    /// what [`Driver::finish`] does.
    pub fn build(&mut self) -> Option<(u64, Arc<Build>)> {
        let number = self.build.take()?;
        Some((number, Arc::clone(self.builds.get(&number)?)))
    }

    /// Gives the program the pipelines of call `number`, which are made. No
    /// other thread may have them still.
    pub fn finish(&mut self, memory: &mut dyn Memory, number: u64) -> u64 {
        // Gone, if the device is.
        let build = self.builds.remove(&number).and_then(Arc::into_inner);
        let Some((returned, copies)) = build.and_then(Build::take) else {
            return Self::failed();
        };
        // They go with the device, and not with the shaders they are made of,
        // which come before it: programs destroy those once they are made.
        let device = copies.passed.iter().find(|(o, _)| *o == Object::Device);
        let device = device.map_or(0, |&(_, device)| device);
        let finished = Call::again(memory, &mut self.objects, copies).finish(device);
        finished.map_or(Self::failed(), |()| returned & Gives::Result.mask())
    }

    /// Returns once no thread waits for the GPU or makes pipelines.
    fn end_waits(&mut self) {
        // One that nobody took ends as it goes.
        self.wait = None;
        self.builds.clear();
        self.waits.end();
    }

    /// What a call gives that could not be done.
    pub fn failed() -> u64 {
        result(UNKNOWN)
    }

    fn done(
        &mut self,
        memory: &mut dyn Memory,
        index: usize,
        function: &Function,
        frame: u64,
    ) -> Option<u64> {
        let given = given(memory, function, frame)?;
        self.instance = match function.params.first() {
            Some(Param::Handle(..)) => instance_of(&self.objects.owned, given[0]),
            _ => 0,
        };
        match function.name {
            "vkEnumerateInstanceExtensionProperties" => {
                return self.extensions(memory, index, 0, &given);
            }
            "vkEnumerateDeviceExtensionProperties" => {
                let device = self.objects.host(Object::PhysicalDevice, given[0])?;
                return self.extensions(memory, index, device, &given[1..]);
            }
            "vkGetSwapchainGrallocUsageANDROID" => {
                let written = memory.write(given[3], &SWAPCHAIN_USAGE.to_le_bytes());
                return written.then_some(result(SUCCESS));
            }
            "vkMapMemory" => {
                let [device, of, offset, size, _, to] = *given else {
                    return None;
                };
                self.objects.host(Object::Device, device)?;
                self.objects.host(Object::DeviceMemory, of)?;
                let shared = self.shared.get(&of);
                let Some(at) = shared.and_then(|shared| shared.part(offset, size)) else {
                    return Some(result(MAP_FAILED));
                };
                return memory
                    .write(to, &at.to_le_bytes())
                    .then_some(result(SUCCESS));
            }
            // The program always has the memory, and what either writes there
            // the other sees.
            "vkUnmapMemory" => return Some(0),
            "vkFlushMappedMemoryRanges" | "vkInvalidateMappedMemoryRanges" => {
                return Some(result(SUCCESS));
            }
            "vkAcquireImageANDROID" => return self.acquire(&given),
            "vkGetAndroidHardwareBufferPropertiesANDROID" => {
                let types = self.mappable(given[0])?;
                let physical = self.objects.owned.get(&given[0])?.parent;
                let physical = self.objects.host(Object::PhysicalDevice, physical)?;
                let about = (self.host(), physical, types);
                let told = memory::describe(memory, about, given[1], given[2]);
                return told.ok().map(|()| result(SUCCESS));
            }
            // Hardware buffers become Vulkan's memory, and none is made of
            // Vulkan's.
            "vkGetMemoryAndroidHardwareBufferANDROID" => {
                return Some(result(INVALID_HANDLE));
            }
            "vkQueueSignalReleaseImageANDROID" => {
                return self.release(memory, function, &given);
            }
            // Nothing may go while a thread waits for it.
            "vkDestroyDevice" | "vkDestroyInstance" if given[0] != 0 => self.end_waits(),
            _ => {}
        }
        let entry = self.entry(index)?;
        if template::updates(function.name) {
            return self.update(memory, entry, template::pushes(function.name), &given);
        }
        let host = self.host();
        let (types, pixels) = match function.name {
            "vkAllocateMemory" => {
                let pixels = memory::imported(memory, given[1]).ok()?;
                (self.mappable(given[0])?, pixels)
            }
            "vkCreateImage" => {
                let pixels = memory::pixels(memory, given[1]).ok()?;
                (self.mappable(given[0])?, pixels)
            }
            _ => (0, None),
        };
        // Which the image has that a view is of, and what it is to be on.
        let (mut format, mut physical) = (None, 0);
        match function.name {
            "vkCreateImageView" if !self.formats.is_empty() => {
                let image = memory::viewed(memory, given[1]).ok()?;
                format = self.formats.get(&image).copied();
            }
            "vkCreateImage" => {
                let parent = self.objects.owned.get(&given[0])?.parent;
                physical = self.objects.host(Object::PhysicalDevice, parent)?;
            }
            _ => {}
        }
        let mut call = Call::new(memory, &mut self.objects);
        let arguments = call.arguments(function, &given).ok()?;
        let info = arguments.whole[1];
        // Validate requested extensions on the copied host structures so a
        // concurrent guest thread cannot swap names after checking.
        let extensions = match function.name {
            "vkCreateInstance" => Some(arguments.whole[0]),
            "vkCreateDevice" => Some(info),
            _ => None,
        };
        if let Some(create) = extensions
            && !known(&call, create).ok()?
        {
            return Some(result(EXTENSION_NOT_PRESENT));
        }
        let (mut shared, mut about_buffers) = (None, false);
        let entries = if template::makes(function.name) {
            Some(template::entries(&call, info).ok()?)
        } else {
            None
        };
        match (function.name, format) {
            ("vkCreateImage", _) => {
                format = memory::own_format(&mut call, info, 24).ok()?;
                let format = u32::try_from(call.number(info, 24, false).ok()?).ok()?;
                if !host.has_format(physical, format) {
                    return Some(result(FORMAT_NOT_SUPPORTED));
                }
            }
            ("vkCreateSamplerYcbcrConversion" | "vkCreateSamplerYcbcrConversionKHR", _) => {
                memory::own_format(&mut call, info, 16).ok()?;
            }
            ("vkCreateImageView", Some(format)) => {
                memory::view(&mut call, info, format).ok()?;
            }
            _ => {}
        }
        match (function.name, &pixels) {
            ("vkCreateDevice", _) => memory::enable(&mut call, info).ok()?,
            ("vkAllocateMemory", None) => {
                shared = memory::share(&mut call, info, types).ok()?;
            }
            ("vkAllocateMemory", Some(pixels)) => {
                let at = (arguments.whole[0], info);
                memory::take(&mut call, host, at, pixels, types).ok()?;
            }
            ("vkCreateImage", Some(pixels)) => memory::lay(&mut call, info, pixels).ok()?,
            ("vkCreateImage" | "vkCreateBuffer", None) => {
                memory::prepare(&mut call, info).ok()?;
            }
            // What one would need that is not made, whose own information is
            // what this has a pointer to.
            (
                "vkGetDeviceImageMemoryRequirements"
                | "vkGetDeviceImageMemoryRequirementsKHR"
                | "vkGetDeviceBufferMemoryRequirements"
                | "vkGetDeviceBufferMemoryRequirementsKHR",
                _,
            ) => {
                let made = call.number(info, 16, true).ok()?;
                memory::prepare(&mut call, made).ok()?;
            }
            (
                "vkGetPhysicalDeviceImageFormatProperties2"
                | "vkGetPhysicalDeviceImageFormatProperties2KHR",
                _,
            ) => about_buffers = memory::ask(&mut call, info).ok()?,
            _ => {}
        }
        if builds(function.name) {
            let build = Build::new(host, (entry, arguments), call.leave(), &self.waits);
            self.built += 1;
            self.builds.insert(self.built, Arc::new(build));
            self.build = Some(self.built);
            return Some(result(SUCCESS));
        }
        if changes(function.name) {
            // The device is what all pipelines are made with.
            let passed = call.passed.iter().filter(|(o, _)| *o != Object::Device);
            for &object in passed {
                self.builds
                    .values()
                    .for_each(|build| build.end_with(object));
            }
        }
        // SAFETY: the function is the host's, and its arguments are of its
        // own objects and of copies that live until `call` goes.
        let returned = unsafe { self.library.call(entry, &arguments) };
        let returned = returned & function.gives.mask();
        if let Some(Shared { at, host }) = &shared
            && returned != 0
        {
            call.memory().unshare(*at, host.size());
            return Some(returned);
        }
        if about_buffers {
            memory::answer(&mut call, info, arguments.whole[2]).ok()?;
        }
        let (mut buffer, mut import) = (None, None);
        if let Some(pixels) = pixels {
            if returned != 0 {
                return Some(returned);
            }
            if function.name == "vkAllocateMemory" {
                import = Some(pixels.host);
            } else {
                let device = arguments.whole[0];
                let image = call.number(arguments.whole[3], 0, true).ok()?;
                let Some(memory) = host.bind(device, image, &pixels, types) else {
                    // SAFETY: both are live, and nothing uses the image after.
                    unsafe { host.call("vkDestroyImage", &[device, image, 0]) };
                    return None;
                };
                buffer = Some((memory, pixels.host));
            }
        }
        // The object a new one goes with: the pool it came from, or the
        // first argument.
        let pool = |(object, _): &&(Object, u64)| {
            matches!(object, Object::CommandPool | Object::DescriptorPool)
        };
        let parent = match call.passed.iter().find(pool) {
            Some(&(_, pool)) => pool,
            None if matches!(function.params.first(), Some(Param::Handle(..))) => given[0],
            None => 0,
        };
        let finished = call.finish(parent);
        let passed = std::mem::take(&mut call.passed);
        if let Some(&(_, made)) = call.made.first() {
            self.shared.extend(shared.map(|shared| (made, shared)));
            self.buffers.extend(buffer.map(|buffer| (made, buffer)));
            self.imports.extend(import.map(|import| (made, import)));
            if function.name == "vkCreateImage" {
                self.formats.extend(format.map(|format| (made, format)));
            }
            self.templates
                .extend(entries.map(|entries| (made, entries)));
        }
        self.after(memory, function, &given, &passed);
        finished.ok()?;
        Some(returned)
    }

    /// `vkAcquireImageANDROID`: a window's image is the program's to draw
    /// in, once its fence is done. budwood makes no fences, so it is already.
    fn acquire(&self, given: &[u64]) -> Option<u64> {
        let [device, image, fence_file, semaphore, fence] = *given else {
            return None;
        };
        self.objects.host(Object::Device, device)?;
        self.objects.host(Object::Image, image)?;
        let semaphore = self.objects.optional(Object::Semaphore, semaphore)?;
        let fence = self.objects.optional(Object::Fence, fence)?;
        if fence_file & 0xffff_ffff != 0xffff_ffff {
            return None;
        }
        let mut owned = self.objects.owned.values();
        let queue = owned.find(|o| o.object == Object::Queue && o.parent == device)?;
        let done = self.host().signal(queue.host, semaphore, fence);
        done.then_some(result(SUCCESS))
    }

    /// `vkQueueSignalReleaseImageANDROID`: the program has drawn in a
    /// window's image. The call returns once it is done ([`Driver::wait`]), so
    /// the program gets no fence to wait for.
    fn release(
        &mut self,
        memory: &mut dyn Memory,
        function: &Function,
        given: &[u64],
    ) -> Option<u64> {
        let host = self.host();
        let mut call = Call::new(memory, &mut self.objects);
        let [queue, count, semaphores, ..] = call.arguments(function, given).ok()?.whole;
        let count = u32::try_from(count).ok()?;
        if count != 0 && semaphores == 0 {
            return None;
        }
        let device = self.objects.owned.get(&given[0])?.parent;
        let device = self.objects.host(Object::Device, device)?;
        let wait = Wait::new(host, device, queue, (semaphores, count), &self.waits)?;
        let written = memory.write(given[4], &(-1i32).to_le_bytes());
        written.then(|| {
            self.wait = Some(wait);
            result(SUCCESS)
        })
    }

    /// `vkUpdateDescriptorSetWithTemplate`, the host's `entry`, of a device,
    /// a set, a template and where the descriptors are; or, if it `pushes`,
    /// `vkCmdPushDescriptorSetWithTemplateKHR`, of a command buffer, a
    /// template, a pipeline's layout, which of its sets, and where they are.
    fn update(
        &mut self,
        memory: &mut dyn Memory,
        entry: Entry,
        pushes: bool,
        given: &[u64],
    ) -> Option<u64> {
        let (&at, objects) = given.split_last()?;
        let kinds = if pushes {
            [
                Object::CommandBuffer,
                Object::DescriptorUpdateTemplate,
                Object::PipelineLayout,
            ]
        } else {
            [
                Object::Device,
                Object::DescriptorSet,
                Object::DescriptorUpdateTemplate,
            ]
        };
        let template = if pushes { objects[1] } else { objects[2] };
        let entries = self.templates.get(&template)?;
        let mut arguments = Arguments::default();
        for ((to, kind), &guest) in arguments.whole.iter_mut().zip(kinds).zip(objects) {
            *to = self.objects.host(kind, guest)?;
        }
        if pushes {
            arguments.whole[3] = objects[3] & 0xffff_ffff;
        }
        let mut call = Call::new(memory, &mut self.objects);
        arguments.whole[objects.len()] = call.descriptors(at, entries).ok()?;
        // SAFETY: the function is the host's, and its arguments are of its
        // own objects and of a copy that lives until `call` goes, with all
        // that the template says is there.
        unsafe { self.library.call(entry, &arguments) };
        Some(0)
    }

    /// What a call to `function` changes here.
    fn after(
        &mut self,
        memory: &mut dyn Memory,
        function: &Function,
        given: &[u64],
        passed: &[(Object, u64)],
    ) {
        let name = function.name;
        if name.starts_with("vkDestroy") || name.starts_with("vkFree") {
            // The last kind of object it takes.
            let last = function.params.iter().rev().find_map(|param| match param {
                Param::Handle(object, _) | Param::In(To::Handles(object, _), _, _) => Some(*object),
                _ => None,
            });
            let mut gone = Vec::new();
            for &(object, guest) in passed {
                if Some(object) == last {
                    self.objects.forget(guest, &mut gone);
                }
            }
            // Nothing more can be freed of a device that is gone.
            let device = self.objects.host(Object::Device, given[0]);
            for guest in gone {
                self.imports.remove(&guest);
                self.formats.remove(&guest);
                self.templates.remove(&guest);
                if let Some(shared) = self.shared.remove(&guest) {
                    memory.unshare(shared.at, shared.host.size());
                }
                if let Some((buffer, _host)) = self.buffers.remove(&guest)
                    && let Some(device) = device
                {
                    self.host().free(device, buffer);
                }
            }
            if name == "vkDestroyInstance" {
                // Another may get its address.
                self.found.retain(|&(of, _), _| of != self.instance);
            }
            return;
        }
        match name {
            "vkResetDescriptorPool" => self.objects.empty(given[1], &mut Vec::new()),
            "vkEnumerateInstanceVersion" => limit(memory, given[0]),
            "vkGetPhysicalDeviceProperties" => limit(memory, given[1]),
            "vkGetPhysicalDeviceProperties2" | "vkGetPhysicalDeviceProperties2KHR" => {
                limit(memory, given[1] + 16);
            }
            "vkGetPhysicalDeviceFeatures2" | "vkGetPhysicalDeviceFeatures2KHR" => {
                without_fans(memory, given[1]);
            }
            _ => {}
        }
    }

    /// `vkEnumerate*ExtensionProperties`: those of the host's that the
    /// driver may offer. `given` is a layer's name, where the count is and
    /// where the extensions go.
    fn extensions(
        &mut self,
        memory: &mut dyn Memory,
        index: usize,
        device: u64,
        given: &[u64],
    ) -> Option<u64> {
        let [layer, count_at, to] = *given else {
            return None;
        };
        let entry = self.entry(index)?;
        // The driver has no layers.
        let host = if layer == 0 {
            self.host_extensions(entry, device)
        } else {
            Vec::new()
        };
        let own = OWN.map(|(name, version)| {
            let mut extension = name.as_bytes().to_vec();
            extension.resize(NAME_SIZE, 0);
            extension.extend(version.to_le_bytes());
            extension
        });
        let mut offered: Vec<&[u8]> = host
            .chunks(EXTENSION_SIZE)
            .filter(|extension| {
                let name = extension[..NAME_SIZE].split(|&b| b == 0).next();
                let name = name.and_then(|name| std::str::from_utf8(name).ok());
                name.is_some_and(|name| EXTENSIONS.contains(&name))
            })
            .collect();
        if layer == 0 && device != 0 {
            offered.extend(own.iter().map(Vec::as_slice));
        }
        let mut count = [0; 4];
        if !memory.read(count_at, &mut count) {
            return None;
        }
        let room = usize::try_from(u32::from_le_bytes(count)).ok()?;
        let given = if to == 0 {
            offered.len()
        } else {
            offered.len().min(room)
        };
        let written = to == 0 || memory.write(to, &offered[..given].concat());
        let count = u32::try_from(given).ok()?;
        if !written || !memory.write(count_at, &count.to_le_bytes()) {
            return None;
        }
        Some(result(if given < offered.len() {
            INCOMPLETE
        } else {
            SUCCESS
        }))
    }

    /// The host's extensions, as `VkExtensionProperties`.
    fn host_extensions(&self, entry: Entry, device: u64) -> Vec<u8> {
        let count = AtomicU32::new(0);
        let ask = |to: u64| {
            let count = count.as_ptr().expose_provenance() as u64;
            let mut arguments = Arguments::default();
            // The instance's function has no device before the layer.
            let own = if device == 0 {
                &mut arguments.whole[..3]
            } else {
                arguments.whole[0] = device;
                &mut arguments.whole[1..4]
            };
            own.copy_from_slice(&[0, count, to]);
            // SAFETY: the device is a live one, and the function writes a
            // count, and no more extensions than it said.
            unsafe { self.library.call(entry, &arguments) }
        };
        ask(0);
        let room = count.load(Ordering::Relaxed) as usize;
        let extensions: Vec<[AtomicU32; EXTENSION_SIZE / 4]> =
            std::iter::repeat_with(|| [const { AtomicU32::new(0) }; EXTENSION_SIZE / 4])
                .take(room)
                .collect();
        ask(extensions.as_ptr().expose_provenance() as u64);
        let given = count.load(Ordering::Relaxed) as usize;
        let words = extensions.iter().take(given).flatten();
        words
            .flat_map(|word| word.load(Ordering::Relaxed).to_ne_bytes())
            .collect()
    }
}

impl Drop for Driver {
    /// Destroys what the process left, the newest first, as Vulkan wants
    /// objects gone before those they came from.
    fn drop(&mut self) {
        self.end_waits();
        let mut owned: Vec<(u64, Owned)> = self.objects.owned.drain().collect();
        let all: HashMap<u64, Owned> = owned.iter().copied().collect();
        for (guest, own) in &owned {
            if own.object == Object::Device {
                self.instance = instance_of(&all, *guest);
                self.destroy("vkDeviceWaitIdle", &[own.host]);
            }
        }
        // Most are numbered past every address, so a device goes after all
        // it made. An instance goes after all else.
        owned.sort_by_key(|&(guest, own)| {
            (own.object == Object::Instance, std::cmp::Reverse(guest))
        });
        for (guest, own) in owned {
            self.instance = instance_of(&all, guest);
            let name = match own.object {
                // Gone with what they came from.
                Object::PhysicalDevice
                | Object::Queue
                | Object::CommandBuffer
                | Object::DescriptorSet => continue,
                Object::DeviceMemory => "vkFreeMemory".to_owned(),
                object => format!("vkDestroy{object:?}"),
            };
            if matches!(own.object, Object::Instance | Object::Device) {
                self.destroy(&name, &[own.host, 0]);
            } else if let Some(parent) = all.get(&own.parent) {
                self.destroy(&name, &[parent.host, own.host, 0]);
                if let Some((buffer, _host)) = self.buffers.remove(&guest) {
                    self.host().free(parent.host, buffer);
                }
            }
        }
    }
}

impl Driver {
    fn destroy(&self, name: &str, whole: &[u64]) {
        // SAFETY: the function takes these: live objects of its kinds, which
        // nothing uses after.
        unsafe { self.host().call(name, whole) };
    }
}

/// The program's arguments of `function`, from its registers and stack at
/// `frame`.
fn given(memory: &mut dyn Memory, function: &Function, frame: u64) -> Option<Vec<u64>> {
    let whole = |param: &&Param| **param != Param::Float;
    let whole = function.params.iter().filter(whole).count();
    let mut bytes = vec![0; FRAME_SIZE + 8 * whole.saturating_sub(8)];
    if !memory.read(frame, &mut bytes) {
        return None;
    }
    let mut whole = (0..FLOATS).step_by(8).chain((FRAME_SIZE..).step_by(8));
    let mut floats = (FLOATS..FRAME_SIZE).step_by(4);
    let mut given = Vec::with_capacity(function.params.len());
    for param in function.params {
        given.push(if *param == Param::Float {
            let at = floats.next()?;
            u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?).into()
        } else {
            let at = whole.next()?;
            u64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?)
        });
    }
    Some(given)
}

/// Whether the driver has every extension in the copied list whose count is at
/// offset 48 of `info`, with the pointer to it next.
fn known(call: &Call<'_>, info: u64) -> Result<bool, Refused> {
    let count = usize::try_from(call.number(info, 48, false)?).map_err(|_| Refused)?;
    if count == 0 {
        return Ok(true);
    }
    let names = call.number(info, 56, true)?;
    for i in 0..count {
        let name = call.string(call.number(names, 8 * i, true)?)?;
        if !EXTENSIONS.contains(&name.as_str()) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// The string at `at`, if it is a name Vulkan could have.
fn text(memory: &mut dyn Memory, at: u64) -> Option<String> {
    let mut text = Vec::new();
    for i in 0..NAME_SIZE as u64 {
        let mut byte = [0];
        if !memory.read(at.checked_add(i)?, &mut byte) {
            return None;
        }
        if byte == [0] {
            return String::from_utf8(text).ok();
        }
        text.extend(byte);
    }
    None
}

/// Lowers the version at `at` to the newest the driver offers.
fn limit(memory: &mut dyn Memory, at: u64) {
    let mut version = [0; 4];
    if memory.read(at, &mut version) {
        let version = u32::from_le_bytes(version).min(NEWEST);
        memory.write(at, &version.to_le_bytes());
    }
}

/// Has the features at `at` say that there are no triangle fans, if they
/// tell. Metal has none, and `MoltenVK` leaves the render pass to make
/// triangles of one, which loses what a pass drew and does not keep.
fn without_fans(memory: &mut dyn Memory, mut at: u64) {
    // No program chains more; one that chains a circle must not hang this.
    for _ in 0..256 {
        let mut head = [0; 16];
        if at == 0 || !memory.read(at, &mut head) {
            return;
        }
        let [a, b, c, d, _, _, _, _, next @ ..] = head;
        if u32::from_le_bytes([a, b, c, d]) == PORTABILITY_FEATURES {
            memory.write(at + TRIANGLE_FANS, &[0; 4]);
            return;
        }
        at = u64::from_le_bytes(next);
    }
}

/// A `VkResult` as a function returns it.
fn result(value: i32) -> u64 {
    value.cast_unsigned().into()
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::ffi::{CStr, c_char, c_void};
    use std::sync::atomic::{AtomicBool, AtomicU64};
    use std::time::Duration;

    use super::*;
    use crate::marshal::Pixels;
    use crate::registry::STRUCTS;
    use crate::table::{Len, Needs};

    /// A program's memory: one range, whose last part is for objects.
    #[derive(Debug)]
    struct Range {
        bytes: Vec<u8>,
        used: usize,
        /// Whether there is no more to share.
        full: bool,
        buffer: Option<(u64, [u64; 3], usize)>,
        /// The number of its format, and the planes after its first.
        video: (i32, Vec<(u64, u64)>),
    }

    /// Memory for the host, which says when it goes.
    #[derive(Debug)]
    struct Lent(Box<[AtomicU64]>);

    impl HostMemory for Lent {
        fn address(&self) -> u64 {
            self.0.as_ptr().expose_provenance() as u64
        }

        fn size(&self) -> u64 {
            8 * self.0.len() as u64
        }
    }

    impl Drop for Lent {
        fn drop(&mut self) {
            ask(format!("unmap {}", self.size()));
        }
    }

    fn lend(size: usize) -> Box<dyn HostMemory> {
        Box::new(Lent((0..size / 8).map(|_| AtomicU64::new(0)).collect()))
    }

    /// Where the program has all memory it shares.
    const SHARED: u64 = 0x7000_0000;

    const BASE: u64 = 0x10_0000;
    const OBJECTS: usize = 0x1_0000;

    impl Range {
        fn at(&self, at: u64, len: usize) -> Option<std::ops::Range<usize>> {
            let start = usize::try_from(at.checked_sub(BASE)?).ok()?;
            let end = start.checked_add(len)?;
            (end <= self.bytes.len()).then_some(start..end)
        }
    }

    impl Memory for Range {
        fn read(&mut self, at: u64, to: &mut [u8]) -> bool {
            self.at(at, to.len())
                .map(|range| to.copy_from_slice(&self.bytes[range]))
                .is_some()
        }

        fn write(&mut self, at: u64, bytes: &[u8]) -> bool {
            self.at(at, bytes.len())
                .map(|range| self.bytes[range].copy_from_slice(bytes))
                .is_some()
        }

        fn allocate(&mut self, size: u64) -> Option<u64> {
            assert_eq!(size, CELLS_SIZE);
            self.bytes.resize(self.bytes.len() + 0x4000, 0);
            Some(BASE + self.bytes.len() as u64 - size)
        }

        fn share(&mut self, size: u64) -> Option<(u64, Box<dyn HostMemory>)> {
            let size = usize::try_from(size).ok()?.next_multiple_of(0x4000);
            (!self.full).then(|| (SHARED, lend(size)))
        }

        fn unshare(&mut self, at: u64, size: u64) {
            ask(format!("unshare {at:x} {size}"));
        }

        fn buffer(&mut self, handle: u64) -> Option<Pixels> {
            let (at, [width, height, row], size) = self.buffer?;
            (at == handle).then(|| Pixels {
                format: self.video.0,
                width,
                height,
                planes: [&[(0, row)], &self.video.1[..]].concat(),
                host: lend(size),
            })
        }
    }

    thread_local! {
        /// What the host's library was asked, by the test on this thread.
        static ASKED: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
        /// The host's instances there are.
        static LIVE: RefCell<Vec<u64>> = const { RefCell::new(Vec::new()) };
    }

    fn ask(what: String) {
        ASKED.with_borrow_mut(|asked| asked.push(what));
    }

    fn asked() -> Vec<String> {
        ASKED.take()
    }

    const INSTANCE: u64 = 0x1000;
    const GPU: u64 = 0x2000;
    const DEVICE: u64 = 0x3000;

    /// Reads a `T` of the copies a call made.
    fn peek<T: Copy>(at: u64) -> T {
        let at = std::ptr::with_exposed_provenance::<T>(usize::try_from(at).unwrap());
        // SAFETY: the driver gives its own copies, of what the functions
        // here are to have.
        unsafe { at.read() }
    }

    fn poke<T>(at: u64, value: T) {
        let at = std::ptr::with_exposed_provenance_mut::<T>(usize::try_from(at).unwrap());
        // SAFETY: as in `peek`.
        unsafe { at.write(value) }
    }

    fn host_text(at: u64) -> String {
        let at = std::ptr::with_exposed_provenance(usize::try_from(at).unwrap());
        // SAFETY: the driver copied a string with its NUL.
        let text = unsafe { CStr::from_ptr(at) };
        text.to_str().unwrap().to_owned()
    }

    extern "C" fn create_instance(info: u64, allocator: u64, to: u64) -> i32 {
        let (count, names) = (peek::<u32>(info + 48), peek::<u64>(info + 56));
        let names: Vec<String> = (0..u64::from(count))
            .map(|i| host_text(peek(names + 8 * i)))
            .collect();
        ask(format!("instance {names:?} {allocator}"));
        let made = LIVE.with_borrow_mut(|live| {
            let free = (INSTANCE..).find(|at| !live.contains(at)).unwrap();
            live.push(free);
            free
        });
        poke(to, made);
        0
    }

    extern "C" fn enumerate(instance: u64, count: u64, to: u64) -> i32 {
        ask(format!("gpus of {instance:x}"));
        if to != 0 && peek::<u32>(count) > 0 {
            poke(to, GPU);
        }
        poke(count, 1u32);
        0
    }

    extern "C" fn properties(gpu: u64, to: u64) {
        assert_eq!(gpu, GPU);
        poke(to, 1u32 << 22 | 2 << 12 | 9);
    }

    extern "C" fn version(to: u64) -> i32 {
        poke(to, 1u32 << 22 | 4 << 12 | 9);
        0
    }

    /// One group, whose last device is the GPU.
    extern "C" fn groups(_: u64, count: u64, to: u64) -> i32 {
        assert_eq!(peek::<u64>(to + 24 + 8 * 31), 0, "not the program's");
        poke(count, 1u32);
        poke(to + 16, 32u32);
        poke(to + 24 + 8 * 31, GPU);
        0
    }

    extern "C" fn reset(_: u64, pool: u64, _: u32) -> i32 {
        ask(format!("reset {pool:x}"));
        0
    }

    extern "C" fn update(_: u64, _: u64, _: u64, size: u64, data: u64) {
        ask(format!("update {size} {}", peek::<u64>(data)));
    }

    /// Fills the first structure's version, and the last word of the next.
    extern "C" fn properties2(_: u64, to: u64) {
        poke(to + 16, 1u32 << 22 | 4 << 12 | 9);
        let next: u64 = peek(to + 8);
        ask(format!("chain {}", peek::<u32>(next)));
        assert_eq!(peek::<u64>(next + 8), 0);
        poke(next + 16, 7u32);
    }

    /// Has every feature there is, in the structure after the first.
    extern "C" fn features2(_: u64, to: u64) {
        let next: u64 = peek(to + 8);
        for at in (16..76).step_by(4) {
            poke(next + at, 1u32);
        }
    }

    extern "C" fn extensions(layer: u64, count: u64, to: u64) -> i32 {
        assert_eq!(layer, 0);
        let names = ["VK_KHR_maintenance1", "VK_EXT_secret", "VK_KHR_multiview"];
        if to != 0 {
            for (i, name) in (0..).zip(names) {
                let at = to + 260 * i;
                for (j, byte) in (0..).zip(name.bytes()) {
                    poke(at + j, byte);
                }
                poke(at + 256, u32::try_from(i).unwrap() + 1);
            }
        }
        poke(count, 3u32);
        0
    }

    extern "C" fn device_extensions(gpu: u64, layer: u64, count: u64, to: u64) -> i32 {
        assert_eq!(gpu, GPU);
        extensions(layer, count, to)
    }

    extern "C" fn create_device(gpu: u64, info: u64, _: u64, to: u64) -> i32 {
        let (count, names) = (peek::<u32>(info + 48), peek::<u64>(info + 56));
        let names: Vec<String> = (0..u64::from(count))
            .map(|i| host_text(peek(names + 8 * i)))
            .collect();
        ask(format!("device of {gpu:x} with {}", names.join(", ")));
        poke(to, DEVICE);
        0
    }

    extern "C" fn create_pool(device: u64, _: u64, _: u64, to: u64) -> i32 {
        ask(format!("pool of {device:x}"));
        poke(to, 0x4000u64);
        0
    }

    extern "C" fn buffers(_: u64, info: u64, to: u64) -> i32 {
        let (pool, count) = (peek::<u64>(info + 16), peek::<u32>(info + 28));
        ask(format!("{count} buffers of {pool:x}"));
        for i in 0..u64::from(count) {
            poke(to + 8 * i, 0x5000 + i);
        }
        0
    }

    extern "C" fn free_buffers(_: u64, pool: u64, count: u32, from: u64) {
        ask(format!("free {count} of {pool:x}: {:x}", peek::<u64>(from)));
    }

    extern "C" fn end(buffer: u64) -> i32 {
        ask(format!("end {buffer:x}"));
        -4
    }

    extern "C" fn wait(device: u64) -> i32 {
        ask(format!("wait {device:x}"));
        0
    }

    extern "C" fn destroy_pool(device: u64, pool: u64, _: u64) {
        ask(format!("destroy pool {pool:x} of {device:x}"));
    }

    extern "C" fn destroy_device(device: u64, _: u64) {
        ask(format!("destroy device {device:x}"));
    }

    extern "C" fn destroy_instance(instance: u64, _: u64) {
        ask(format!("destroy instance {instance:x}"));
        LIVE.with_borrow_mut(|live| live.retain(|&at| at != instance));
    }

    extern "C" fn bias(_: u64, a: f32, b: f32, c: f32) {
        ask(format!("bias {a} {b} {c}"));
    }

    extern "C" fn barrier(
        _: u64,
        source: u32,
        target: u32,
        flags: u32,
        memories: u32,
        memory: u64,
        buffers: u32,
        buffer: u64,
        images: u32,
        image: u64,
    ) {
        ask(format!(
            "barrier {source} {target} {flags} {memories} {} {buffers} {buffer} {images} {}",
            if memories > 0 { peek::<u32>(memory) } else { 0 },
            if images > 0 { peek::<u32>(image) } else { 0 },
        ));
    }

    /// Two types: the GPU's own, and one that programs may map.
    extern "C" fn memories(gpu: u64, to: u64) {
        assert_eq!(gpu, GPU);
        for (i, word) in (0..).zip([2u32, 1, 0, 7, 0]) {
            poke(to + 4 * i, word);
        }
    }

    /// Says what memory it is given, and refuses more than 1 MiB.
    extern "C" fn allocate(_: u64, info: u64, _: u64, to: u64) -> i32 {
        let (size, kind) = (peek::<u64>(info + 16), peek::<u32>(info + 24));
        let next: u64 = peek(info + 8);
        let from = if next == 0 {
            "none".to_owned()
        } else {
            // What is given is there to be written.
            let at = peek::<u64>(next + 24);
            poke(at + size - 8, 1u64);
            let kind = peek::<u32>(next + 16);
            format!("{} {kind:x} {}", peek::<u32>(next), peek::<u64>(next + 8))
        };
        ask(format!("allocate {size} of {kind} from {from}"));
        if size > 1 << 20 {
            return -2;
        }
        poke(to, 0xa000u64);
        0
    }

    extern "C" fn free(device: u64, memory: u64, _: u64) {
        ask(format!("free memory {memory:x} of {device:x}"));
    }

    /// Linear images, and others, of the format.
    extern "C" fn format(gpu: u64, format: u32, to: u64) {
        assert_eq!(gpu, GPU);
        // None, and one that only images that are not linear can have.
        let (linear, other) = match format {
            0 | 23 | 129 => (0, 0),
            157 => (0, 0xffff),
            _ => (0x1000 | format, 0xffff),
        };
        poke(to, linear);
        poke(to + 4, other);
    }

    /// Of host memory, all can be done; of any other, nothing.
    extern "C" fn image_format(_: u64, info: u64, to: u64) -> i32 {
        let kind: u32 = peek(peek::<u64>(info + 8) + 16);
        ask(format!("images {} of {kind:x}", peek::<u32>(info + 24)));
        poke(to + 16, 4096u32);
        let external: u64 = peek(to + 8);
        for (at, can) in [(16, 6u32), (20, 0x80), (24, 0x80)] {
            poke(external + at, if kind == 0x80 { can } else { 0 });
        }
        0
    }

    extern "C" fn create_buffer(_: u64, info: u64, _: u64, to: u64) -> i32 {
        let kind: u32 = peek(peek::<u64>(info + 8) + 16);
        ask(format!("buffer of {kind:x}"));
        poke(to, 0x9000u64);
        0
    }

    extern "C" fn create_image(_: u64, info: u64, _: u64, to: u64) -> i32 {
        let next: u64 = peek(info + 8);
        let external = if next == 0 { 0 } else { peek::<u32>(next + 16) };
        let [width, height, tiling] = [28, 32, 52].map(|at| peek::<u32>(info + at));
        ask(format!("image {width}x{height} {tiling} {external:x}"));
        if width == 13 {
            return -2;
        }
        poke(to, u64::from(width) << 32 | 0xb000);
        0
    }

    /// Images are of 4-byte pixels, tightly. The planes of others start 5000
    /// bytes apart, and each has rows half as long as the one before.
    extern "C" fn layout(_: u64, image: u64, part: u64, to: u64) {
        let (plane, row) = match peek::<u32>(part) {
            1 => (0, 4 * (image >> 32)),
            aspect => {
                let plane = u64::from(aspect.trailing_zeros()) - 4;
                (plane, (image >> 32) >> plane)
            }
        };
        poke(to, 5000 * plane);
        poke(to + 16, row);
    }

    extern "C" fn requirements(_: u64, image: u64, to: u64) {
        poke(to, 4 * 40 * (image >> 32));
        poke(to + 16, 3u32);
    }

    extern "C" fn bind(device: u64, image: u64, memory: u64, at: u64) -> i32 {
        ask(format!("bind {memory:x} {at} of {device:x}"));
        // One that cannot be.
        if image >> 32 == 192 { -1 } else { 0 }
    }

    extern "C" fn create_view(_: u64, info: u64, _: u64, to: u64) -> i32 {
        ask(format!("view as {}", peek::<u32>(info + 36)));
        poke(to, 0xb100u64);
        0
    }

    extern "C" fn create_conversion(_: u64, info: u64, _: u64, to: u64) -> i32 {
        ask(format!("conversion of {}", peek::<u32>(info + 16)));
        poke(to, 0xb200u64);
        0
    }

    extern "C" fn destroy_image(_: u64, image: u64, _: u64) {
        ask(format!("destroy image {:x}", image & 0xffff_ffff));
    }

    extern "C" fn queue(_: u64, _: u32, _: u32, to: u64) {
        poke(to, 0xc000u64);
    }

    extern "C" fn semaphore(_: u64, _: u64, _: u64, to: u64) -> i32 {
        poke(to, 0xd000u64);
        0
    }

    extern "C" fn submit(queue: u64, count: u32, info: u64, fence: u64) -> i32 {
        assert_eq!((peek::<u32>(info), peek::<u32>(info + 40)), (4, 0));
        let list = |count, at| -> Vec<u64> {
            let (count, from) = (peek::<u32>(info + count), peek::<u64>(info + at));
            (0..count.into()).map(|i| peek(from + 8 * i)).collect()
        };
        let (waits, signals) = (list(16, 24), list(56, 64));
        let stages: u64 = peek(info + 32);
        for i in 0..waits.len() as u64 {
            assert_eq!(peek::<u32>(stages + 4 * i), 0x1_0000);
        }
        ask(format!(
            "submit {count} {queue:x} {waits:x?} {signals:x?} {fence:x}"
        ));
        // A fence the host does not like.
        if fence == 0xe001 { -4 } else { 0 }
    }

    extern "C" fn create_fence(device: u64, info: u64, _: u64, to: u64) -> i32 {
        assert_eq!((peek::<u32>(info), peek::<u32>(info + 16)), (8, 0));
        ask(format!("fence of {device:x}"));
        poke(to, 0xf000u64);
        0
    }

    extern "C" fn wait_for(device: u64, count: u32, fences: u64, all: u32, time: u64) -> i32 {
        assert_eq!(count, 1);
        let fence: u64 = peek(fences);
        ask(format!("wait for {fence:x} of {device:x}, {all} {time}"));
        0
    }

    extern "C" fn destroy_fence(device: u64, fence: u64, _: u64) {
        ask(format!("destroy fence {fence:x} of {device:x}"));
    }

    /// Whether pipelines are being made that [`HELD`] holds up.
    static MAKING: AtomicBool = AtomicBool::new(false);
    static HELD: AtomicBool = AtomicBool::new(true);

    extern "C" fn create_module(_: u64, _: u64, _: u64, to: u64) -> i32 {
        poke(to, 0x1_1000u64);
        0
    }

    extern "C" fn create_layout(_: u64, _: u64, _: u64, to: u64) -> i32 {
        poke(to, 0x1_2000u64);
        0
    }

    /// Makes all but those whose stage has flags 2, and those with flags 1
    /// only when they are no longer held up.
    extern "C" fn pipelines(_: u64, _: u64, count: u32, infos: u64, _: u64, to: u64) -> i32 {
        let mut failed = 0;
        for i in 0..u64::from(count) {
            let info = infos + 96 * i;
            assert_eq!(peek::<u64>(info + 48), 0x1_1000);
            assert_eq!(peek::<u64>(to + 8 * i), 0, "not the program's");
            match peek::<u32>(info + 40) {
                1 => {
                    MAKING.store(true, Ordering::SeqCst);
                    while HELD.load(Ordering::SeqCst) {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    MAKING.store(false, Ordering::SeqCst);
                }
                2 => {
                    failed = -13;
                    continue;
                }
                _ => {}
            }
            poke(to + 8 * i, 0x1_3000 + i);
        }
        failed
    }

    extern "C" fn destroy_pipeline(device: u64, pipeline: u64, _: u64) {
        ask(format!("destroy pipeline {pipeline:x} of {device:x}"));
    }

    extern "C" fn create_template(_: u64, info: u64, _: u64, to: u64) -> i32 {
        let (count, layout) = (peek::<u32>(info + 20), peek::<u64>(info + 40));
        ask(format!("template of {count} for {layout:x}"));
        poke(to, 0x7000u64);
        0
    }

    extern "C" fn destroy_template(_: u64, template: u64, _: u64) {
        ask(format!("destroy template {template:x}"));
    }

    /// Tells the first 19 words there are.
    extern "C" fn update_with(device: u64, set: u64, template: u64, data: u64) {
        let words: Vec<u64> = (0..19).map(|i| peek(data + 8 * i)).collect();
        ask(format!("{device:x} {set:x} {template:x} {words:x?}"));
    }

    /// Tells the sets of the descriptors, and their first buffer's.
    extern "C" fn push(commands: u64, point: u32, layout: u64, set: u32, count: u32, at: u64) {
        let writes: Vec<[u64; 2]> = (0..u64::from(count))
            .map(|i| at + 64 * i)
            .map(|at| [peek(at + 16), peek(peek::<u64>(at + 48))])
            .collect();
        ask(format!("{commands:x} {point} {layout:x} {set} {writes:x?}"));
    }

    /// Tells the first word there is.
    extern "C" fn push_with(commands: u64, template: u64, layout: u64, set: u64, data: u64) {
        let word: u64 = peek(data);
        ask(format!(
            "{commands:x} {template:x} {layout:x} {set:x} {word:x}"
        ));
    }

    extern "C" fn told_requirements(_: u64, info: u64, _: u64) {
        let made: u64 = peek(info + 16);
        let external: u32 = peek(peek::<u64>(made + 8) + 16);
        ask(format!("needs of {} {external:x}", peek::<u32>(made + 52)));
    }

    extern "C" fn destroy_module(_: u64, module: u64, _: u64) {
        let making = MAKING.load(Ordering::SeqCst);
        ask(format!("destroy module {module:x}, in use: {making}"));
    }

    unsafe extern "C" fn get(instance: *const c_void, name: *const c_char) -> *const c_void {
        // SAFETY: the driver gives a C string.
        let name = unsafe { CStr::from_ptr(name) }.to_bytes();
        let global = name == b"vkCreateInstance" || name.starts_with(b"vkEnumerateInstance");
        let instance = instance.addr() as u64;
        let live = LIVE.with_borrow(|live| live.contains(&instance));
        assert!(live || instance == 0, "the host would crash");
        // The second has not enabled what groups need.
        let lacks = instance != INSTANCE && name == b"vkEnumeratePhysicalDeviceGroups";
        if !global && !live || lacks {
            return std::ptr::null();
        }
        match name {
            b"vkGetPhysicalDeviceMemoryProperties" => memories as *const c_void,
            b"vkGetPhysicalDeviceFormatProperties" => format as *const c_void,
            b"vkGetPhysicalDeviceImageFormatProperties2" => image_format as *const c_void,
            b"vkCreateBuffer" => create_buffer as *const c_void,
            b"vkCreateImageView" => create_view as *const c_void,
            b"vkCreateSamplerYcbcrConversion" | b"vkCreateSamplerYcbcrConversionKHR" => {
                create_conversion as *const c_void
            }
            b"vkAllocateMemory" => allocate as *const c_void,
            b"vkFreeMemory" => free as *const c_void,
            b"vkCreateImage" => create_image as *const c_void,
            b"vkGetImageSubresourceLayout" => layout as *const c_void,
            b"vkGetImageMemoryRequirements" => requirements as *const c_void,
            b"vkBindImageMemory" => bind as *const c_void,
            b"vkDestroyImage" => destroy_image as *const c_void,
            b"vkGetDeviceQueue" => queue as *const c_void,
            b"vkCreateSemaphore" => semaphore as *const c_void,
            b"vkQueueSubmit" => submit as *const c_void,
            b"vkCreateFence" => create_fence as *const c_void,
            b"vkWaitForFences" => wait_for as *const c_void,
            b"vkDestroyFence" | b"vkDestroyPipelineLayout" => destroy_fence as *const c_void,
            b"vkEnumerateInstanceVersion" => version as *const c_void,
            b"vkEnumeratePhysicalDeviceGroups" => groups as *const c_void,
            b"vkResetDescriptorPool" => reset as *const c_void,
            b"vkCreateDescriptorUpdateTemplate" => create_template as *const c_void,
            b"vkDestroyDescriptorUpdateTemplate" => destroy_template as *const c_void,
            b"vkUpdateDescriptorSetWithTemplate" => update_with as *const c_void,
            b"vkCmdPushDescriptorSetKHR" => push as *const c_void,
            b"vkCmdPushDescriptorSetWithTemplateKHR" => push_with as *const c_void,
            b"vkGetDeviceImageMemoryRequirements" => told_requirements as *const c_void,
            b"vkCmdUpdateBuffer" => update as *const c_void,
            b"vkCreateInstance" => create_instance as *const c_void,
            b"vkEnumeratePhysicalDevices" => enumerate as *const c_void,
            b"vkGetPhysicalDeviceProperties" => properties as *const c_void,
            b"vkGetPhysicalDeviceProperties2" => properties2 as *const c_void,
            b"vkGetPhysicalDeviceFeatures2" => features2 as *const c_void,
            b"vkEnumerateInstanceExtensionProperties" => extensions as *const c_void,
            b"vkEnumerateDeviceExtensionProperties" => device_extensions as *const c_void,
            b"vkCreateDevice" => create_device as *const c_void,
            b"vkCreateCommandPool" => create_pool as *const c_void,
            b"vkAllocateCommandBuffers" => buffers as *const c_void,
            b"vkFreeCommandBuffers" => free_buffers as *const c_void,
            b"vkEndCommandBuffer" => end as *const c_void,
            b"vkDeviceWaitIdle" => wait as *const c_void,
            b"vkDestroyCommandPool" => destroy_pool as *const c_void,
            b"vkDestroyDevice" => destroy_device as *const c_void,
            b"vkDestroyInstance" => destroy_instance as *const c_void,
            b"vkCmdSetDepthBias" => bias as *const c_void,
            b"vkCmdPipelineBarrier" => barrier as *const c_void,
            b"vkCreateShaderModule" => create_module as *const c_void,
            b"vkCreatePipelineLayout" => create_layout as *const c_void,
            b"vkCreateComputePipelines" => pipelines as *const c_void,
            b"vkDestroyPipeline" => destroy_pipeline as *const c_void,
            b"vkDestroyShaderModule" => destroy_module as *const c_void,
            _ => std::ptr::null(),
        }
    }

    /// A program with the driver.
    struct Program {
        memory: Range,
        driver: Driver,
    }

    impl Program {
        fn new() -> Self {
            asked();
            Self {
                memory: Range {
                    bytes: vec![0; OBJECTS],
                    used: 0,
                    full: false,
                    buffer: None,
                    video: (1, Vec::new()),
                },
                driver: Driver::new(Library::with(get)),
            }
        }

        /// Puts `bytes` in memory, 8-byte aligned.
        fn put(&mut self, bytes: &[u8]) -> u64 {
            let at = BASE + self.memory.used as u64;
            self.memory.used = (self.memory.used + bytes.len()).next_multiple_of(8);
            assert!(self.memory.used < OBJECTS && self.memory.write(at, bytes));
            at
        }

        fn words(&mut self, words: &[u64]) -> u64 {
            let bytes: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
            self.put(&bytes)
        }

        fn text(&mut self, text: &str) -> u64 {
            self.put(&[text.as_bytes(), b"\0"].concat())
        }

        fn long(&mut self, at: u64) -> u64 {
            let mut bytes = [0; 8];
            assert!(self.memory.read(at, &mut bytes));
            u64::from_le_bytes(bytes)
        }

        fn word(&mut self, at: u64) -> u32 {
            u32::from_le_bytes(self.long(at).to_le_bytes()[..4].try_into().unwrap())
        }

        /// Calls `name` with whole numbers `args` and `floats`. What the
        /// registers have above 32 bits is not for Vulkan to see.
        fn call_with(&mut self, name: &str, args: &[u64], floats: &[f32]) -> u64 {
            let mut frame = vec![0; FRAME_SIZE + 8 * 3];
            for (i, arg) in args.iter().enumerate() {
                let at = if i < 8 {
                    8 * i
                } else {
                    FRAME_SIZE + 8 * (i - 8)
                };
                frame[at..at + 8].copy_from_slice(&arg.to_le_bytes());
            }
            for (i, float) in floats.iter().enumerate() {
                let at = FLOATS + 4 * i;
                frame[at..at + 4].copy_from_slice(&float.to_le_bytes());
            }
            let frame = self.put(&frame);
            let index = index(name).unwrap();
            self.driver.call(&mut self.memory, index, frame)
        }

        fn call(&mut self, name: &str, args: &[u64]) -> u64 {
            self.call_with(name, args, &[])
        }

        /// A `Vk*CreateInfo` that enables extensions `names`.
        fn info(&mut self, kind: u64, names: &[&str]) -> u64 {
            let names: Vec<u64> = names.iter().map(|name| self.text(name)).collect();
            let list = self.words(&names);
            self.words(&[kind, 0, 0, 0, 0, 0, names.len() as u64, list, 0])
        }

        fn instance(&mut self) -> u64 {
            let (info, to) = (
                self.info(1, &["VK_KHR_get_physical_device_properties2"]),
                self.words(&[0]),
            );
            assert_eq!(self.call("vkCreateInstance", &[info, 0x77, to]), 0);
            self.long(to)
        }

        fn gpu(&mut self, instance: u64) -> u64 {
            let (count, to) = (self.words(&[1]), self.words(&[0]));
            assert_eq!(
                self.call("vkEnumeratePhysicalDevices", &[instance, count, to]),
                0
            );
            self.long(to)
        }

        fn device(&mut self) -> u64 {
            let instance = self.instance();
            let gpu = self.gpu(instance);
            let (info, to) = (self.info(3, &[NATIVE_BUFFER]), self.words(&[0]));
            assert_eq!(self.call("vkCreateDevice", &[gpu, info, 0, to]), 0);
            self.long(to)
        }

        fn pool(&mut self, device: u64) -> u64 {
            let (info, to) = (self.words(&[39, 0, 0]), self.words(&[0]));
            assert_eq!(self.call("vkCreateCommandPool", &[device, info, 0, to]), 0);
            self.long(to)
        }

        /// Two command buffers of `pool`.
        fn buffers(&mut self, device: u64, pool: u64) -> [u64; 2] {
            let info = self.words(&[40, 0, pool, 2 << 32]);
            let to = self.words(&[0, 0]);
            assert_eq!(
                self.call("vkAllocateCommandBuffers", &[device, info, to]),
                0
            );
            [self.long(to), self.long(to + 8)]
        }

        /// Calls for a pipeline of a new shader for each of `flags`. Gives
        /// the shader, and where the pipelines go.
        fn pipelines(&mut self, device: u64, flags: &[u64]) -> (u64, u64) {
            let (info, to) = (self.put(&[0; 48]), self.words(&[0, 0]));
            for (name, kind, to) in [
                ("vkCreateShaderModule", 16u8, to),
                ("vkCreatePipelineLayout", 30, to + 8),
            ] {
                assert!(self.memory.write(info, &[kind]));
                assert_eq!(self.call(name, &[device, info, 0, to]), 0);
            }
            let (module, layout) = (self.long(to), self.long(to + 8));
            let main = self.text("main");
            let infos: Vec<u64> = (flags.iter())
                .flat_map(|flags| {
                    let stage = [18, 0, 0x20 << 32 | flags, module, main, 0];
                    [&[29, 0, 0], &stage[..], &[layout, 0, 0]].concat()
                })
                .collect();
            let (infos, to) = (self.words(&infos), self.words(&vec![7; flags.len()]));
            let args = [device, 0, flags.len() as u64, infos, 0, to];
            assert_eq!(self.call("vkCreateComputePipelines", &args), 0);
            (module, to)
        }

        fn offered(&mut self, of: u64, name: &str) -> bool {
            let name = self.text(name);
            self.driver.offered(&mut self.memory, of, name).is_some()
        }
    }

    #[test]
    fn programs_have_their_own_names_for_objects() {
        let mut p = Program::new();
        let instance = p.instance();
        assert_ne!(instance, INSTANCE);
        // The loader writes over what it finds there.
        assert_eq!(p.long(instance), DISPATCH_MAGIC);
        let gpu = p.gpu(instance);
        assert_eq!(gpu, instance + CELL_SIZE);
        assert_eq!(p.gpu(instance), gpu, "always the same");
        assert_eq!(
            asked(),
            [
                "instance [\"VK_KHR_get_physical_device_properties2\"] 0",
                "gpus of 1000",
                "gpus of 1000",
            ]
        );
        // The host's own handles, and other kinds of object, are nothing.
        for wrong in [INSTANCE, gpu, 0, instance + 1] {
            let count = p.words(&[1]);
            let call = p.call("vkEnumeratePhysicalDevices", &[wrong, count, 0]);
            assert_eq!(call, result(UNKNOWN));
        }
        assert_eq!(asked(), [""; 0]);
    }

    #[test]
    fn pipelines_are_made_without_the_process() {
        let mut p = Program::new();
        let device = p.device();
        let (module, to) = p.pipelines(device, &[0, 2, 0]);
        let (number, build) = p.driver.build().unwrap();
        assert!(p.driver.build().is_none(), "one call's");
        // The program may do anything meanwhile, and has nothing yet.
        p.pool(device);
        build.run();
        assert_eq!([p.long(to), p.long(to + 8)], [7, 7]);
        drop(build);
        asked();
        // Those that were made are its, though not all could be.
        assert_eq!(p.driver.finish(&mut p.memory, number), result(UNKNOWN));
        let made = [p.long(to), p.long(to + 8), p.long(to + 16)];
        assert!(made[0] != made[2] && made[1] == 0);
        for (made, host) in [(made[0], 0x1_3000), (made[2], 0x1_3002)] {
            assert_eq!(p.driver.objects.host(Object::Pipeline, made), Some(host));
        }
        assert_eq!(asked(), [""; 0]);
        // Once.
        assert_eq!(p.driver.finish(&mut p.memory, number), result(UNKNOWN));
        // They go with the device, and stay without their shader.
        p.call("vkDestroyShaderModule", &[device, module, 0]);
        for made in [made[0], made[2]] {
            assert!(p.driver.objects.host(Object::Pipeline, made).is_some());
        }
        p.call("vkDestroyDevice", &[device, 0]);
        assert_eq!(p.driver.objects.host(Object::Pipeline, made[0]), None);

        let device = p.device();
        let (_, to) = p.pipelines(device, &[0]);
        let (number, build) = p.driver.build().unwrap();
        build.run();
        drop(build);
        assert_eq!(p.driver.finish(&mut p.memory, number), 0);
        assert_ne!(p.long(to), 7);
    }

    #[test]
    fn destroying_nothing_destroys_nothing() {
        let mut p = Program::new();
        let device = p.device();
        for (name, given) in [
            ("vkDestroyShaderModule", &[device, 0, 0][..]),
            ("vkFreeMemory", &[device, 0, 0]),
            ("vkDestroyDevice", &[0, 0]),
            ("vkDestroyInstance", &[0, 0]),
        ] {
            p.call(name, given);
            assert!(
                p.driver.objects.host(Object::Device, device).is_some(),
                "{name}"
            );
        }
    }

    #[test]
    fn pipelines_nobody_takes_are_destroyed() {
        let mut p = Program::new();
        let device = p.device();
        p.pipelines(device, &[0, 0]);
        let (number, build) = p.driver.build().unwrap();
        build.run();
        drop(build);
        asked();
        p.call("vkDestroyDevice", &[device, 0]);
        assert_eq!(
            asked(),
            [
                "destroy pipeline 13000 of 3000",
                "destroy pipeline 13001 of 3000",
                "destroy device 3000",
            ]
        );
        assert_eq!(p.driver.finish(&mut p.memory, number), result(UNKNOWN));
        // Nor is there anything of those that were never made.
        let device = p.device();
        p.pipelines(device, &[0]);
        asked();
        p.call("vkDestroyDevice", &[device, 0]);
        assert_eq!(asked(), ["destroy device 3000"]);
    }

    #[test]
    fn a_shader_stays_while_a_pipeline_is_made_with_it() {
        let mut p = Program::new();
        let device = p.device();
        let (module, _) = p.pipelines(device, &[1]);
        let (_, build) = p.driver.build().unwrap();
        let making = std::thread::spawn(move || build.run());
        while !MAKING.load(Ordering::SeqCst) {
            std::thread::yield_now();
        }
        asked();
        // Another object can go.
        let pool = p.pool(device);
        p.call("vkDestroyCommandPool", &[device, pool, 0]);
        assert!(MAKING.load(Ordering::SeqCst));
        asked();
        let freeing = std::thread::spawn(|| {
            std::thread::sleep(Duration::from_millis(50));
            HELD.store(false, Ordering::SeqCst);
        });
        p.call("vkDestroyShaderModule", &[device, module, 0]);
        assert_eq!(asked(), ["destroy module 11000, in use: false"]);
        making.join().unwrap();
        freeing.join().unwrap();
    }

    #[test]
    fn what_changes_objects_waits_for_pipelines() {
        for name in ["vkDestroyShaderModule", "vkMergePipelineCaches"] {
            assert!(changes(name), "{name}");
        }
        for name in ["vkCreateShaderModule", "vkGetPipelineCacheData"] {
            assert!(!changes(name), "{name}");
        }
    }

    #[test]
    fn versions_are_at_most_the_newest_offered() {
        let mut p = Program::new();
        let instance = p.instance();
        let gpu = p.gpu(instance);
        let to = p.put(&[0; 824]);
        p.call("vkGetPhysicalDeviceProperties", &[gpu, to]);
        assert_eq!(p.word(to), 1 << 22 | 2 << 12 | 9, "older as it is");
        p.call("vkEnumerateInstanceVersion", &[to]);
        assert_eq!(p.word(to), 1 << 22 | 3 << 12 | 0xfff);
        asked();
        // A structure the tables lack, then one they have.
        let known = p.words(&[1_000_196_000]);
        p.put(&[0; 528]);
        let next = p.words(&[0x7fff_ffff, known]);
        let mut head = vec![0; 840];
        head[..4].copy_from_slice(&1_000_059_001u32.to_le_bytes());
        head[8..16].copy_from_slice(&next.to_le_bytes());
        let to = p.put(&head);
        p.call("vkGetPhysicalDeviceProperties2", &[gpu, to]);
        assert_eq!(p.word(to + 16), NEWEST);
        assert_eq!(p.long(to + 8), next, "its own pointers");
        assert_eq!(p.word(known + 16), 7);
        assert_eq!(asked(), ["chain 1000196000"]);
    }

    #[test]
    fn there_are_no_triangle_fans() {
        let mut p = Program::new();
        let instance = p.instance();
        let gpu = p.gpu(instance);
        let told = p.words(&[PORTABILITY_FEATURES.into()]);
        p.put(&[0; 72]);
        // After one the tables lack.
        let next = p.words(&[0x7fff_ffff, told]);
        let mut head = vec![0; 240];
        head[..4].copy_from_slice(&1_000_059_000u32.to_le_bytes());
        head[8..16].copy_from_slice(&next.to_le_bytes());
        let to = p.put(&head);
        p.call("vkGetPhysicalDeviceFeatures2", &[gpu, to]);
        let fans = told + TRIANGLE_FANS;
        assert_eq!([fans - 4, fans, fans + 4].map(|at| p.word(at)), [1, 0, 1]);
    }

    #[test]
    fn a_circle_of_features_has_an_end() {
        let mut p = Program::new();
        let at = p.put(&[0; 16]);
        p.memory.write(at + 8, &at.to_le_bytes());
        without_fans(&mut p.memory, at);
    }

    #[test]
    fn only_known_extensions_are_offered() {
        let mut p = Program::new();
        let list = "vkEnumerateInstanceExtensionProperties";
        let count = p.words(&[0]);
        assert_eq!(p.call(list, &[0, count, 0]), 0);
        assert_eq!(p.word(count), 2);
        let to = p.put(&[0xff; 5 * 260]);
        p.memory.write(count, &1u32.to_le_bytes());
        assert_eq!(p.call(list, &[0, count, to]), result(INCOMPLETE));
        assert_eq!((p.word(count), p.word(to + 260)), (1, 0xffff_ffff));
        p.memory.write(count, &3u32.to_le_bytes());
        assert_eq!(p.call(list, &[0, count, to]), 0);
        assert_eq!(
            (p.word(count), p.word(to + 256), p.word(to + 516)),
            (2, 1, 3)
        );
        let name = text(&mut p.memory, to + 260);
        assert_eq!(name.as_deref(), Some("VK_KHR_multiview"));
        let layer = p.text("VK_LAYER_any");
        assert_eq!(p.call(list, &[layer, count, 0]), 0);
        assert_eq!(p.word(count), 0);
        // A device also has Android's.
        let instance = p.instance();
        let gpu = p.gpu(instance);
        let list = "vkEnumerateDeviceExtensionProperties";
        p.memory.write(count, &5u32.to_le_bytes());
        assert_eq!(p.call(list, &[gpu, 0, count, to]), 0);
        for (i, (name, version)) in (2..).zip(OWN) {
            let at = to + 260 * i;
            assert_eq!(text(&mut p.memory, at).as_deref(), Some(name));
            assert_eq!(p.word(at + 256), version);
        }
        assert_eq!(p.word(count), 5);
        assert_eq!(p.call(list, &[gpu, layer, count, 0]), 0);
        assert_eq!(p.word(count), 0);
        assert_eq!(p.call(list, &[instance, 0, count, 0]), result(UNKNOWN));
    }

    #[test]
    fn other_extensions_are_refused() {
        let mut p = Program::new();
        let to = p.words(&[0]);
        let info = p.info(1, &["VK_KHR_multiview", "VK_EXT_secret"]);
        let refused = result(EXTENSION_NOT_PRESENT);
        assert_eq!(p.call("vkCreateInstance", &[info, 0, to]), refused);
        let instance = p.instance();
        let gpu = p.gpu(instance);
        assert_eq!(p.call("vkCreateDevice", &[gpu, info, 0, to]), refused);
        assert_eq!(p.long(to), 0);
        // One that budwood answers is not the host's to enable.
        asked();
        p.device();
        assert_eq!(
            asked().pop().unwrap(),
            "device of 2000 with VK_KHR_maintenance1, VK_EXT_external_memory_host"
        );
    }

    #[test]
    fn functions_are_offered_that_the_host_has() {
        let mut p = Program::new();
        assert!(p.offered(0, "vkCreateInstance") && !p.offered(0, "vkEndCommandBuffer"));
        let device = p.device();
        for name in [
            "vkEndCommandBuffer",
            "vkMapMemory",
            "vkGetSwapchainGrallocUsageANDROID",
            "vkAcquireImageANDROID",
            "vkQueueSignalReleaseImageANDROID",
            "vkUpdateDescriptorSetWithTemplate",
        ] {
            assert!(p.offered(device, name), "{name}");
        }
        // The host's lacks it, though the driver knows it; none is so called.
        for name in ["vkCreateEvent", "vkNothing", ""] {
            assert!(!p.offered(device, name), "{name}");
        }
        assert_eq!(p.driver.offered(&mut p.memory, device, 0), None);
        let unended = p.put(&[b'v'; 300]);
        assert_eq!(p.driver.offered(&mut p.memory, device, unended), None);
    }

    #[test]
    fn instances_have_their_own_functions() {
        let mut p = Program::new();
        let (first, second) = (p.instance(), p.instance());
        let groups = "vkEnumeratePhysicalDeviceGroups";
        assert!(p.offered(first, groups) && !p.offered(second, groups));
        let gpus = "vkEnumeratePhysicalDevices";
        let count = p.words(&[0]);
        assert!(p.offered(second, gpus));
        // The one made last goes: the other goes on.
        assert_eq!(p.call("vkDestroyInstance", &[second, 0]), 0);
        asked();
        assert_eq!(p.call(gpus, &[first, count, 0]), 0);
        assert_eq!(asked(), ["gpus of 1000"]);
        assert!(!p.offered(second, gpus));
        assert_eq!(p.call(gpus, &[second, count, 0]), result(UNKNOWN));
        // Another in its place finds its functions anew, and with none left
        // there are only those that need none.
        let third = p.instance();
        assert!(p.offered(third, gpus));
        for gone in [first, third] {
            assert_eq!(p.call("vkDestroyInstance", &[gone, 0]), 0);
            assert!(!p.offered(gone, gpus));
        }
        assert!(p.offered(0, "vkCreateInstance"));
        assert!(p.driver.found.keys().all(|&(of, _)| of == 0));
    }

    #[test]
    fn budwood_answers_for_android() {
        let mut p = Program::new();
        let device = p.device();
        let to = p.words(&[0]);
        let usage = "vkGetSwapchainGrallocUsageANDROID";
        assert_eq!(p.call(usage, &[device, 37, 16, to]), 0);
        assert_eq!(p.word(to), 0x300);
        assert_eq!(p.call(usage, &[device, 37, 16, 1]), result(UNKNOWN));
    }

    impl Program {
        /// Memory of type `kind`, and what the call gave.
        fn memory(&mut self, device: u64, size: u64, kind: u64) -> (u64, u64) {
            let info = self.words(&[5, 0, size, kind]);
            let to = self.words(&[0]);
            let done = self.call("vkAllocateMemory", &[device, info, 0, to]);
            (self.long(to), done)
        }

        /// Maps `size` bytes of `memory` from `offset`.
        fn map(&mut self, device: u64, memory: u64, offset: u64, size: u64) -> Result<u64, u64> {
            let to = self.words(&[0]);
            let done = self.call("vkMapMemory", &[device, memory, offset, size, 0, to]);
            if done == 0 {
                Ok(self.long(to))
            } else {
                Err(done)
            }
        }

        /// A `width` by `height` image, of the graphics buffer whose handle
        /// is at `handle` if that is not 0, and what the call gave.
        fn image(&mut self, device: u64, (width, height): (u64, u64), handle: u64) -> (u64, u64) {
            let next = match handle {
                0 => 0,
                _ => {
                    let native = self.words(&[1_000_010_000, 0, handle, 0, 0, 0, 0]);
                    // After one that the tables lack.
                    self.words(&[0x7fff_ffff, native])
                }
            };
            // Two dimensions; one deep, one level, layer and sample.
            let info = [
                14,
                next,
                1 << 32,
                37 | width << 32,
                height | 1 << 32,
                1 | 1 << 32,
                1,
                16,
                0,
                0,
                0,
            ];
            let (info, to) = (self.words(&info), self.words(&[0]));
            let done = self.call("vkCreateImage", &[device, info, 0, to]);
            (self.long(to), done)
        }
    }

    #[test]
    fn programs_map_memory_the_host_has_too() {
        let mut p = Program::new();
        let device = p.device();
        asked();
        // The GPU's own is not for programs.
        let (own, done) = p.memory(device, 100, 0);
        assert_eq!(
            (done, asked()),
            (0, vec!["allocate 100 of 0 from none".to_owned()])
        );
        assert_eq!(p.map(device, own, 0, 1), Err(result(MAP_FAILED)));
        // Whole pages of what the program sees.
        let (memory, done) = p.memory(device, 0x4001, 1);
        assert_eq!(done, 0);
        assert_eq!(asked(), ["allocate 32768 of 1 from 1000178000 80 0"]);
        assert_eq!(p.map(device, memory, 0, u64::MAX), Ok(SHARED));
        assert_eq!(p.map(device, memory, 0x100, 0x7f00), Ok(SHARED + 0x100));
        for (offset, size) in [(0x100, 0x7f01), (0x8000, 0), (0x8001, u64::MAX)] {
            let mapped = p.map(device, memory, offset, size);
            assert_eq!(mapped, Err(result(MAP_FAILED)), "{offset} {size}");
        }
        for (device, memory) in [(device, 1), (memory, memory)] {
            assert_eq!(p.map(device, memory, 0, 1), Err(result(UNKNOWN)));
        }
        let call = p.call("vkMapMemory", &[device, memory, 0, 1, 0, 1]);
        assert_eq!(call, result(UNKNOWN), "nowhere to say where");
        // Nothing has to be done for either to see what the other wrote.
        for name in [
            "vkFlushMappedMemoryRanges",
            "vkInvalidateMappedMemoryRanges",
        ] {
            assert_eq!(p.call(name, &[device, 1, 0]), 0);
        }
        p.call("vkUnmapMemory", &[device, memory]);
        assert_eq!(asked(), [""; 0]);
        // The host lets go of it before it goes.
        p.call("vkFreeMemory", &[device, memory, 0]);
        let gone = [
            "free memory a000 of 3000",
            "unshare 70000000 32768",
            "unmap 32768",
        ];
        assert_eq!(asked(), gone);
        assert_eq!(p.map(device, memory, 0, 1), Err(result(UNKNOWN)));
    }

    #[test]
    fn memory_that_cannot_be_had_leaves_nothing() {
        let mut p = Program::new();
        let device = p.device();
        asked();
        // The host's error is the program's to see.
        assert_eq!(p.memory(device, 2 << 20, 1), (0, result(-2)));
        let allocate = "allocate 2097152 of 1 from 1000178000 80 0";
        let gone = [allocate, "unshare 70000000 2097152", "unmap 2097152"];
        assert_eq!(asked(), gone);
        // No such type.
        assert_eq!(p.memory(device, 8, 2).1, 0);
        assert_eq!(p.memory(device, 8, 40).1, 0);
        asked();
        p.memory.full = true;
        assert_eq!(p.memory(device, 8, 1), (0, result(UNKNOWN)));
        assert_eq!(asked(), [""; 0]);
    }

    #[test]
    fn images_of_windows_are_their_graphics_buffers() {
        let mut p = Program::new();
        let device = p.device();
        // 100 by 50 pixels, in rows of 128.
        p.memory.buffer = Some((0x500, [128, 50, 512], 0x8000));
        asked();
        let (image, done) = p.image(device, (100, 50), 0x500);
        assert_eq!(done, 0);
        assert_eq!(
            p.driver.objects.host(Object::Image, image),
            Some(128 << 32 | 0xb000)
        );
        let made = [
            "image 128x50 1 80",
            // Of the type programs may map, though the image may have both.
            "allocate 32768 of 1 from 1000178000 80 0",
            "bind a000 0 of 3000",
        ];
        assert_eq!(asked(), made);
        p.call("vkDestroyImage", &[device, image, 0]);
        let gone = [
            "destroy image b000",
            "free memory a000 of 3000",
            "unmap 32768",
        ];
        assert_eq!(asked(), gone);
        // Other images are only the host's.
        let (image, done) = p.image(device, (100, 50), 0);
        assert_eq!((done, asked()), (0, vec!["image 100x50 0 0".to_owned()]));
        p.call("vkDestroyImage", &[device, image, 0]);
        assert_eq!(asked(), ["destroy image b000"]);
    }

    #[test]
    fn images_that_buffers_cannot_be_are_refused() {
        let mut p = Program::new();
        let device = p.device();
        let mut refused = |buffer, size, handle, expected: &[&str]| {
            p.memory.buffer = Some((0x500, buffer, 0x8000));
            asked();
            let (image, done) = p.image(device, size, handle);
            assert_eq!((image, done), (0, result(UNKNOWN)), "{buffer:?}");
            assert_eq!(asked(), expected, "{buffer:?}");
        };
        // No such buffer; or a smaller one.
        refused([128, 50, 512], (100, 50), 0x501, &[]);
        refused([128, 50, 512], (129, 50), 0x500, &["unmap 32768"]);
        refused([128, 50, 512], (100, 51), 0x500, &["unmap 32768"]);
        // The host would have other rows, or need more.
        let destroy = "destroy image b000";
        refused(
            [128, 50, 1024],
            (100, 50),
            0x500,
            &["image 128x50 1 80", destroy, "unmap 32768"],
        );
        refused(
            [256, 50, 1024],
            (100, 50),
            0x500,
            &["image 256x50 1 80", destroy, "unmap 32768"],
        );
        // It cannot bind it.
        let tried = [
            "image 192x40 1 80",
            "allocate 32768 of 1 from 1000178000 80 0",
            "bind a000 0 of 3000",
            "free memory a000 of 3000",
            destroy,
            "unmap 32768",
        ];
        refused([192, 40, 768], (100, 40), 0x500, &tried);
        // The host's own errors are the program's to see.
        p.memory.buffer = Some((0x500, [13, 50, 52], 0x8000));
        assert_eq!(p.image(device, (13, 50), 0x500), (0, result(-2)));
        assert_eq!(asked(), ["image 13x50 1 80", "unmap 32768"]);
        // An endless chain has no buffer.
        let at = p.words(&[0x7fff_ffff, 0]);
        p.memory.write(at + 8, &at.to_le_bytes());
        let info = p.words(&[14, at, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        let call = p.call("vkCreateImage", &[device, info, 0, info]);
        assert_eq!((call, asked()), (result(UNKNOWN), vec![]));
    }

    #[test]
    fn only_plain_images_are_of_buffers() {
        let mut p = Program::new();
        let device = p.device();
        p.memory.buffer = Some((0x500, [128, 50, 512], 0x8000));
        let native = p.words(&[1_000_010_000, 0, 0x500, 0, 0, 0, 0]);
        let plain = [
            14,
            native,
            1 << 32,
            37 | 100 << 32,
            50 | 1 << 32,
            1 | 1 << 32,
            1,
            16,
            0,
            0,
            0,
        ];
        let mut create = |info: [u64; 11]| {
            let (info, to) = (p.words(&info), p.words(&[0]));
            p.call("vkCreateImage", &[device, info, 0, to])
        };
        assert_eq!(create(plain), 0);
        // Three dimensions, more depth, levels, layers or samples.
        for (at, value) in [
            (2, 2 << 32),
            (4, 50 | 2 << 32),
            (5, 2 | 1 << 32),
            (5, 1 | 2 << 32),
            (6, 4),
        ] {
            let mut other = plain;
            other[at] = value;
            assert_eq!(create(other), result(UNKNOWN), "{at}");
        }
    }

    impl Program {
        /// An `AHardwareBuffer` whose handle is 0x500.
        fn hardware_buffer(&mut self) -> u64 {
            let mut words = [0; 15];
            words[2] = 0x5f62_6672;
            words[14] = 0x500;
            self.words(&words)
        }

        /// An image that is to have the memory of a hardware buffer.
        fn unbound(&mut self, device: u64, width: u64, levels: u64) -> (u64, u64) {
            self.image_of(device, (37, 0), width, levels)
        }

        /// That, of a buffer's external `format`.
        fn external(&mut self, device: u64, format: u64) -> (u64, u64) {
            let format = self.words(&[1_000_129_005, 0, format]);
            self.image_of(device, (0, format), 100, 1)
        }

        /// That, of `format`, with `next` in its chain.
        fn image_of(&mut self, device: u64, of: (u64, u64), width: u64, levels: u64) -> (u64, u64) {
            let (info, to) = (self.image_info(of, width, levels), self.words(&[0]));
            let done = self.call("vkCreateImage", &[device, info, 0, to]);
            (self.long(to), done)
        }

        /// What makes it.
        fn image_info(&mut self, (format, next): (u64, u64), width: u64, levels: u64) -> u64 {
            let external = self.words(&[1_000_072_001, next, 0x400]);
            let (first, second) = (format | width << 32, 50 | 1 << 32);
            self.words(&[
                14,
                external,
                1 << 32,
                first,
                second,
                levels | 1 << 32,
                1,
                4,
                0,
                0,
                0,
            ])
        }

        /// Memory of type `kind` that is the hardware buffer at `buffer`'s,
        /// for `image`.
        fn import(&mut self, device: u64, buffer: u64, image: u64, kind: u64) -> (u64, u64) {
            let import = self.words(&[1_000_129_003, 0, buffer]);
            let dedicated = self.words(&[1_000_127_001, import, image, 0]);
            let (info, to) = (self.words(&[5, dedicated, 7, kind]), self.words(&[0]));
            let done = self.call("vkAllocateMemory", &[device, info, 0, to]);
            (self.long(to), done)
        }
    }

    #[test]
    fn programs_have_images_of_hardware_buffers() {
        let mut p = Program::new();
        let device = p.device();
        p.memory.buffer = Some((0x500, [100, 50, 400], 0x8000));
        let buffer = p.hardware_buffer();
        asked();
        let (image, done) = p.unbound(device, 100, 1);
        assert_eq!((done, asked()), (0, vec!["image 100x50 1 80".to_owned()]));
        // As large as the buffer, whatever the program says.
        let (memory, done) = p.import(device, buffer, image, 1);
        assert_eq!(done, 0);
        assert_eq!(asked(), ["allocate 32768 of 1 from 1000178000 80 0"]);
        // It has the buffer until the program frees it.
        p.call("vkFreeMemory", &[device, memory, 0]);
        assert_eq!(asked(), ["free memory a000 of 3000", "unmap 32768"]);
        // Without an image, as for a buffer of Vulkan's.
        let external = p.words(&[1_000_072_000, 0, 0x400]);
        let (info, to) = (p.words(&[12, external, 0, 64, 1, 0, 0]), p.words(&[0]));
        assert_eq!(p.call("vkCreateBuffer", &[device, info, 0, to]), 0);
        assert_eq!(p.import(device, buffer, 0, 1).1, 0);
        assert_eq!(asked()[0], "buffer of 80");
        // Nothing is made of Vulkan's memory.
        let export = "vkGetMemoryAndroidHardwareBufferANDROID";
        assert!(p.offered(device, export));
        assert_eq!(p.call(export, &[device, 0, 0]), result(INVALID_HANDLE));
    }

    #[test]
    fn memory_that_is_no_images_is_refused() {
        let mut p = Program::new();
        let device = p.device();
        p.memory.buffer = Some((0x500, [100, 50, 400], 0x8000));
        let buffer = p.hardware_buffer();
        // Only a plain image can be a buffer.
        assert_eq!(p.unbound(device, 100, 2), (0, result(UNKNOWN)));
        // The host would have other rows.
        let (wide, _) = p.unbound(device, 104, 1);
        let (image, _) = p.unbound(device, 100, 1);
        // Not of a type that programs may map; or no such buffer.
        let other = p.words(&[0; 15]);
        asked();
        for (buffer, image, kind) in [
            (buffer, wide, 1),
            (buffer, image, 0),
            (buffer, image, 32),
            (other, image, 1),
        ] {
            let refused = (0, result(UNKNOWN));
            assert_eq!(p.import(device, buffer, image, kind), refused);
        }
        assert!(asked().iter().all(|asked| asked == "unmap 32768"));
        // The host's own errors are the program's to see.
        p.memory.buffer = Some((0x500, [100, 50, 400], 0x10_0008));
        let (memory, done) = p.import(device, buffer, image, 1);
        assert_eq!((memory, done), (0, result(-2)));
    }

    #[test]
    fn programs_are_told_what_hardware_buffers_are() {
        let mut p = Program::new();
        let device = p.device();
        p.memory.buffer = Some((0x500, [100, 50, 400], 0x8000));
        let buffer = p.hardware_buffer();
        let about = "vkGetAndroidHardwareBufferPropertiesANDROID";
        assert!(p.offered(device, about));
        let second = p.words(&[1_000_129_006, 0, 9, 9, 9, 9, 9, 9, 9]);
        let first = p.words(&[1_000_129_002, second, 9, 9, 9, 9, 9, 9, 9]);
        let to = p.words(&[1_000_129_001, first, 9, 9]);
        assert_eq!(p.call(about, &[device, buffer, to]), 0);
        // Its size, and the one type that programs may map.
        assert_eq!((p.long(to + 16), p.word(to + 24)), (0x8000, 2));
        // RGBA, which is 37, also as an external format; what linear images
        // can do.
        let mut words = |at| [16, 24, 32, 40, 48, 56, 64].map(|i| p.long(at + i));
        assert_eq!(words(first), [37, 37, 0x1025, 0, 0, 0, 0]);
        assert_eq!(words(second), [37, 37, 0x1025, 0, 0, 0, 0]);
        // The chain is as it was.
        assert_eq!((p.long(to + 8), p.long(first + 8)), (first, second));
        // Pixels that Vulkan has no format for: the program is told of one all
        // the same, of which it can make nothing.
        p.memory.video.0 = 0x99;
        assert_eq!(p.call(about, &[device, buffer, to]), 0);
        assert_eq!(
            [16, 24, 32].map(|i| p.long(first + i)),
            [0, 1 << 32 | 0x99, 0]
        );
        let (_, done) = p.external(device, 1 << 32 | 0x99);
        assert_eq!(done, result(UNKNOWN));
        // Not a buffer.
        let other = p.words(&[0; 15]);
        assert_eq!(p.call(about, &[device, other, to]), result(UNKNOWN));
    }

    #[test]
    fn external_formats_are_vulkans() {
        let mut p = Program::new();
        let device = p.device();
        asked();
        let (image, done) = p.external(device, 1_000_156_003);
        assert_eq!((done, asked()), (0, vec!["image 100x50 1 80".to_owned()]));
        // What it samples that with, and views it as.
        let external = p.words(&[1_000_129_005, 0, 1_000_156_003]);
        let to = p.words(&[0]);
        for name in [
            "vkCreateSamplerYcbcrConversion",
            "vkCreateSamplerYcbcrConversionKHR",
        ] {
            let info = p.words(&[1_000_156_000, external, 0, 0, 0, 0, 0, 0]);
            assert_eq!(p.call(name, &[device, info, 0, to]), 0);
            assert_eq!(asked(), ["conversion of 1000156003"]);
        }
        let view = |p: &mut Program, image, format: u64| {
            let info = [15, 0, 0, image, 1 | format << 32, 0, 0, 1, 1 << 32, 1];
            let info = p.words(&info);
            assert_eq!(p.call("vkCreateImageView", &[device, info, 0, to]), 0);
            asked().pop().unwrap()
        };
        assert_eq!(view(&mut p, image, 0), "view as 1000156003");
        // Unless it says what as.
        assert_eq!(view(&mut p, image, 9), "view as 9");
        // One that has a format of Vulkan's by the program's own word.
        let (other, done) = p.unbound(device, 100, 1);
        assert_eq!(done, 0);
        assert_eq!(view(&mut p, other, 0), "view as 0");
        p.call("vkDestroyImage", &[device, image, 0]);
        assert!(p.driver.formats.is_empty());
        // 0 is no external format.
        assert_eq!(p.external(device, 0).1, result(FORMAT_NOT_SUPPORTED));
    }

    #[test]
    fn images_of_formats_the_host_lacks_are_refused() {
        let mut p = Program::new();
        let device = p.device();
        asked();
        for (format, expected) in [
            (0, FORMAT_NOT_SUPPORTED),
            (23, FORMAT_NOT_SUPPORTED),
            // Of depth, for which the host has another.
            (129, 0),
            // One that linear images cannot have.
            (157, 0),
            (37, 0),
        ] {
            let info = [14, 0, 1 << 32, format | 100 << 32, 50 | 1 << 32];
            let info = [&info[..], &[1 | 1 << 32, 1, 4, 0, 0, 0]].concat();
            let (info, to) = (p.words(&info), p.words(&[0]));
            let done = p.call("vkCreateImage", &[device, info, 0, to]);
            assert_eq!(done, result(expected), "{format}");
            assert_eq!(asked().len(), usize::from(expected == 0), "{format}");
        }
    }

    #[test]
    fn programs_have_images_of_videos() {
        let mut p = Program::new();
        let device = p.device();
        let buffer = p.hardware_buffer();
        let two = vec![(5000, 50)];
        let three = vec![(5000, 50), (10000, 25)];
        for (format, planes, vulkan, swapped) in [
            (0x23, &two, 1_000_156_003, false),
            (0x22, &two, 1_000_156_003, false),
            (0x11, &two, 1_000_156_003, true),
            (0x3231_5659, &three, 1_000_156_002, true),
            (0x36, &two, 1_000_156_013, false),
        ] {
            p.memory.buffer = Some((0x500, [100, 50, 100], 0x8000));
            p.memory.video = (format, planes.clone());
            let second = p.words(&[1_000_129_006, 0, 9, 9, 9, 9, 9, 9, 9]);
            let first = p.words(&[1_000_129_002, second, 9, 9, 9, 9, 9, 9, 9]);
            let to = p.words(&[1_000_129_001, first, 9, 9]);
            let about = "vkGetAndroidHardwareBufferPropertiesANDROID";
            assert_eq!(p.call(about, &[device, buffer, to]), 0);
            // Red for blue; then high definition's colours, of 16 to 235, in
            // the middle.
            let (blue, red) = if swapped { (5, 3) } else { (0, 0) };
            for (at, colors) in [(first, 36), (second, 40)] {
                assert_eq!(p.word(at + 16), vulkan, "{format:x}");
                let colors = [0, 4, 8, 12, 16, 20, 24, 28].map(|i| p.word(at + colors + i));
                assert_eq!(colors, [blue, 0, red, 0, 2, 1, 1, 1], "{format:x}");
            }
            // Each plane has to be where the host has it.
            let (image, _) = p.unbound(device, 100, 1);
            assert_eq!(p.import(device, buffer, image, 1).1, 0, "{format:x}");
            for wrong in [(5000, 64), (5008, 50)] {
                p.memory.video.1[0] = wrong;
                let refused = (0, result(UNKNOWN));
                assert_eq!(p.import(device, buffer, image, 1), refused, "{format:x}");
            }
        }
    }

    #[test]
    fn formats_are_asked_about_for_hardware_buffers() {
        let mut p = Program::new();
        let instance = p.instance();
        let gpu = p.gpu(instance);
        let ask = "vkGetPhysicalDeviceImageFormatProperties2";
        let mut answer = |kind: u64| {
            let external = p.words(&[1_000_071_000, 0, kind]);
            // Optimal tiling, to be sampled and copied to.
            let info = p.words(&[1_000_059_004, external, 37 | 1 << 32, 6 << 32, 0]);
            let usage = p.words(&[1_000_129_000, 0, 9]);
            let external = p.words(&[1_000_071_001, usage, 9, 9]);
            let to = p.words(&[1_000_059_003, external, 0, 0, 0, 0]);
            assert_eq!(p.call(ask, &[gpu, info, to]), 0);
            assert_eq!(p.word(to + 16), 4096);
            let can = [16, 20, 24].map(|at| p.word(external + at));
            (can, p.long(usage + 16))
        };
        asked();
        // To be imported, for one image; and Android's name of sampled.
        assert_eq!(answer(0x400), ([5, 0, 0x400], 0x100));
        assert_eq!(asked(), ["images 1 of 80"]);
        // Others are the host's to answer.
        assert_eq!(answer(0x80), ([6, 0x80, 0x80], 9));
        assert_eq!(answer(1), ([0, 0, 0], 9));
        assert_eq!(asked(), ["images 0 of 80", "images 0 of 1"]);
    }

    impl Program {
        fn semaphore(&mut self, device: u64) -> u64 {
            let (info, to) = (self.words(&[9, 0, 0]), self.words(&[0]));
            assert_eq!(self.call("vkCreateSemaphore", &[device, info, 0, to]), 0);
            self.long(to)
        }
    }

    #[test]
    fn windows_images_pass_between_the_program_and_android() {
        let mut p = Program::new();
        let device = p.device();
        let (image, _) = p.image(device, (100, 50), 0);
        let semaphore = p.semaphore(device);
        let acquire = "vkAcquireImageANDROID";
        let none = 0xffff_ffff;
        let failed = result(UNKNOWN);
        // No queue to signal with.
        assert_eq!(
            p.call(acquire, &[device, image, none, semaphore, 0]),
            failed
        );
        let to = p.words(&[0]);
        p.call("vkGetDeviceQueue", &[device, 0, 0, to]);
        let queue = p.long(to);
        let objects = &mut p.driver.objects;
        let fence = objects.guest(&mut p.memory, Object::Fence, 0xe000, device);
        let bad = objects.guest(&mut p.memory, Object::Fence, 0xe001, device);
        let (fence, bad) = (fence.unwrap(), bad.unwrap());
        asked();
        for (semaphore, fence) in [(semaphore, fence), (semaphore, 0), (0, fence)] {
            assert_eq!(p.call(acquire, &[device, image, none, semaphore, fence]), 0);
        }
        let submitted = [
            "submit 1 c000 [] [d000] e000",
            "submit 1 c000 [] [d000] 0",
            "submit 1 c000 [] [] e000",
        ];
        assert_eq!(asked(), submitted);
        assert_eq!(p.call(acquire, &[device, image, none, 0, bad]), failed);
        asked();
        // A descriptor is no fence, and all else has to be what it is.
        for wrong in [
            [device, image, 3, semaphore, 0],
            [image, image, none, semaphore, 0],
            [device, device, none, semaphore, 0],
            [device, image, none, image, 0],
            [device, image, none, 0, semaphore],
        ] {
            assert_eq!(p.call(acquire, &wrong), failed);
        }
        assert_eq!(asked(), [""; 0]);

        let release = "vkQueueSignalReleaseImageANDROID";
        let list = p.words(&[semaphore, semaphore]);
        assert_eq!(p.call(release, &[queue, 2, list, image, to]), 0);
        assert_eq!(p.word(to), u32::MAX, "no fence");
        let fence = "fence of 3000";
        assert_eq!(asked(), [fence, "submit 1 c000 [d000, d000] [] f000"]);
        let wait = p.driver.wait().unwrap();
        assert!(p.driver.wait().is_none());
        assert!(wait.run());
        let waited = "wait for f000 of 3000, 1 18446744073709551615";
        assert_eq!(asked(), [waited]);
        drop(wait);
        assert_eq!(asked(), [waited, "destroy fence f000 of 3000"]);
        assert_eq!(p.call(release, &[queue, 0, 0, image, to]), 0);
        assert_eq!(asked(), [fence, "submit 1 c000 [] [] f000"]);
        // One that is not waited for ends before its device does.
        assert_eq!(p.call("vkDestroyDevice", &[device, 0]), 0);
        let gone = [waited, "destroy fence f000 of 3000", "destroy device 3000"];
        assert_eq!(asked(), gone);
        let mut p = Program::new();
        let device = p.device();
        p.call("vkGetDeviceQueue", &[device, 0, 0, to]);
        let queue = p.long(to);
        assert_eq!(p.call(release, &[queue, 1, 0, image, to]), failed);
        assert_eq!(p.call(release, &[queue, 0, 0, image, 1]), failed);
        assert!(p.driver.wait().is_none());
        assert_eq!(Driver::failed(), failed);
    }

    #[test]
    fn a_processes_memory_goes_with_it() {
        let mut p = Program::new();
        let device = p.device();
        p.memory.buffer = Some((0x500, [128, 50, 512], 0x8000));
        p.image(device, (100, 50), 0x500);
        p.memory(device, 8, 1);
        asked();
        drop(p);
        let gone = [
            "wait 3000",
            "free memory a000 of 3000",
            "destroy image b000",
            "free memory a000 of 3000",
            "unmap 32768",
            "destroy device 3000",
            "destroy instance 1000",
            "unmap 16384",
        ];
        assert_eq!(asked(), gone);
        // With only its device, the memory goes, but nothing more is freed.
        let mut p = Program::new();
        let device = p.device();
        p.memory.buffer = Some((0x500, [128, 50, 512], 0x8000));
        p.image(device, (100, 50), 0x500);
        asked();
        p.call("vkDestroyDevice", &[device, 0]);
        assert_eq!(asked(), ["destroy device 3000", "unmap 32768"]);
    }

    #[test]
    fn objects_go_with_what_they_came_from() {
        let mut p = Program::new();
        let device = p.device();
        let pool = p.pool(device);
        assert!(pool >= 1 << 60);
        let [first, second] = p.buffers(device, pool);
        asked();
        // Results that are errors are the program's to see.
        assert_eq!(p.call("vkEndCommandBuffer", &[first]), result(-4));
        let list = p.words(&[first]);
        p.call("vkFreeCommandBuffers", &[device, pool, 1, list]);
        assert_eq!(p.call("vkEndCommandBuffer", &[first]), result(UNKNOWN));
        assert_eq!(p.call("vkEndCommandBuffer", &[second]), result(-4));
        assert_eq!(asked(), ["end 5000", "free 1 of 4000: 5000", "end 5001"]);
        // The pool's buffers go with it.
        p.call("vkDestroyCommandPool", &[device, pool, 0]);
        assert_eq!(p.call("vkEndCommandBuffer", &[second]), result(UNKNOWN));
        assert_eq!(asked(), ["destroy pool 4000 of 3000"]);
        // And all of a device's.
        let pool = p.pool(device);
        p.call("vkDestroyDevice", &[device, 0]);
        let destroyed = p.driver.objects.host(Object::CommandPool, pool);
        assert_eq!(destroyed, None);
    }

    #[test]
    fn what_a_process_leaves_is_destroyed() {
        let mut p = Program::new();
        let device = p.device();
        let pool = p.pool(device);
        p.buffers(device, pool);
        p.pool(device);
        asked();
        drop(p);
        assert_eq!(
            asked(),
            [
                "wait 3000",
                "destroy pool 4000 of 3000",
                "destroy pool 4000 of 3000",
                "destroy device 3000",
                "destroy instance 1000",
            ]
        );
    }

    #[test]
    fn every_argument_reaches_the_host() {
        let mut p = Program::new();
        let device = p.device();
        let pool = p.pool(device);
        let [buffer, _] = p.buffers(device, pool);
        asked();
        p.call_with("vkCmdSetDepthBias", &[buffer], &[0.5, 2.0, -1.5]);
        let memory = p.words(&[46, 0, 0]);
        let image = p.objects_image();
        let list = p.words(&[45, 0, 0, 0, 0, image, 0, 0, 0]);
        // Junk above the 32 bits of the first.
        let one = 0xdead << 32 | 1;
        let args = [buffer, one, 2, 3, one, memory, 0, 0, 1, list];
        p.call("vkCmdPipelineBarrier", &args);
        assert_eq!(asked(), ["bias 0.5 2 -1.5", "barrier 1 2 3 1 46 0 0 1 45"]);
    }

    impl Program {
        /// An image, as if the host had made one.
        fn objects_image(&mut self) -> u64 {
            let objects = &mut self.driver.objects;
            objects
                .guest(&mut self.memory, Object::Image, 0x6000, 0)
                .unwrap()
        }
    }

    #[test]
    fn long_sizes_are_not_cut_short() {
        let mut p = Program::new();
        let device = p.device();
        let pool = p.pool(device);
        let [buffer, _] = p.buffers(device, pool);
        let to = p
            .driver
            .objects
            .guest(&mut p.memory, Object::Buffer, 0x7000, 0);
        let data = p.words(&[42]);
        asked();
        p.call("vkCmdUpdateBuffer", &[buffer, to.unwrap(), 0, 8, data]);
        p.call(
            "vkCmdUpdateBuffer",
            &[buffer, to.unwrap(), 0, 1 << 32 | 8, data],
        );
        assert_eq!(asked(), ["update 8 42"], "the second is too much");
    }

    #[test]
    fn a_reset_pool_is_empty() {
        let mut p = Program::new();
        let device = p.device();
        let objects = &mut p.driver.objects;
        let mut make = |object, host, parent| {
            let made = objects.guest(&mut p.memory, object, host, parent);
            made.unwrap()
        };
        let pool = make(Object::DescriptorPool, 0x8000, device);
        let set = make(Object::DescriptorSet, 0x8001, pool);
        assert_eq!(p.call("vkResetDescriptorPool", &[device, pool, 0]), 0);
        let objects = &p.driver.objects;
        assert_eq!(objects.host(Object::DescriptorSet, set), None);
        assert_eq!(objects.host(Object::DescriptorPool, pool), Some(0x8000));
        assert_eq!(objects.host(Object::Device, device), Some(DEVICE));
    }

    #[test]
    fn arrays_of_objects_are_the_programs() {
        let mut p = Program::new();
        let instance = p.instance();
        assert_eq!(p.driver.objects.owned[&instance].parent, 0);
        let gpu = p.gpu(instance);
        let count = p.words(&[1]);
        let mut group = [u64::MAX; 36];
        group[..2].copy_from_slice(&[1_000_070_000, 0]);
        let to = p.words(&group);
        let call = p.call("vkEnumeratePhysicalDeviceGroups", &[instance, count, to]);
        assert_eq!(call, 0);
        assert_eq!([p.long(to + 24), p.long(to + 24 + 8 * 31)], [0, gpu]);
        assert_eq!(p.word(to + 16), 32);
    }

    #[test]
    fn memory_for_objects_is_allocated_as_it_is_used() {
        let mut p = Program::new();
        let before = p.memory.bytes.len();
        let made: Vec<u64> = (0..1025)
            .map(|host| {
                let objects = &mut p.driver.objects;
                let queue = objects.guest(&mut p.memory, Object::Queue, host + 1, 0);
                queue.unwrap()
            })
            .collect();
        assert_eq!(p.memory.bytes.len(), before + 2 * 0x4000);
        assert!(made.is_sorted_by(|a, b| a + 16 == *b));
    }

    #[test]
    fn results_are_vulkans_numbers() {
        let results = [
            INCOMPLETE,
            MAP_FAILED,
            EXTENSION_NOT_PRESENT,
            FORMAT_NOT_SUPPORTED,
            UNKNOWN,
        ];
        assert_eq!(results, [5, -5, -7, -11, -13]);
    }

    #[test]
    fn calls_that_make_no_sense_change_nothing() {
        let mut p = Program::new();
        let device = p.device();
        asked();
        // No memory there, nor any for the arguments themselves.
        let failed = result(UNKNOWN);
        assert_eq!(p.call("vkCreateCommandPool", &[device, 8, 0, 8]), failed);
        let index = index("vkCreateCommandPool").unwrap();
        assert_eq!(p.driver.call(&mut p.memory, index, 8), failed);
        assert_eq!(p.driver.call(&mut p.memory, FUNCTIONS.len(), BASE), 0);
        // Endless lists.
        let info = p.words(&[40, 0, 0, u64::MAX]);
        let call = p.call("vkAllocateCommandBuffers", &[device, info, BASE]);
        assert_eq!(call, failed);
        assert_eq!(asked(), [""; 0]);
    }

    #[test]
    fn descriptors_have_only_what_their_type_does() {
        let mut p = Program::new();
        let objects = &mut p.driver.objects;
        let mut make = |object, host| objects.guest(&mut p.memory, object, host, 0).unwrap();
        let sampler = make(Object::Sampler, 0x51);
        let view = make(Object::ImageView, 0x52);
        let buffer = make(Object::Buffer, 0x53);
        let texels = make(Object::BufferView, 0x54);
        let image = p.words(&[sampler, view, 1]);
        let range = p.words(&[buffer, 0, 1]);
        let list = p.words(&[texels]);
        // One of `kind`, with pointers to nothing where Vulkan does not look.
        let mut write = |kind: u64, pointers: [u64; 3]| {
            let [images, buffers, texels] = pointers;
            let words = [35, 0, 0, 0, kind << 32 | 1, images, buffers, texels];
            copied(&mut p, "VkWriteDescriptorSet", &words).map(|host| host[5..].to_vec())
        };
        for kind in [6, 7, 8, 9] {
            let host = write(kind, [1, range, 1]).unwrap();
            assert_eq!((host[0], peek(host[1]), host[2]), (0, 0x53u64, 0), "{kind}");
        }
        for kind in [4, 5] {
            let host = write(kind, [1, 1, list]).unwrap();
            assert_eq!((host[0], host[1], peek(host[2])), (0, 0, 0x54u64), "{kind}");
        }
        assert_eq!(write(1_000_138_000, [1, 1, 1]), Ok(vec![0, 0, 0]));
        for (kind, expected) in [
            (0, [0x51, 0]),
            (1, [0x51, 0x52]),
            (2, [0, 0x52]),
            (3, [0, 0x52]),
            (10, [0, 0x52]),
        ] {
            let host = write(kind, [image, 1, 1]).unwrap();
            let of: [u64; 2] = peek(host[0]);
            assert_eq!((of, &host[1..]), (expected, &[0, 0][..]), "{kind}");
        }
        // What it does look at still has to be there.
        for (kind, pointers) in [(6, [image, 1, list]), (1, [1, range, list])] {
            assert_eq!(write(kind, pointers), Err(Refused), "{kind}");
        }
        // Junk in the half of an image that is not used.
        let image = p.words(&[1, view, 1]);
        let words = [35, 0, 0, 0, 2 << 32 | 1, image, 0, 0];
        assert!(copied(&mut p, "VkWriteDescriptorSet", &words).is_ok());
        let words = [35, 0, 0, 0, 1 << 32 | 1, image, 0, 0];
        assert_eq!(copied(&mut p, "VkWriteDescriptorSet", &words), Err(Refused));
    }

    impl Program {
        /// A template of `entries`: how many, of what type, where, and how
        /// far apart.
        fn template(&mut self, device: u64, entries: &[[u64; 4]]) -> Result<u64, u64> {
            let layout = Object::DescriptorSetLayout;
            let objects = &mut self.driver.objects;
            let layout = objects.guest(&mut self.memory, layout, 0x55, device);
            // It is for sets: any pipeline's layout does.
            self.template_for(device, entries, [0, layout.unwrap(), 0, 1])
        }

        /// One with `end` from its type on.
        fn template_for(
            &mut self,
            device: u64,
            entries: &[[u64; 4]],
            end: [u64; 4],
        ) -> Result<u64, u64> {
            let words: Vec<u64> = (entries.iter())
                .flat_map(|[count, kind, offset, stride]| [0, kind << 32 | count, *offset, *stride])
                .collect();
            let (list, to) = (self.words(&words), self.words(&[0]));
            let count = (entries.len() as u64) << 32;
            let info = [&[1_000_085_000, 0, count, list][..], &end, &[0]].concat();
            let info = self.words(&info);
            let made = self.call("vkCreateDescriptorUpdateTemplate", &[device, info, 0, to]);
            if made == 0 {
                Ok(self.long(to))
            } else {
                Err(made)
            }
        }
    }

    #[test]
    fn descriptors_are_updated_as_their_template_says() {
        const UPDATE: &str = "vkUpdateDescriptorSetWithTemplate";
        let mut p = Program::new();
        let device = p.device();
        let objects = &mut p.driver.objects;
        let mut make = |object, host| objects.guest(&mut p.memory, object, host, device).unwrap();
        let set = make(Object::DescriptorSet, 0x50);
        let sampler = make(Object::Sampler, 0x51);
        let view = make(Object::ImageView, 0x52);
        let buffer = make(Object::Buffer, 0x53);
        let texels = make(Object::BufferView, 0x54);
        asked();
        // Out of order, with a gap after the first word and one between the
        // buffers; none of the last.
        let entries = [
            [2, 6, 8, 32],
            [1, 1, 64, 0],
            [1, 2, 88, 0],
            [2, 4, 112, 8],
            [16, 1_000_138_000, 136, 0],
            [0, 6, 1 << 40, 0],
        ];
        let template = p.template(device, &entries).unwrap();
        let data = [
            &[9, buffer, 1, 2, 9, buffer, 3, 4][..],
            &[sampler, view, 5, 1, view, 6],
            &[texels, 0, 9, 7, 8],
        ];
        let data = data.concat();
        let at = p.words(&data);
        assert_eq!(p.call(UPDATE, &[device, set, template, at]), 0);
        assert_eq!(
            asked(),
            [
                "template of 6 for 55",
                "3000 50 7000 \
                 [9, 53, 1, 2, 9, 53, 3, 4, 51, 52, 5, 0, 52, 6, 54, 0, 9, 7, 8]",
            ]
        );
        // Objects that are not there, in each, and memory that is not.
        for (i, wrong) in [(1, view), (5, 1), (8, buffer), (12, 1), (14, 1)] {
            let mut data = data.clone();
            data[i] = wrong;
            let at = p.words(&data);
            p.call(UPDATE, &[device, set, template, at]);
        }
        p.call(UPDATE, &[device, set, template, 8]);
        // And arguments that are something else.
        for wrong in [
            [set, set, template, at],
            [device, device, template, at],
            [device, set, set, at],
        ] {
            p.call(UPDATE, &wrong);
        }
        assert_eq!(asked(), [""; 0]);
        // Layouts that go past what there can be, and types that are none.
        for entry in [
            [2, 6, 0, u64::MAX],
            [2, 6, 0, u64::MAX - 8],
            [1, 6, u64::MAX, 0],
            [1, 6, 1 << 40, 0],
            [1, 99, 0, 0],
            [0xffff_ffff, 6, 0, 0],
        ] {
            let template = p.template(device, &[entry]).unwrap();
            asked();
            p.call(UPDATE, &[device, set, template, at]);
            assert_eq!(asked(), [""; 0], "{entry:?}");
        }
        // One that is gone is forgotten, by itself or with the device.
        let kept = p.driver.templates.len();
        p.call("vkDestroyDescriptorUpdateTemplate", &[device, template, 0]);
        assert_eq!(p.driver.templates.len(), kept - 1);
        p.call(UPDATE, &[device, set, template, at]);
        assert_eq!(asked(), ["destroy template 7000"]);
        p.call("vkDestroyDevice", &[device, 0]);
        assert!(p.driver.templates.is_empty());
    }

    #[test]
    fn descriptors_are_pushed_to_command_buffers() {
        const PUSH: &str = "vkCmdPushDescriptorSetKHR";
        const PUSH_WITH: &str = "vkCmdPushDescriptorSetWithTemplateKHR";
        let mut p = Program::new();
        let device = p.device();
        assert!(p.offered(device, PUSH) && p.offered(device, PUSH_WITH));
        let objects = &mut p.driver.objects;
        let mut make = |object, host| objects.guest(&mut p.memory, object, host, device).unwrap();
        let commands = make(Object::CommandBuffer, 0x60);
        let layout = make(Object::PipelineLayout, 0x61);
        let buffer = make(Object::Buffer, 0x62);
        // The set of none may be anything.
        let info = p.words(&[buffer, 0, 4]);
        let writes = p.words(&[[35, 0, 0xbad, 0, 7 << 32 | 1, 1, info, 1]; 2].concat());
        asked();
        assert_eq!(p.call(PUSH, &[commands, 1, layout, 3, 2, writes]), 0);
        assert_eq!(asked(), ["60 1 61 3 [[0, 62], [0, 62]]"]);
        // But a set that is written to is to be there.
        p.call("vkUpdateDescriptorSets", &[device, 1, writes, 0, 0]);
        assert_eq!(asked(), [""; 0]);
        // So may the layout of the set, in a template for none.
        let entry = [1, 7, 0, 0];
        let template = p.template_for(device, &[entry], [1, 0xbad, 1, layout]);
        let template = template.unwrap();
        assert_eq!(asked(), ["template of 1 for 0"]);
        // Only 32 bits of a set's number are.
        let given = [commands, template, layout, 7 << 32 | 3, info];
        assert_eq!(p.call(PUSH_WITH, &given), 0);
        assert_eq!(asked(), ["60 7000 61 3 62"]);
        for i in [0, 1, 2, 4] {
            let mut wrong = given;
            wrong[i] = 8;
            p.call(PUSH_WITH, &wrong);
        }
        assert_eq!(asked(), [""; 0]);
        // One for command buffers is to have a pipeline's layout.
        assert!(p.template_for(device, &[entry], [1, 0, 1, 0xbad]).is_err());
    }

    #[test]
    fn what_an_image_of_a_hardware_buffer_would_need_is_told() {
        let mut p = Program::new();
        let device = p.device();
        let made = p.image_info((37, 0), 100, 1);
        let info = p.words(&[1_000_413_003, 0, made, 0]);
        let to = p.words(&[1_000_146_003, 0, 0, 0, 0]);
        asked();
        p.call("vkGetDeviceImageMemoryRequirements", &[device, info, to]);
        assert_eq!(asked(), ["needs of 1 80"]);
    }

    #[test]
    fn structures_within_what_the_host_writes_are_the_programs() {
        let mut p = Program::new();
        let index = STRUCTS
            .iter()
            .position(|s| s.name == "VkComputePipelineCreateInfo")
            .unwrap();
        let own = [29, 0, 0, 18, 0, 0, 5, 1, 0, 0, 0, 0];
        let at = p.words(&own);
        // What it points to is not there, so the host is given nothing.
        let function = test_function(Param::Out(To::Structs(index), Len::Fixed(1), false));
        let mut call = Call::new(&mut p.memory, &mut p.driver.objects);
        assert_eq!(call.arguments(&function, &[at]), Err(Refused));
        assert!(format!("{call:?}").contains("blocks"));
        p.memory.write(at + 56, &[0; 8]);
        let mut call = Call::new(&mut p.memory, &mut p.driver.objects);
        assert_eq!(call.arguments(&function, &[at]), Err(Refused));
        let name = p.text("main");
        p.memory.write(at + 56, &name.to_le_bytes());
        let mut call = Call::new(&mut p.memory, &mut p.driver.objects);
        let host = call.arguments(&function, &[at]).unwrap().whole[0];
        assert_eq!(peek::<u64>(host + 48), 0);
        poke(host + 48, 0x9000u64);
        poke(host + 56, 0xbadu64);
        call.finish(0).unwrap();
        let module = p.long(at + 48);
        assert_eq!(
            p.driver.objects.host(Object::ShaderModule, module),
            Some(0x9000)
        );
        assert_eq!(p.long(at + 56), name, "never the host's pointers");
    }

    fn test_function(param: Param) -> Function {
        Function {
            name: "vkTest",
            needs: Needs::Version(0),
            gives: Gives::Nothing,
            params: Box::leak(Box::new([param])),
        }
    }

    /// Copies `words`, a structure `name`, and gives the host's copy.
    fn copied(p: &mut Program, name: &str, words: &[u64]) -> Result<Vec<u64>, Refused> {
        let index = STRUCTS.iter().position(|s| s.name == name).unwrap();
        let at = p.words(words);
        let function = test_function(Param::In(To::Structs(index), Len::Fixed(1), false));
        let mut call = Call::new(&mut p.memory, &mut p.driver.objects);
        let host = call.arguments(&function, &[at])?.whole[0];
        let len = STRUCTS[index].size as u64 / 8;
        // Leave the copies for the test to look at.
        std::mem::forget(call);
        Ok((0..len).map(|i| peek(host + 8 * i)).collect())
    }

    #[test]
    fn structures_are_copied_with_all_they_point_to() {
        let mut p = Program::new();
        // Code, whose size is in bytes.
        let code = p.words(&[0x0723_0203, 5, 6]);
        let host = copied(&mut p, "VkShaderModuleCreateInfo", &[16, 0, 0, 24, code]).unwrap();
        assert_eq!((host[0], host[3], peek::<u64>(host[4] + 16)), (16, 24, 6));
        assert_ne!(host[4], code);
        // Handles are looked up.
        let image = p.objects_image();
        let range = [1 << 32, 1 << 32, 0];
        let view = |image| [15, 0, 0, image, 0, 0, 0, range[0], range[1], range[2]];
        let host = copied(&mut p, "VkImageViewCreateInfo", &view(image)).unwrap();
        assert_eq!(host[3], 0x6000);
        for wrong in [0, 0x6000, image + 1] {
            let host = copied(&mut p, "VkImageViewCreateInfo", &view(wrong));
            assert_eq!(host, Err(Refused));
        }
        // Structures within a structure.
        let module = p
            .driver
            .objects
            .guest(&mut p.memory, Object::ShaderModule, 0x9000, 0);
        let name = p.text("main");
        let info = [29, 0, 0, 18, 0, 32 << 32, module.unwrap(), name, 0, 0, 0, 0];
        let host = copied(&mut p, "VkComputePipelineCreateInfo", &info).unwrap();
        assert_eq!((host[6], host_text(host[7])), (0x9000, "main".to_owned()));
        // Handles in a list of structures, null where they may be.
        let write = |list| [35, 0, 0, 0, 1 << 32 | 2, list, 0, 0];
        let list = p.words(&[0, 0, 7, 0, 0, 8]);
        let host = copied(&mut p, "VkWriteDescriptorSet", &write(list)).unwrap();
        assert_eq!(
            (peek::<u64>(host[5] + 16), peek::<u64>(host[5] + 40)),
            (7, 8)
        );
        let list = p.words(&[0, 0, 7, 0, image, 8]);
        let host = copied(&mut p, "VkWriteDescriptorSet", &write(list));
        assert_eq!(host, Err(Refused), "an image is no view");
        // A chain that never ends is refused.
        let at = BASE + p.memory.used as u64;
        let host = copied(&mut p, "VkShaderModuleCreateInfo", &[16, at, 0, 0, 0]);
        assert_eq!(host, Err(Refused));
        let next = p.words(&[0x7fff_ffff, 0]);
        p.memory.write(next + 8, &next.to_le_bytes());
        let host = copied(&mut p, "VkShaderModuleCreateInfo", &[16, next, 0, 0, 0]);
        assert_eq!(host, Err(Refused), "of structures unknown");
        // The longest that is not.
        for (len, taken) in [(64, true), (65, false)] {
            let next = (0..len).fold(0, |next, _| p.words(&[16, next, 0, 0, 0]));
            let host = copied(&mut p, "VkShaderModuleCreateInfo", &[16, next, 0, 0, 0]);
            assert_eq!(host.is_ok(), taken, "{len}");
        }
        // So is code past the end of memory, and more than is ever sent.
        for size in [1 << 20, 1 << 40, u64::MAX] {
            let info = [16, 0, 0, size, code];
            let host = copied(&mut p, "VkShaderModuleCreateInfo", &info);
            assert_eq!(host, Err(Refused), "{size}");
        }
        // A pointer to none of something may point anywhere.
        let host = copied(&mut p, "VkShaderModuleCreateInfo", &[16, 0, 0, 0, 1]).unwrap();
        assert_eq!(host[4], 0);
    }

    #[test]
    fn required_null_pointers_are_refused() {
        let mut p = Program::new();
        let failed = result(UNKNOWN);
        let to = p.words(&[0]);
        let inst_info = p.info(1, &[]);
        asked();
        // Required function pointer parameters must not be NULL.
        assert_eq!(p.call("vkCreateInstance", &[0, 0, to]), failed);
        assert_eq!(p.call("vkCreateInstance", &[inst_info, 0, 0]), failed);
        assert_eq!(asked(), [""; 0]);

        let instance = p.instance();
        let gpu = p.gpu(instance);
        let dev_info = p.info(3, &[]);
        let count = p.words(&[0]);
        asked();
        assert_eq!(p.call("vkCreateDevice", &[gpu, 0, 0, to]), failed);
        assert_eq!(p.call("vkCreateDevice", &[gpu, dev_info, 0, 0]), failed);
        // `void` functions return 0 when refused and never reach the host.
        assert_eq!(p.call("vkGetPhysicalDeviceProperties", &[gpu, 0]), 0);
        // `pPhysicalDeviceCount` has `optional="false,true"`, so the pointer is required.
        assert_eq!(
            p.call("vkEnumeratePhysicalDevices", &[instance, 0, 0]),
            failed
        );
        assert_eq!(asked(), [""; 0]);
        // `pPhysicalDevices` has `optional="true"`, so NULL is accepted.
        assert_eq!(
            p.call("vkEnumeratePhysicalDevices", &[instance, count, 0]),
            0
        );

        let device = p.device();
        let pool = p.pool(device);
        let [buffer, _] = p.buffers(device, pool);
        // `commandBufferCount` is at offset 28 (high 32 bits of word 3).
        let alloc = p.words(&[40, 0, pool, 1 << 32]);
        asked();
        assert_eq!(
            p.call("vkAllocateCommandBuffers", &[device, alloc, 0]),
            failed
        );
        // Variable-length array pointer: NULL with count > 0 is refused; count == 0 is allowed.
        p.call("vkCmdPipelineBarrier", &[buffer, 1, 2, 3, 1, 0, 0, 0, 0, 0]);
        assert_eq!(asked(), [""; 0]);
        p.call("vkCmdPipelineBarrier", &[buffer, 1, 2, 3, 0, 0, 0, 0, 0, 0]);
        assert_eq!(asked(), ["barrier 1 2 3 0 0 0 0 0 0"]);

        // Required structure pointer fields must not be NULL.
        assert_eq!(
            copied(&mut p, "VkShaderModuleCreateInfo", &[16, 0, 0, 16, 0]),
            Err(Refused)
        );
        assert_eq!(
            copied(
                &mut p,
                "VkPipelineShaderStageCreateInfo",
                &[18, 0, 0, 0, 0, 0]
            ),
            Err(Refused)
        );
        assert_eq!(
            copied(
                &mut p,
                "VkDeviceBufferMemoryRequirements",
                &[1_000_225_001, 0, 0]
            ),
            Err(Refused)
        );
        assert_eq!(
            copied(
                &mut p,
                "VkPipelineCreationFeedbackCreateInfo",
                &[1_000_192_000, 0, 0, 0, 0]
            ),
            Err(Refused)
        );
        // Active descriptor pointer in `VkWriteDescriptorSet` with count > 0 must not be NULL.
        assert_eq!(
            copied(
                &mut p,
                "VkWriteDescriptorSet",
                &[35, 0, 0, 0, 1 << 32 | 1, 0, 0, 0]
            ),
            Err(Refused)
        );
        // Extension name list with count > 0 or a NULL entry must not be accepted.
        assert_eq!(
            copied(&mut p, "VkInstanceCreateInfo", &[1, 0, 0, 0, 0, 0, 1, 0]),
            Err(Refused)
        );
        let null_entry = p.words(&[0]);
        assert_eq!(
            copied(
                &mut p,
                "VkInstanceCreateInfo",
                &[1, 0, 0, 0, 0, 0, 1, null_entry]
            ),
            Err(Refused)
        );
        // Optional structure pointer (`pApplicationInfo`) and zero-length pointer are allowed.
        assert!(copied(&mut p, "VkInstanceCreateInfo", &[1, 0, 0, 0, 0, 0, 0, 0]).is_ok());
    }

    #[test]
    fn extension_check_is_bounded_and_reads_guest_once() {
        /// Memory wrapper that overwrites an extension name once its NUL byte is read.
        struct Flipping<'a> {
            inner: &'a mut Range,
            name_at: u64,
            trigger: u64,
            replace: &'static [u8],
            flipped: bool,
        }

        impl Memory for Flipping<'_> {
            fn read(&mut self, at: u64, to: &mut [u8]) -> bool {
                let ok = self.inner.read(at, to);
                if ok && !self.flipped && at == self.trigger {
                    self.flipped = true;
                    self.inner.write(self.name_at, self.replace);
                }
                ok
            }
            fn write(&mut self, at: u64, bytes: &[u8]) -> bool {
                self.inner.write(at, bytes)
            }
            fn allocate(&mut self, size: u64) -> Option<u64> {
                self.inner.allocate(size)
            }
            fn share(&mut self, size: u64) -> Option<(u64, Box<dyn HostMemory>)> {
                self.inner.share(size)
            }
            fn unshare(&mut self, at: u64, size: u64) {
                self.inner.unshare(at, size);
            }
            fn buffer(&mut self, handle: u64) -> Option<Pixels> {
                self.inner.buffer(handle)
            }
        }

        let mut p = Program::new();
        let failed = result(UNKNOWN);
        let refused = result(EXTENSION_NOT_PRESENT);
        let to = p.words(&[0]);
        // Huge `enabledExtensionCount` is rejected by the copy cap without looping.
        let huge = p.words(&[1, 0, 0, 0, 0, 0, u64::from(u32::MAX), BASE, 0]);
        asked();
        assert_eq!(p.call("vkCreateInstance", &[huge, 0, to]), failed);
        // Host-only internal extension requested directly by guest is refused.
        let host_ext = p.info(1, &["VK_EXT_external_memory_host"]);
        assert_eq!(p.call("vkCreateInstance", &[host_ext, 0, to]), refused);
        assert_eq!(asked(), [""; 0]);

        // Guest mutating the extension string after the first read cannot smuggle
        // an unlisted extension into the host library (TOCTOU regression).
        let allowed = "VK_KHR_multiview";
        let name_at = p.text(allowed);
        let list = p.words(&[name_at]);
        let info = p.words(&[1, 0, 0, 0, 0, 0, 1, list, 0]);
        let mut frame = vec![0; FRAME_SIZE];
        frame[0..8].copy_from_slice(&info.to_le_bytes());
        frame[16..24].copy_from_slice(&to.to_le_bytes());
        let frame = p.put(&frame);
        let index = index("vkCreateInstance").unwrap();
        let mut flipping = Flipping {
            inner: &mut p.memory,
            name_at,
            trigger: name_at + allowed.len() as u64,
            replace: b"VK_EXT_secret_00\0",
            flipped: false,
        };
        assert_eq!(p.driver.call(&mut flipping, index, frame), 0);
        assert!(flipping.flipped);
        assert_eq!(asked(), ["instance [\"VK_KHR_multiview\"] 0"]);
    }
}
