//! The Vulkan library on the Mac.

use std::ffi::{CStr, CString, c_char, c_void};
use std::path::Path;

/// A function of the host's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry(usize);

/// The arguments of a call as the CPU has them: whole numbers in `x0`-`x7`
/// and then on the stack, and `float`s in `s0`-`s2`.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Arguments {
    /// The whole numbers and pointers, in order.
    pub whole: [u64; 11],
    /// The bits of the `float`s, in order.
    pub floats: [u32; 3],
}

/// Every Vulkan function's shape, as far as the CPU can tell. No function
/// has both a `float` and a stack argument, and each stack argument is
/// followed by one 8 bytes on, so 8-byte slots are where Apple's convention
/// has them.
type Any = unsafe extern "C" fn(
    u64,
    u64,
    u64,
    u64,
    u64,
    u64,
    u64,
    u64,
    f64,
    f64,
    f64,
    u64,
    u64,
    u64,
) -> u64;

/// `vkGetInstanceProcAddr`.
type GetProc = unsafe extern "C" fn(*const c_void, *const c_char) -> *const c_void;

/// A Vulkan implementation, by its `vkGetInstanceProcAddr`.
#[derive(Debug, Clone, Copy)]
pub struct Library {
    get: GetProc,
}

impl Library {
    /// Loads the library at `path`, such as `libMoltenVK.dylib`, for as long
    /// as budwood runs.
    pub fn open(path: &Path) -> Result<Self, String> {
        let name = CString::new(path.as_os_str().as_encoded_bytes())
            .map_err(|_| "a NUL in its path".to_owned())?;
        // SAFETY: the name is a C string. The library's initialisers are
        // trusted, as the user chose it.
        let handle = unsafe { libc::dlopen(name.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
        if handle.is_null() {
            // SAFETY: an error was just reported, so there is one to read.
            let error = unsafe { libc::dlerror() };
            if error.is_null() {
                return Err("it cannot be loaded".to_owned());
            }
            // SAFETY: `dlerror` gives a C string that stays until the next
            // call to it by this thread.
            let error = unsafe { CStr::from_ptr(error) };
            return Err(error.to_string_lossy().into_owned());
        }
        // SAFETY: the handle is a loaded library's.
        let get = unsafe { libc::dlsym(handle, c"vkGetInstanceProcAddr".as_ptr()) };
        if get.is_null() {
            return Err("it has no vkGetInstanceProcAddr".to_owned());
        }
        #[cfg(target_os = "macos")]
        crate::shader::hurry();
        // SAFETY: Vulkan gives the function of this name this type.
        let get = unsafe { std::mem::transmute::<*mut c_void, GetProc>(get) };
        Ok(Self { get })
    }

    /// A library whose functions `get` finds.
    #[cfg(test)]
    pub(crate) fn with(get: GetProc) -> Self {
        Self { get }
    }

    /// The function `name` of the host's `instance`, or of none (0).
    pub fn find(&self, instance: u64, name: &str) -> Option<Entry> {
        let name = CString::new(name).ok()?;
        let instance = std::ptr::with_exposed_provenance(usize::try_from(instance).ok()?);
        // SAFETY: the instance is 0 or a live one of this library's, as
        // callers look handles up; the name is a C string.
        let found = unsafe { (self.get)(instance, name.as_ptr()) };
        (!found.is_null()).then(|| Entry(found.expose_provenance()))
    }

    /// Calls `entry`.
    ///
    /// # Safety
    ///
    /// `entry` must be from [`Library::find`], and the arguments right for
    /// it: live handles, and pointers to memory it may use as it will.
    pub unsafe fn call(&self, entry: Entry, arguments: &Arguments) -> u64 {
        let function = std::ptr::with_exposed_provenance::<c_void>(entry.0);
        // SAFETY: the address is a function's. It reads the arguments it has
        // from where this type puts them, and ignores the rest.
        let function = unsafe { std::mem::transmute::<*const c_void, Any>(function) };
        let [x0, x1, x2, x3, x4, x5, x6, x7, s0, s1, s2] = arguments.whole;
        // A `float` is the low half of its register.
        let [d0, d1, d2] = arguments.floats.map(|bits| f64::from_bits(bits.into()));
        // SAFETY: as the caller promises.
        unsafe { function(x0, x1, x2, x3, x4, x5, x6, x7, d0, d1, d2, s0, s1, s2) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    extern "C" fn many(
        a: u64,
        b: u32,
        _: u64,
        _: u32,
        _: u32,
        _: u32,
        _: u64,
        h: u32,
        i: u64,
        j: u32,
        k: u64,
    ) -> u64 {
        a + 10 * u64::from(b) + 100 * u64::from(h) + 1000 * i + 10_000 * u64::from(j) + 100_000 * k
    }

    extern "C" fn floats(a: u64, x: f32, y: f32, z: f32) -> u32 {
        assert_eq!((x, y, z), (0.5, -1.0, 4.0));
        u32::try_from(a).unwrap()
    }

    unsafe extern "C" fn get(_: *const c_void, name: *const c_char) -> *const c_void {
        // SAFETY: `find` gives a C string.
        match unsafe { CStr::from_ptr(name) }.to_bytes() {
            b"many" => many as *const c_void,
            b"floats" => floats as *const c_void,
            _ => std::ptr::null(),
        }
    }

    #[test]
    fn arguments_reach_where_functions_have_them() {
        let library = Library::with(get);
        assert_eq!(library.find(0, "none"), None);
        let entry = library.find(0, "many").unwrap();
        let mut arguments = Arguments::default();
        for (at, value) in [(0, 1), (1, 2), (7, 3), (8, 4), (9, 5), (10, 6)] {
            arguments.whole[at] = value;
        }
        // SAFETY: the function takes any numbers.
        assert_eq!(unsafe { library.call(entry, &arguments) }, 654_321);
        let entry = library.find(0, "floats").unwrap();
        arguments.floats = [0.5f32, -1.0, 4.0].map(f32::to_bits);
        // SAFETY: the function takes any numbers.
        assert_eq!(unsafe { library.call(entry, &arguments) } & 0xffff_ffff, 1);
    }

    #[test]
    fn libraries_that_are_not_vulkans_are_refused() {
        let error = Library::open(Path::new("/nonexistent/libvulkan.dylib")).unwrap_err();
        assert!(error.contains("nonexistent"), "{error}");
        #[cfg(target_os = "macos")]
        assert_eq!(
            Library::open(Path::new("/usr/lib/libz.dylib")).unwrap_err(),
            "it has no vkGetInstanceProcAddr"
        );
    }
}
