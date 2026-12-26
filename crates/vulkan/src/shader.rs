//! Shaders compiled as an older version of Metal's language, which takes a
//! third of the time.
//!
//! `MoltenVK` writes shaders in the newest version that macOS knows, and has
//! no setting for it. The compiler's headers have grown with each version:
//! many a shader that takes 90 ms as Metal 4.0 takes 20 as 3.0, and a program
//! that draws with a new one waits for that. Few need anything newer. So each
//! is compiled as 3.0 first, and as what was asked for if that cannot be.

use std::ffi::{CStr, c_char, c_void};
use std::sync::OnceLock;

/// An object, a class or a selector.
type Id = *mut c_void;

/// `MTLLanguageVersion3_0`.
const VERSION: usize = 3 << 16;
/// What the source has if it says how exact it is to be by a statement that
/// versions before 3.2 do not know, and only warn of.
const EXACT: &CStr = c"#pragma metal";
/// `QOS_CLASS_USER_INITIATED`: a frame waits.
const USER_WAITS: isize = 0x19;

#[link(name = "objc")]
unsafe extern "C" {
    fn objc_msgSend();
    fn sel_registerName(name: *const c_char) -> Id;
    fn object_getClass(object: Id) -> Id;
    fn class_getInstanceMethod(class: Id, selector: Id) -> Id;
    fn method_getImplementation(method: Id) -> *const c_void;
    fn method_setImplementation(method: Id, to: *const c_void) -> *const c_void;
    fn objc_autoreleasePoolPush() -> Id;
    fn objc_autoreleasePoolPop(pool: Id);
}

unsafe extern "C" {
    fn _Block_copy(block: *const Block) -> *mut Block;
    fn _Block_release(block: *const Block);
    fn dispatch_get_global_queue(class: isize, flags: usize) -> Id;
    fn dispatch_async_f(queue: Id, context: Id, work: extern "C" fn(Id));
}

/// The start of a block that is told of a library, or of an error.
#[repr(C)]
struct Block {
    class: Id,
    flags: i32,
    reserved: i32,
    invoke: unsafe extern "C" fn(*const Block, library: Id, error: Id),
}

/// `newLibraryWithSource:options:completionHandler:`.
type Compile = unsafe extern "C" fn(Id, Id, source: Id, options: Id, then: *const Block);

/// The device's own.
static OWN: OnceLock<Compile> = OnceLock::new();

/// Sends `$to` a message.
macro_rules! send {
    ($to:expr, $selector:literal $(, $argument:expr => $kind:ty)* ; $returned:ty) => {{
        // SAFETY: every use names the types that the method has.
        let method = unsafe {
            std::mem::transmute::<
                unsafe extern "C" fn(),
                unsafe extern "C" fn(Id, Id $(, $kind)*) -> $returned,
            >(objc_msgSend)
        };
        let selector = selector($selector);
        // SAFETY: the object has this method, or is null, which answers all
        // with 0.
        unsafe { method($to, selector $(, $argument)*) }
    }};
}

fn selector(name: &CStr) -> Id {
    // SAFETY: a C string.
    unsafe { sel_registerName(name.as_ptr()) }
}

/// Has the Mac's GPU compile so from now on, once a library that uses Metal
/// is loaded. Without one, or on a Mac without a GPU, nothing changes.
pub(crate) fn hurry() {
    static ONCE: OnceLock<()> = OnceLock::new();
    ONCE.get_or_init(|| {
        let name = c"MTLCreateSystemDefaultDevice";
        // SAFETY: a C string.
        let create = unsafe { libc::dlsym(libc::RTLD_DEFAULT, name.as_ptr()) };
        if create.is_null() {
            return;
        }
        // SAFETY: Metal gives the function of this name this type.
        let create =
            unsafe { std::mem::transmute::<*mut c_void, unsafe extern "C" fn() -> Id>(create) };
        // SAFETY: it takes nothing.
        let device = unsafe { create() };
        if device.is_null() {
            return;
        }
        // SAFETY: a live object.
        let class = unsafe { object_getClass(device) };
        let compiles = selector(c"newLibraryWithSource:options:completionHandler:");
        // SAFETY: a class and a selector.
        let method = unsafe { class_getInstanceMethod(class, compiles) };
        send!(device, c"release"; ());
        if method.is_null() {
            return;
        }
        // SAFETY: a method of the class's.
        let own = unsafe { method_getImplementation(method) };
        // SAFETY: Metal says that the method has this type.
        let own = unsafe { std::mem::transmute::<*const c_void, Compile>(own) };
        // Before it is needed.
        let _ = OWN.set(own);
        // SAFETY: `compile` takes what the method does, and does the same.
        unsafe { method_setImplementation(method, compile as *const c_void) };
    });
}

/// A shader to compile, whose objects it keeps.
struct Shader {
    device: Id,
    source: Id,
    /// As was asked for.
    options: Id,
    /// As 3.0.
    older: Id,
    then: *mut Block,
}

/// In place of the device's own: tells `then` later, from another thread.
unsafe extern "C" fn compile(device: Id, name: Id, source: Id, options: Id, then: *const Block) {
    let version = send!(options, c"languageVersion"; usize);
    if version <= VERSION || then.is_null() || is_exact(source) {
        if let Some(own) = OWN.get() {
            // SAFETY: as this was called.
            unsafe { own(device, name, source, options, then) };
        }
        return;
    }
    let older = send!(options, c"copy"; Id);
    send!(older, c"setLanguageVersion:", VERSION => usize; ());
    let shader = Box::new(Shader {
        device: send!(device, c"retain"; Id),
        source: send!(source, c"copy"; Id),
        options: send!(options, c"copy"; Id),
        older,
        // SAFETY: a block, which is on the caller's stack until it is copied.
        then: unsafe { _Block_copy(then) },
    });
    // SAFETY: it takes any class.
    let queue = unsafe { dispatch_get_global_queue(USER_WAITS, 0) };
    // Not here: the caller may keep others from compiling meanwhile.
    // SAFETY: `work` takes the box, and is called once.
    unsafe { dispatch_async_f(queue, Box::into_raw(shader).cast(), work) };
}

/// Whether `source` has [`EXACT`] in it.
fn is_exact(source: Id) -> bool {
    let text = send!(source, c"UTF8String"; *const c_char);
    // SAFETY: a C string that stays as long as the source, or null.
    !text.is_null() && !unsafe { libc::strstr(text, EXACT.as_ptr()) }.is_null()
}

extern "C" fn work(shader: Id) {
    // SAFETY: from `compile`, for this alone.
    let shader = unsafe { Box::from_raw(shader.cast::<Shader>()) };
    // SAFETY: popped below, on the same thread.
    let pool = unsafe { objc_autoreleasePoolPush() };
    let (mut library, mut error) = (std::ptr::null_mut(), std::ptr::null_mut());
    for options in [shader.older, shader.options] {
        error = std::ptr::null_mut();
        library = send!(
            shader.device,
            c"newLibraryWithSource:options:error:",
            shader.source => Id,
            options => Id,
            &raw mut error => *mut Id;
            Id
        );
        if !library.is_null() {
            break;
        }
    }
    // SAFETY: a block, copied above, starts so.
    let then = unsafe { (*shader.then).invoke };
    // SAFETY: it takes these, and keeps what it needs.
    unsafe { then(shader.then, library, error) };
    // SAFETY: copied above, and used no more.
    unsafe { _Block_release(shader.then) };
    for object in [
        library,
        shader.device,
        shader.source,
        shader.options,
        shader.older,
    ] {
        send!(object, c"release"; ());
    }
    // SAFETY: pushed above, and what it holds is used no more.
    unsafe { objc_autoreleasePoolPop(pool) };
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc::{Receiver, Sender, channel};
    use std::time::Duration;

    use super::*;

    unsafe extern "C" {
        static _NSConcreteStackBlock: c_void;
    }

    #[link(name = "Metal", kind = "framework")]
    unsafe extern "C" {
        fn MTLCreateSystemDefaultDevice() -> Id;
    }

    /// What a block's third word of its own points to.
    #[repr(C)]
    struct About {
        reserved: usize,
        size: usize,
    }

    /// A block that says whether there is a library, and an error.
    #[repr(C)]
    struct Told {
        block: Block,
        about: *const About,
        tell: *const Sender<(bool, bool)>,
    }

    unsafe extern "C" fn told(block: *const Block, library: Id, error: Id) {
        // SAFETY: only `Told`'s block does this, and its sender stays.
        let told = unsafe { &*block.cast::<Told>() };
        // SAFETY: as above.
        let tell = unsafe { &*told.tell };
        tell.send((!library.is_null(), !error.is_null())).unwrap();
    }

    fn text(says: &CStr) -> Id {
        // SAFETY: a C string.
        let class = unsafe { objc_getClass(c"NSString".as_ptr()) };
        send!(class, c"stringWithUTF8String:", says.as_ptr() => *const c_char; Id)
    }

    unsafe extern "C" {
        fn objc_getClass(name: *const c_char) -> Id;
    }

    /// Compiles `source` as `version`, as `MoltenVK` does, and gives whether
    /// there is a library, and an error.
    fn compiled(source: &CStr, version: usize) -> (bool, bool) {
        // SAFETY: it takes nothing.
        let device = unsafe { MTLCreateSystemDefaultDevice() };
        hurry();
        // SAFETY: a C string.
        let class = unsafe { objc_getClass(c"MTLCompileOptions".as_ptr()) };
        let options = send!(class, c"new"; Id);
        send!(options, c"setLanguageVersion:", version => usize; ());
        let (tell, heard): (_, Receiver<_>) = channel();
        let about = About {
            reserved: 0,
            size: size_of::<Told>(),
        };
        let then = Told {
            block: Block {
                class: (&raw const _NSConcreteStackBlock).cast_mut(),
                flags: 0,
                reserved: 0,
                invoke: told,
            },
            about: &raw const about,
            tell: &raw const tell,
        };
        send!(
            device,
            c"newLibraryWithSource:options:completionHandler:",
            text(source) => Id,
            options => Id,
            (&raw const then).cast() => *const Block;
            ()
        );
        // What the block points to stays until then.
        heard.recv_timeout(Duration::from_secs(60)).unwrap()
    }

    /// `MTLLanguageVersion3_2`, which this Mac may have.
    const NEWER: usize = (3 << 16) + 2;

    /// Whether this Mac has a GPU and knows [`NEWER`], which it is an
    /// exception to ask for if not. What it starts with is the newest.
    fn knows_newer() -> bool {
        // SAFETY: it takes nothing.
        let device = unsafe { MTLCreateSystemDefaultDevice() };
        // SAFETY: a C string.
        let class = unsafe { objc_getClass(c"MTLCompileOptions".as_ptr()) };
        let options = send!(class, c"new"; Id);
        !device.is_null() && send!(options, c"languageVersion"; usize) >= NEWER
    }

    #[test]
    fn a_shader_is_compiled_as_an_older_version() {
        if !knows_newer() {
            return;
        }
        let older = c"#if __METAL_VERSION__ > 300\n#error newer\n#endif\nkernel void a() {}";
        assert_eq!(compiled(older, NEWER), (true, false));
    }

    #[test]
    fn a_shader_that_needs_a_newer_version_has_it() {
        if !knows_newer() {
            return;
        }
        let newer = c"#if __METAL_VERSION__ < 320\n#error older\n#endif\nkernel void a() {}";
        assert_eq!(compiled(newer, NEWER), (true, false));
        // Versions before that would not say no to this.
        let exact = c"#pragma metal fp math_mode(safe)\n#if __METAL_VERSION__ < 320\n#error older\n#endif\nkernel void a() {}";
        assert!(compiled(exact, NEWER).0);
        // As old a one as asked for.
        let oldest = c"#if __METAL_VERSION__ > 240\n#error newer\n#endif\nkernel void a() {}";
        assert_eq!(compiled(oldest, (2 << 16) + 4), (true, false));
    }

    #[test]
    fn a_shader_that_is_wrong_says_so() {
        if knows_newer() {
            assert_eq!(compiled(c"kernel void a( {}", NEWER), (false, true));
        }
    }
}
