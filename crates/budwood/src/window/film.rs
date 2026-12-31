//! Films with the Mac's camera, for the app that is this Mac app.
//!
//! macOS asks the user, at the first, whether the app may, and shows its light
//! while it does. It films only while an app in Android takes pictures
//! (`camera.rs`). Those are too large to be said: budwood lends the app sheets
//! of memory both have, which it fills one after another. A program that is no
//! Mac app does not film, as macOS would ask for the Terminal it runs in.

use std::ffi::{CStr, c_char, c_void};
use std::ptr::{null, null_mut};
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};

use super::app::{class_addMethod, objc_allocateClassPair, objc_registerClassPair};
use super::block::Block;
use super::notify::text;
use super::{
    IOSurfaceGetBaseAddress, IOSurfaceGetBytesPerRow, IOSurfaceGetHeight, IOSurfaceGetWidth,
    IOSurfaceLock, IOSurfaceUnlock, Id, Surface, class, dispatch_async_f, far, objc_msgSend,
    pooled, sel_registerName, selector,
};
use crate::bundle;
use crate::camera::{Frame, cannot_film};
use crate::link::Message;
use crate::port::Right;

#[link(name = "AVFoundation", kind = "framework")]
unsafe extern "C" {
    static AVMediaTypeVideo: Id;
    static AVCaptureSessionPreset1920x1080: Id;
    static AVCaptureSessionPreset1280x720: Id;
}

#[link(name = "CoreMedia", kind = "framework")]
unsafe extern "C" {
    fn CMSampleBufferGetImageBuffer(sample: Id) -> Id;
}

#[link(name = "CoreVideo", kind = "framework")]
unsafe extern "C" {
    static kCVPixelBufferPixelFormatTypeKey: Id;
    fn CVPixelBufferLockBaseAddress(buffer: *const c_void, flags: u64) -> i32;
    fn CVPixelBufferUnlockBaseAddress(buffer: *const c_void, flags: u64) -> i32;
    fn CVPixelBufferGetPlaneCount(buffer: *const c_void) -> usize;
    fn CVPixelBufferGetBaseAddressOfPlane(buffer: *const c_void, plane: usize) -> *const u8;
    fn CVPixelBufferGetBytesPerRowOfPlane(buffer: *const c_void, plane: usize) -> usize;
    fn CVPixelBufferGetWidth(buffer: *const c_void) -> usize;
    fn CVPixelBufferGetHeight(buffer: *const c_void) -> usize;
}

unsafe extern "C" {
    fn dispatch_queue_create(label: *const c_char, attributes: *const c_void) -> Id;
}

/// `kCVPixelFormatType_420YpCbCr8BiPlanarVideoRange`: BT.709 of any camera that
/// films this large.
const VIDEO: u32 = u32::from_be_bytes(*b"420v");
/// `kCVPixelFormatType_OneComponent8`.
const BYTES: i64 = i64::from_be_bytes(*b"\0\0\0\0L008");
/// `kIOSurfaceLockReadOnly`, and `kCVPixelBufferLock_ReadOnly`.
const READ_ONLY: u32 = 1;
/// The largest picture there is room for.
const LARGEST: (usize, usize) = (1920, 1080);

/// Memory for one picture, which both processes have: a byte for how bright each
/// pixel is, and below that the colours of every two by two.
#[derive(Debug)]
pub(crate) struct Sheet(Surface);

// SAFETY: macOS lets any thread lock and read a surface.
unsafe impl Sync for Sheet {}

impl Sheet {
    pub(crate) fn new() -> Option<Self> {
        let (width, height) = LARGEST;
        pooled(|| Surface::of((width, height * 3 / 2), 1, BYTES).map(Self))
    }

    /// What gives another process this one.
    pub(crate) fn right(&self) -> Option<Right> {
        self.0.right()
    }

    /// The one that `right` stands for.
    pub(super) fn from_right(right: &Right) -> Option<Self> {
        let surface = Surface::from_right(right)?;
        // SAFETY: a surface.
        let width = unsafe { IOSurfaceGetWidth(surface.0) };
        // SAFETY: as above.
        let height = unsafe { IOSurfaceGetHeight(surface.0) };
        ((width, height) == (LARGEST.0, LARGEST.1 * 3 / 2)).then_some(Self(surface))
    }

    /// Gives `each` where every row of a picture of `size` is, and how many
    /// bytes it has: first those of how bright it is.
    fn rows(&self, size: (usize, usize), options: u32, mut each: impl FnMut(*mut u8)) -> bool {
        let (width, height) = size;
        let is_one = width % 2 == 0 && height % 2 == 0 && width > 0 && height > 0;
        if !is_one || width > LARGEST.0 || height > LARGEST.1 {
            return false;
        }
        // SAFETY: a surface; the CPU has it until it is unlocked.
        if unsafe { IOSurfaceLock(self.0.0, options, null_mut()) } != 0 {
            return false;
        }
        // SAFETY: as above.
        let stride = unsafe { IOSurfaceGetBytesPerRow(self.0.0) };
        // SAFETY: as above.
        let base = unsafe { IOSurfaceGetBaseAddress(self.0.0) }.cast::<u8>();
        for row in (0..height).chain(LARGEST.1..LARGEST.1 + height / 2) {
            // SAFETY: it has as many rows for either, each as wide as the largest.
            each(unsafe { base.add(row * stride) });
        }
        // SAFETY: locked above.
        unsafe { IOSurfaceUnlock(self.0.0, options, null_mut()) };
        true
    }

    /// The picture of `size` in it.
    pub(crate) fn read(&self, size: (usize, usize)) -> Option<Frame> {
        let (width, height) = size;
        let room = if width <= LARGEST.0 && height <= LARGEST.1 {
            width * height
        } else {
            0
        };
        let mut all = Vec::with_capacity(room * 3 / 2);
        let has = self.rows(size, READ_ONLY, |row| {
            // SAFETY: a row is at least as wide, and is locked.
            all.extend_from_slice(unsafe { std::slice::from_raw_parts(row, width) });
        });
        has.then(|| Frame::filmed(size, all))
    }

    /// Puts the picture `buffer` in it, or as much of its middle as it has room
    /// for, and gives how large that is.
    fn fill(&self, buffer: Id) -> Option<(usize, usize)> {
        // SAFETY: a pixel buffer, which the CPU has until it is unlocked.
        if unsafe { CVPixelBufferLockBaseAddress(buffer, READ_ONLY.into()) } != 0 {
            return None;
        }
        // SAFETY: a pixel buffer.
        let has = (unsafe { CVPixelBufferGetWidth(buffer) }, unsafe {
            CVPixelBufferGetHeight(buffer)
        });
        let size = (has.0.min(LARGEST.0) & !1, has.1.min(LARGEST.1) & !1);
        // Where its middle starts, at a whole pair.
        let (left, top) = ((has.0 - size.0) / 4 * 2, (has.1 - size.1) / 4 * 2);
        let plane = |plane: usize| {
            // SAFETY: a locked pixel buffer.
            let base = unsafe { CVPixelBufferGetBaseAddressOfPlane(buffer, plane) };
            // SAFETY: as above.
            (base, unsafe {
                CVPixelBufferGetBytesPerRowOfPlane(buffer, plane)
            })
        };
        // SAFETY: as above.
        let two = unsafe { CVPixelBufferGetPlaneCount(buffer) } == 2;
        let planes = [plane(0), plane(1)];
        let there = two && planes.iter().all(|(base, _)| !base.is_null());
        let mut row = 0;
        let done = there
            && self.rows(size, 0, |to| {
                let ((base, stride), y) = if row < size.1 {
                    (planes[0], top + row)
                } else {
                    (planes[1], top / 2 + row - size.1)
                };
                // SAFETY: the plane has this row, and as many bytes in it.
                let from = unsafe { base.add(y * stride + left) };
                // SAFETY: a row of the sheet has room for as many, and is no
                // memory of the camera's.
                unsafe { to.copy_from_nonoverlapping(from, size.0) };
                row += 1;
            });
        // SAFETY: locked above.
        unsafe { CVPixelBufferUnlockBaseAddress(buffer, READ_ONLY.into()) };
        done.then_some(size)
    }
}

/// What budwood has lent, and wants.
#[derive(Debug)]
struct Lent {
    wanted: bool,
    /// Each sheet's number, and whether it may be filled.
    sheets: Vec<(u32, Sheet, bool)>,
}

static LENT: Mutex<Lent> = Mutex::new(Lent {
    wanted: false,
    sheets: Vec::new(),
});

fn lent() -> MutexGuard<'static, Lent> {
    // Every update leaves it consistent.
    LENT.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Pictures may be put in `sheet`, which budwood knows by `number`.
pub(super) fn take(number: u32, sheet: Sheet) {
    lent().sheets.push((number, sheet, true));
}

/// budwood has seen what is in sheet `number`.
pub(super) fn again(number: u32) {
    for (_, _, free) in lent().sheets.iter_mut().filter(|sheet| sheet.0 == number) {
        *free = true;
    }
}

/// Films, or no longer.
pub(super) fn want(wanted: bool) {
    if !bundle::is_own() {
        if wanted {
            cannot_film();
        }
        return;
    }
    let mut lent = lent();
    lent.wanted = wanted;
    if !wanted {
        lent.sheets.clear();
    }
    drop(lent);
    soon();
}

/// The queue it films on: it takes a while to start, which no window waits for.
fn queue() -> Id {
    static QUEUE: OnceLock<usize> = OnceLock::new();
    queue_of(&QUEUE, c"budwood.film")
}

/// The queue in `made`, with that name, which does one thing after another.
pub(super) fn queue_of(made: &OnceLock<usize>, name: &CStr) -> Id {
    // SAFETY: a C string, and no attributes.
    let make = || unsafe { dispatch_queue_create(name.as_ptr(), null()) }.expose_provenance();
    std::ptr::with_exposed_provenance_mut(*made.get_or_init(make))
}

fn soon() {
    // SAFETY: a function that takes nothing, on a queue that is never freed.
    unsafe { dispatch_async_f(queue(), null_mut(), follow) };
}

/// The user has said whether it may.
static ANSWERED: Block<unsafe extern "C" fn(Id, bool)> = Block::new(answered);

unsafe extern "C" fn answered(_: Id, _: bool) {
    soon();
}

/// Starts or stops as is wanted, on its queue.
unsafe extern "C" fn follow(_: *mut c_void) {
    /// What films now. Only this queue looks.
    static SESSION: Mutex<Option<usize>> = Mutex::new(None);
    pooled(|| {
        let wanted = lent().wanted;
        let mut session = SESSION.lock().unwrap_or_else(PoisonError::into_inner);
        match (wanted, *session) {
            (true, None) if may(&camera()) => {
                *session = begin().map(<*mut c_void>::expose_provenance);
                if session.is_none() {
                    eprintln!("budwood: an app wants to take pictures, and the Mac has no camera");
                }
            }
            (false, Some(old)) => {
                let old: Id = std::ptr::with_exposed_provenance_mut(old);
                // Another may be the Mac's camera by the next time.
                send!(old, c"stopRunning"; ());
                send!(old, c"release"; ());
                *session = None;
            }
            _ => {}
        }
    });
}

fn camera() -> Device {
    Device {
        // SAFETY: a constant of the framework's.
        media: unsafe { AVMediaTypeVideo },
        why: "NSCameraUsageDescription",
        does: "film",
        setting: "Camera",
        answered: &ANSWERED,
    }
}

/// A device that macOS lets an app use only if the user does.
pub(super) struct Device {
    pub(super) media: Id,
    /// Where the app's `Info.plist` says why it wants it.
    pub(super) why: &'static str,
    /// What it does with it, and what macOS's settings call it.
    pub(super) does: &'static str,
    pub(super) setting: &'static str,
    /// What is called once the user has said whether it may.
    pub(super) answered: &'static Block<unsafe extern "C" fn(Id, bool)>,
}

/// Whether the user lets the app use `device`. If they have not been asked they
/// are, and what is called then is to look again.
pub(super) fn may(device: &Device) -> bool {
    /// `AVAuthorizationStatus`.
    const NOT_ASKED: i64 = 0;
    const MAY: i64 = 3;
    let bundle = send!(class(c"NSBundle"), c"mainBundle"; Id);
    let why = text(device.why);
    if send!(bundle, c"objectForInfoDictionaryKey:", why => Id; Id).is_null() {
        // macOS ends a program that asks and does not say why.
        eprintln!(
            "budwood: this Mac app is of before it could {}. Make it again",
            device.does
        );
        return false;
    }
    let devices = class(c"AVCaptureDevice");
    match send!(devices, c"authorizationStatusForMediaType:", device.media => Id; i64) {
        MAY => return true,
        NOT_ASKED => {
            let done = std::ptr::from_ref(device.answered).cast_mut().cast();
            send!(
                devices,
                c"requestAccessForMediaType:completionHandler:",
                device.media => Id, done => Id; ()
            );
        }
        _ => eprintln!(
            "budwood: macOS does not let this app {}: it can be allowed in System Settings > \
             Privacy & Security > {}",
            device.does, device.setting
        ),
    }
    false
}

/// Has the Mac's camera film. None if there is none.
fn begin() -> Option<Id> {
    // SAFETY: a constant of the framework's.
    let video = unsafe { AVMediaTypeVideo };
    let device = send!(
        class(c"AVCaptureDevice"),
        c"defaultDeviceWithMediaType:", video => Id; Id
    );
    let input = send!(
        class(c"AVCaptureDeviceInput"),
        c"deviceInputWithDevice:error:", device => Id, null_mut() => Id; Id
    );
    if device.is_null() || input.is_null() {
        return None;
    }
    let session = send!(class(c"AVCaptureSession"), c"new"; Id);
    let output = output();
    send!(session, c"beginConfiguration"; ());
    let both = send!(session, c"canAddInput:", input => Id; bool)
        && send!(session, c"canAddOutput:", output => Id; bool);
    if both {
        send!(session, c"addInput:", input => Id; ());
        send!(session, c"addOutput:", output => Id; ());
        // SAFETY: constants of the framework's.
        let sizes = unsafe {
            [
                AVCaptureSessionPreset1920x1080,
                AVCaptureSessionPreset1280x720,
            ]
        };
        // One that has neither films as it does.
        for size in sizes {
            if send!(session, c"canSetSessionPreset:", size => Id; bool) {
                send!(session, c"setSessionPreset:", size => Id; ());
                break;
            }
        }
    }
    send!(session, c"commitConfiguration"; ());
    // The session keeps it.
    send!(output, c"release"; ());
    if both {
        send!(session, c"startRunning"; ());
        Some(session)
    } else {
        send!(session, c"release"; ());
        None
    }
}

/// What gives the pictures, one at a time, as video has them.
fn output() -> Id {
    let format = send!(
        class(c"NSNumber"),
        c"numberWithUnsignedInt:", VIDEO => u32; Id
    );
    // SAFETY: a constant of the framework's.
    let key = unsafe { kCVPixelBufferPixelFormatTypeKey };
    let settings = send!(
        class(c"NSDictionary"),
        c"dictionaryWithObject:forKey:", format => Id, key => Id; Id
    );
    let output = send!(class(c"AVCaptureVideoDataOutput"), c"new"; Id);
    send!(output, c"setVideoSettings:", settings => Id; ());
    send!(
        output,
        c"setSampleBufferDelegate:queue:",
        listener() => Id, queue() => Id; ()
    );
    output
}

/// What hears of each picture, made once.
fn listener() -> Id {
    static LISTENER: OnceLock<usize> = OnceLock::new();
    let made = LISTENER.get_or_init(|| {
        const NAME: &CStr = c"captureOutput:didOutputSampleBuffer:fromConnection:";
        // SAFETY: a new class of a name of budwood's own, made once.
        let made =
            unsafe { objc_allocateClassPair(class(c"NSObject"), c"BudwoodFilm".as_ptr(), 0) };
        let method = filmed as *const c_void;
        // SAFETY: the class is not registered yet, and the method takes an
        // object, a sample and an object and returns nothing, as its type says.
        unsafe { class_addMethod(made, selector(NAME), method, c"v@:@^v@".as_ptr()) };
        // SAFETY: made above.
        unsafe { objc_registerClassPair(made) };
        // The output does not keep it, so nothing lets go of it.
        send!(made, c"new"; Id).expose_provenance()
    });
    std::ptr::with_exposed_provenance_mut(*made)
}

/// There is a picture: `sample` has it.
unsafe extern "C" fn filmed(_: Id, _: Id, _: Id, sample: Id, _: Id) {
    // SAFETY: a sample buffer, which has it for as long as this runs.
    let picture = unsafe { CMSampleBufferGetImageBuffer(sample) };
    if picture.is_null() {
        return;
    }
    let mut lent = lent();
    // Without a free one, budwood has not come to the last yet, and misses this.
    let Some((number, sheet, free)) = lent.sheets.iter_mut().find(|sheet| sheet.2) else {
        return;
    };
    if let Some((width, height)) = sheet.fill(picture) {
        *free = false;
        let side = |side: usize| u32::try_from(side).expect("no larger than a sheet");
        far::far().say(Message::Filmed {
            number: *number,
            size: (side(width), side(height)),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    unsafe extern "C" {
        fn CVPixelBufferCreate(
            allocator: Id,
            width: usize,
            height: usize,
            format: u32,
            attributes: Id,
            made: *mut Id,
        ) -> i32;
        fn CFRelease(object: Id);
    }

    /// What is in a sheet once a picture of `size` is put there, each of whose
    /// bytes is its row plus its column.
    fn put(size: (usize, usize)) -> Frame {
        let mut picture = null_mut();
        let none = null_mut();
        // SAFETY: a size and a format it knows, and a place for the buffer.
        let status =
            unsafe { CVPixelBufferCreate(none, size.0, size.1, VIDEO, none, &raw mut picture) };
        assert_eq!(status, 0);
        // SAFETY: made above.
        assert_eq!(unsafe { CVPixelBufferLockBaseAddress(picture, 0) }, 0);
        for (plane, rows) in [(0, size.1), (1, size.1 / 2)] {
            // SAFETY: a locked pixel buffer of two planes.
            let base = unsafe { CVPixelBufferGetBaseAddressOfPlane(picture, plane) };
            // SAFETY: as above.
            let stride = unsafe { CVPixelBufferGetBytesPerRowOfPlane(picture, plane) };
            for (y, x) in (0..rows).flat_map(|y| (0..size.0).map(move |x| (y, x))) {
                let level = u8::try_from((y + x) % 251).unwrap();
                // SAFETY: within the plane.
                let at = unsafe { base.add(y * stride + x) }.cast_mut();
                // SAFETY: as above, and nobody else has it.
                unsafe { at.write(level) };
            }
        }
        // SAFETY: locked above.
        unsafe { CVPixelBufferUnlockBaseAddress(picture, 0) };
        let sheet = Sheet::new().expect("memory");
        // The other process has it by a right.
        let same = Sheet::from_right(&sheet.right().expect("a right")).expect("the same");
        let has = same.fill(picture).expect("it fits");
        // SAFETY: made above.
        unsafe { CFRelease(picture) };
        sheet.read(has).expect("a picture")
    }

    #[test]
    fn a_picture_goes_through_a_sheet() {
        let frame = put((64, 48));
        assert_eq!((frame.width, frame.height), (64, 48));
        assert_eq!((frame.bright.len(), frame.colors.len()), (64 * 48, 64 * 24));
        assert_eq!(
            (frame.bright[64 * 47 + 3], frame.colors[64 * 23 + 5]),
            (50, 28)
        );
        // Of a larger one, its middle.
        let frame = put((2000, 1200));
        assert_eq!((frame.width, frame.height), LARGEST);
        assert_eq!((frame.bright[0], frame.colors[0]), (100, 70));
    }

    #[test]
    fn a_sheet_has_no_picture_larger_than_it() {
        let sheet = Sheet::new().unwrap();
        for size in [(1922, 1080), (1920, 1082), (0, 2), (3, 2), (2, 3)] {
            assert!(sheet.read(size).is_none(), "{size:?}");
        }
        assert!(sheet.read(LARGEST).is_some());
        // One that shows a display is none.
        let other = Surface::new(16, 16).unwrap();
        assert!(Sheet::from_right(&other.right().unwrap()).is_none());
    }

    #[test]
    fn pictures_are_heard_of() {
        pooled(|| {
            let filmed = selector(c"captureOutput:didOutputSampleBuffer:fromConnection:");
            assert!(send!(listener(), c"respondsToSelector:", filmed => Id; bool));
            let output = output();
            let delegate = send!(output, c"sampleBufferDelegate"; Id);
            assert_eq!(delegate, listener());
            send!(output, c"release"; ());
        });
    }

    #[test]
    fn a_program_that_is_no_mac_app_does_not_film() {
        want(true);
        assert!(!lent().wanted);
    }
}
