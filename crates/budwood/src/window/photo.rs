//! Pictures as files, by macOS's `ImageIO`.

use std::ffi::{CStr, c_void};
use std::ptr::null_mut;

use super::{
    CFRelease, CGColorSpaceCreateWithName, Id, Rect, class, kCGColorSpaceSRGB, objc_msgSend,
    pooled, sel_registerName, string,
};

#[link(name = "CoreGraphics", kind = "framework")]
unsafe extern "C" {
    fn CGBitmapContextCreate(
        data: *mut c_void,
        width: usize,
        height: usize,
        bits: usize,
        stride: usize,
        space: Id,
        info: u32,
    ) -> Id;
    fn CGBitmapContextCreateImage(context: Id) -> Id;
    fn CGContextDrawImage(context: Id, at: Rect, image: Id);
    fn CGImageGetWidth(image: Id) -> usize;
    fn CGImageGetHeight(image: Id) -> usize;
}

#[link(name = "ImageIO", kind = "framework")]
unsafe extern "C" {
    static kCGImageDestinationLossyCompressionQuality: Id;
    static kCGImagePropertyOrientation: Id;
    fn CGImageDestinationCreateWithData(
        data: Id,
        kind: Id,
        count: usize,
        options: *const c_void,
    ) -> Id;
    fn CGImageDestinationAddImage(destination: Id, image: Id, properties: Id);
    fn CGImageDestinationFinalize(destination: Id) -> bool;
    fn CGImageSourceCreateWithData(data: Id, options: *const c_void) -> Id;
    fn CGImageSourceCreateImageAtIndex(source: Id, index: usize, options: *const c_void) -> Id;
}

/// `kCGImageAlphaNoneSkipLast`: the fourth byte means nothing.
const NO_ALPHA: u32 = 5;
/// The type of a PNG.
pub(super) const PNG: &CStr = c"public.png";
/// The largest side of a picture that is read.
const MOST: usize = 16384;

/// Lets go of what is not null.
fn release(objects: &[Id]) {
    for &object in objects {
        if !object.is_null() {
            // SAFETY: the callers made it, and do not use it again.
            unsafe { CFRelease(object) };
        }
    }
}

/// What draws in `pixels`, of a picture of `width` by `height`, for as long as
/// they are there: red is lowest.
fn context(pixels: &mut [u32], (width, height): (usize, usize)) -> Id {
    assert_eq!(pixels.len(), width * height);
    // SAFETY: a constant of the framework's.
    let space = unsafe { CGColorSpaceCreateWithName(kCGColorSpaceSRGB) };
    let data = pixels.as_mut_ptr().cast();
    // SAFETY: there are `height` rows of `width` pixels of 4 bytes, which
    // outlive the context.
    let context =
        unsafe { CGBitmapContextCreate(data, width, height, 8, 4 * width, space, NO_ALPHA) };
    release(&[space]);
    context
}

/// The file of type `kind` of `pixels`, red lowest, of a picture of `size`.
fn file(
    kind: &CStr,
    mut pixels: Vec<u32>,
    size: (usize, usize),
    properties: Id,
) -> Option<Vec<u8>> {
    let context = context(&mut pixels, size);
    // SAFETY: a context, or null, which makes no image.
    let image = unsafe { CGBitmapContextCreateImage(context) };
    // It is let go of with the pool.
    let made = send!(class(c"NSMutableData"), c"data"; Id);
    // SAFETY: data to write to, a type's name and no options.
    let file = unsafe { CGImageDestinationCreateWithData(made, string(kind), 1, std::ptr::null()) };
    let written = !image.is_null() && !file.is_null() && {
        // SAFETY: both are there, and the properties are a dictionary or null.
        unsafe { CGImageDestinationAddImage(file, image, properties) };
        // SAFETY: as above.
        unsafe { CGImageDestinationFinalize(file) }
    };
    release(&[file, image, context]);
    let from = send!(made, c"bytes"; *const u8);
    let len = send!(made, c"length"; usize);
    // SAFETY: the data has so many bytes there, until the pool is drained.
    written.then(|| unsafe { std::slice::from_raw_parts(from, len) }.to_vec())
}

/// The PNG of `pixels`, red lowest, of a picture of `size`.
pub(super) fn png(pixels: Vec<u32>, size: (usize, usize)) -> Option<Vec<u8>> {
    pooled(|| file(PNG, pixels, size, null_mut()))
}

/// The JPEG of `pixels`, red lowest, of a picture of `size`, as good as
/// `quality` of 100, which says that it has to be turned by `quarters` to the
/// right to be upright.
pub(crate) fn jpeg(
    pixels: Vec<u32>,
    size: (usize, usize),
    quality: u8,
    quarters: u8,
) -> Option<Vec<u8>> {
    /// Exif's numbers of these turns.
    const TURNS: [i32; 4] = [1, 6, 3, 8];
    pooled(|| {
        let numbers = class(c"NSNumber");
        let quality = f64::from(quality.min(100)) / 100.0;
        let quality = send!(numbers, c"numberWithDouble:", quality => f64; Id);
        let turn = TURNS[usize::from(quarters % 4)];
        let turn = send!(numbers, c"numberWithInt:", turn => i32; Id);
        let properties = send!(class(c"NSMutableDictionary"), c"dictionary"; Id);
        // SAFETY: a constant of the framework's.
        let key = unsafe { kCGImageDestinationLossyCompressionQuality };
        send!(properties, c"setObject:forKey:", quality => Id, key => Id; ());
        // SAFETY: as above.
        let key = unsafe { kCGImagePropertyOrientation };
        send!(properties, c"setObject:forKey:", turn => Id, key => Id; ());
        file(c"public.jpeg", pixels, size, properties)
    })
}

/// The pixels of the picture in `file`, red lowest, and its size.
pub(crate) fn read(file: &[u8]) -> Option<(Vec<u32>, (usize, usize))> {
    pooled(|| {
        let data = send!(
            class(c"NSData"),
            c"dataWithBytes:length:",
            file.as_ptr() => *const u8,
            file.len() => usize;
            Id
        );
        // SAFETY: data, and no options.
        let source = unsafe { CGImageSourceCreateWithData(data, std::ptr::null()) };
        if source.is_null() {
            return None;
        }
        // SAFETY: a source, whose first picture may not be there.
        let image = unsafe { CGImageSourceCreateImageAtIndex(source, 0, std::ptr::null()) };
        release(&[source]);
        if image.is_null() {
            return None;
        }
        // SAFETY: an image.
        let width = unsafe { CGImageGetWidth(image) };
        // SAFETY: as above.
        let size = (width, unsafe { CGImageGetHeight(image) });
        let fits = (1..=MOST).contains(&size.0) && (1..=MOST).contains(&size.1);
        let drawn = fits.then(|| {
            let mut pixels = vec![0; size.0 * size.1];
            let context = context(&mut pixels, size);
            let whole = Rect {
                x: 0.0,
                y: 0.0,
                width: side(size.0),
                height: side(size.1),
            };
            // SAFETY: a context, or null, which draws nothing, and an image.
            unsafe { CGContextDrawImage(context, whole, image) };
            release(&[context]);
            (pixels, size)
        });
        release(&[image]);
        drawn
    })
}

fn side(side: usize) -> f64 {
    f64::from(u32::try_from(side).expect("a picture's side"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_picture_is_read_as_it_was_written() {
        let (red, blue) = (0xff00_00ff, 0xffff_0000);
        let pixels = vec![red, red, blue, blue];
        let file = png(pixels.clone(), (2, 2)).unwrap();
        assert_eq!(read(&file), Some((pixels, (2, 2))));
        assert_eq!(read(b"no picture"), None);
    }

    #[test]
    fn a_photo_says_how_to_turn_it_and_is_as_large_as_it_is_good() {
        let pixels: Vec<u32> = (0..4096_u32).map(|n| n.wrapping_mul(0x9e37_79b9)).collect();
        let photo = |quality, quarters| jpeg(pixels.clone(), (64, 64), quality, quarters).unwrap();
        let good = photo(95, 1);
        assert_eq!(good[..2], [0xff, 0xd8]);
        assert!(photo(20, 1).len() < good.len());
        assert_eq!(read(&good).unwrap().1, (64, 64));
        // Exif's tag of it, 0x112, one number of 16 bits.
        let turn = |photo: &[u8]| {
            let tag = [1, 0x12, 0, 3, 0, 0, 0, 1, 0];
            let at = photo.windows(9).position(|bytes| bytes == tag).unwrap();
            photo[at + 9]
        };
        assert_eq!([0, 1, 2, 3].map(|n| turn(&photo(90, n))), [1, 6, 3, 8]);
    }
}
