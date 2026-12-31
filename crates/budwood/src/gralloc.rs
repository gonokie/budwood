//! Android's graphics buffer allocator, `IAllocator`: every surface an app
//! draws to, and every frame passed between programs, is one of its
//! buffers.
//!
//! budwood's are plain memory files (see [`lx::gralloc`]), which the CPU
//! uses as it is and the Mac's GPU can too: they share one memory. Programs
//! map them with the library [`crate::mapper`] makes.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use lx::binder::Sender;
use lx::binder::host::{HostService, UNKNOWN_TRANSACTION, Version};
use lx::binder::parcel::{Parcel, Reader};
use lx::fs::{Description, OpenFile};
use lx::gralloc::{Buffer, Descriptor, HEADER_SIZE, NAME_SIZE, Refusal};
use lx::syscall::gralloc::{HANDLE_INTS, buffer_file};

use crate::mapper;

/// The HAL's package, as a manifest declares it.
pub const PACKAGE: &str = "android.hardware.graphics.allocator";
/// Its interface and instance.
pub const INSTANCE: &str = "IAllocator/default";
/// Its name in servicemanager.
pub const NAME: &str = "android.hardware.graphics.allocator.IAllocator/default";
/// Its interface version, and its hash, as the image's version 2 has it.
pub const VERSION: Version = Version {
    number: 2,
    hash: "9499fec09c544e9de5be3c87125721600f8ade66",
};

/// `IAllocator`'s calls.
const ALLOCATE: u32 = 1;
const ALLOCATE2: u32 = 2;
const IS_SUPPORTED: u32 = 3;
const GET_IMAPPER_LIBRARY_SUFFIX: u32 = 4;

/// The most buffers one call makes: as many as a queue of them has.
const MAX_COUNT: i32 = 64;

/// An `AllocationError`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Error {
    BadDescriptor = 0,
    NoResources = 1,
    Unsupported = 2,
}

impl From<Refusal> for Error {
    fn from(refusal: Refusal) -> Self {
        match refusal {
            Refusal::Bad => Self::BadDescriptor,
            Refusal::Unsupported => Self::Unsupported,
        }
    }
}

/// `IAllocator`.
#[derive(Debug)]
pub struct Allocator;

/// A new buffer as `asked`, with a number no other has, and its file.
pub(crate) fn buffer(asked: Descriptor) -> Result<(Buffer, OpenFile), Error> {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let buffer = Buffer::new(NEXT.fetch_add(1, Ordering::Relaxed), asked)?;
    let file = buffer_file(&buffer).map_err(|_| Error::NoResources)?;
    Ok((buffer, file))
}

/// A new buffer as `asked`, of 32-bit pixels, with what `draw` draws in it: it
/// is given the pixels, all 0, and how far apart rows are.
pub(crate) fn drawn(
    asked: Descriptor,
    draw: impl FnOnce(&mut [u32], usize),
) -> Option<(Buffer, Arc<Description>)> {
    let (buffer, file) = buffer(asked).ok()?;
    let stride = usize::try_from(buffer.stride()).ok()?;
    let height = usize::try_from(buffer.descriptor.height).ok()?;
    let mut pixels = vec![0; stride.checked_mul(height)?];
    draw(&mut pixels, stride);
    // SAFETY: any bytes are a `u8`.
    let (_, bytes, _) = unsafe { pixels.align_to::<u8>() };
    let written = file.pwrite(bytes, HEADER_SIZE).ok()?;
    (written == bytes.len()).then(|| (buffer, Arc::new(Description::from(file))))
}

/// The `BufferDescriptorInfo` a call carries, and whether it asks for
/// options besides, of which budwood has none.
fn descriptor(r: &mut Reader<'_>) -> Option<(Descriptor, bool)> {
    // Present, and its size.
    if r.i32()? != 1 {
        return None;
    }
    r.i32()?;
    let name = r.bytes().filter(|name| name.len() == NAME_SIZE)?;
    let len = name.iter().position(|&b| b == 0).unwrap_or(NAME_SIZE);
    let descriptor = Descriptor {
        name: name[..len].to_vec(),
        width: r.i32()?,
        height: r.i32()?,
        layers: r.i32()?,
        format: r.i32()?,
        usage: r.i64()?.cast_unsigned(),
        reserved: u64::try_from(r.i64()?).ok()?,
    };
    let options = r.i32()?;
    Some((descriptor, options > 0))
}

/// A `NativeHandle` with `file`, as the mapper takes it.
fn put_handle(reply: &mut Parcel, file: Arc<Description>) {
    reply.i32(1).parcelable(|handle| {
        // One ParcelFileDescriptor, present and with no second file for
        // its errors.
        handle.i32(1).i32(1).i32(0).file(file);
        handle.i32(1);
        for int in HANDLE_INTS {
            handle.i32(int);
        }
    });
}

impl Allocator {
    /// `allocate2`: `count` new buffers, each as `asked`.
    fn allocate(&self, r: &mut Reader<'_>) -> Result<Parcel, Error> {
        let (asked, options) = descriptor(r).ok_or(Error::BadDescriptor)?;
        let count = r.i32().filter(|&n| n > 0).ok_or(Error::BadDescriptor)?;
        if options {
            return Err(Error::Unsupported);
        }
        if count > MAX_COUNT {
            return Err(Error::NoResources);
        }
        let mut stride = 0;
        let mut files = Vec::new();
        for _ in 0..count {
            let (buffer, file) = buffer(asked.clone())?;
            stride = buffer.stride();
            files.push(Arc::new(Description::from(file)));
        }
        let mut reply = Parcel::new();
        reply.no_exception().i32(1).parcelable(|result| {
            result.i32(stride.cast_signed()).i32(count);
            for file in files {
                put_handle(result, file);
            }
        });
        Ok(reply)
    }
}

impl HostService for Allocator {
    fn descriptor(&self) -> &str {
        "android.hardware.graphics.allocator.IAllocator"
    }

    fn version(&self) -> Option<Version> {
        Some(VERSION)
    }

    fn call(&self, code: u32, data: &[u8], _sender: Sender) -> Result<Parcel, i32> {
        let mut r = Reader::new(data);
        match code {
            // For mappers before version 5.
            ALLOCATE => Parcel::unsupported("budwood allocates with allocate2"),
            ALLOCATE2 => {
                r.interface_token();
                self.allocate(&mut r).or_else(|error| {
                    Parcel::service_specific(error as i32, "budwood has no such buffers")
                })
            }
            IS_SUPPORTED => {
                r.interface_token();
                let supported = descriptor(&mut r)
                    .is_some_and(|(asked, options)| !options && Buffer::new(0, asked).is_ok());
                Parcel::ok(|reply| {
                    reply.bool(supported);
                })
            }
            GET_IMAPPER_LIBRARY_SUFFIX => Parcel::ok(|reply| {
                reply.string(Some(mapper::SUFFIX));
            }),
            _ => Err(UNKNOWN_TRANSACTION),
        }
    }
}

/// The HAL, by its name in servicemanager.
pub fn service() -> (String, Arc<dyn HostService>) {
    (NAME.to_owned(), Arc::new(Allocator))
}

#[cfg(test)]
mod tests {
    use lx::binder::parcel::{EX_SERVICE_SPECIFIC, EX_UNSUPPORTED_OPERATION};

    use super::*;
    use crate::testing::{SENDER, reply};

    /// A call for `count` buffers of `width` by 50 RGBA pixels, each with
    /// `options` options.
    fn request(width: i32, options: i32, count: i32) -> Vec<u8> {
        let mut p = Parcel::new();
        p.interface_token(Allocator.descriptor())
            .i32(1)
            .parcelable(|d| {
                d.i32(128);
                let mut name = [0; 128];
                name[..4].copy_from_slice(b"test");
                for word in name.as_chunks::<4>().0 {
                    d.i32(i32::from_le_bytes(*word));
                }
                d.i32(width)
                    .i32(50)
                    .i32(1)
                    .i32(1)
                    .i64(0x33)
                    .i64(0)
                    .i32(options);
            });
        p.i32(count);
        p.into_data()
    }

    fn call(code: u32, data: &[u8]) -> Parcel {
        Allocator.call(code, data, SENDER).unwrap()
    }

    fn error(data: &[u8]) -> i32 {
        let reply = call(ALLOCATE2, data).into_data();
        let mut r = Reader::new(&reply);
        assert_eq!(r.i32(), Some(EX_SERVICE_SPECIFIC));
        r.string().unwrap();
        assert_eq!(r.i32(), Some(0));
        r.i32().unwrap()
    }

    #[test]
    fn it_makes_buffers_the_mapper_takes() {
        let reply = call(ALLOCATE2, &request(100, 0, 2)).into_data();
        let mut r = Reader::new(&reply);
        let mut words = |n: usize| -> Vec<i32> { (0..n).map(|_| r.i32().unwrap()).collect() };
        // No exception; present; its size; the stride; two handles.
        assert_eq!(words(2), [0, 1]);
        let size = usize::try_from(words(1)[0]).unwrap();
        assert_eq!(size, reply.len() - 8);
        assert_eq!(words(2), [100, 2]);
        for index in 0..2 {
            // Present; its size, with a 24-byte object for the file; one
            // descriptor, present, alone.
            assert_eq!(words(5), [1, 48, 1, 1, 0]);
            assert_eq!(words(6)[2], index, "the file's number");
            assert_eq!(words(2), [1, HANDLE_INTS[0]]);
        }
        assert_eq!(r.i32(), None);
    }

    #[test]
    fn each_buffer_has_a_number_of_its_own() {
        let asked = |width| Descriptor {
            name: Vec::new(),
            width,
            height: 2,
            layers: 1,
            format: 1,
            usage: 0x333,
            reserved: 0,
        };
        let numbers = [(); 3].map(|()| buffer(asked(1)).unwrap().0.id);
        assert!(numbers[0] < numbers[1] && numbers[1] < numbers[2]);
        // One that is drawn has the pixels where the mapper has them.
        let (made, file) = drawn(asked(1), |pixels, stride| {
            assert_eq!((pixels.len(), stride), (8, 4));
            pixels[4] = 0x0403_0201;
        })
        .unwrap();
        let (found, pixels) = lx::syscall::gralloc::pixels(&file).unwrap();
        assert_eq!(found, made);
        // SAFETY: the two rows are in the mapping.
        let pixels = unsafe { pixels.base().cast::<[[u32; 4]; 2]>().read() };
        assert_eq!((pixels[0][0], pixels[1][0]), (0, 0x0403_0201));
        assert!(drawn(asked(0), |_, _| ()).is_none());
    }

    #[test]
    fn it_says_why_it_makes_none() {
        assert_eq!(error(&request(0, 0, 1)), Error::BadDescriptor as i32);
        assert_eq!(error(&request(1, 0, 0)), Error::BadDescriptor as i32);
        assert_eq!(error(&[]), Error::BadDescriptor as i32);
        assert_eq!(error(&request(20000, 0, 1)), Error::Unsupported as i32);
        assert_eq!(error(&request(1, 1, 1)), Error::Unsupported as i32);
        assert_eq!(error(&request(1, 0, 65)), Error::NoResources as i32);
        let reply = call(ALLOCATE2, &request(1, 0, 64)).into_data();
        assert_eq!(reply[..4], [0; 4]);
        let reply = call(ALLOCATE, &[]).into_data();
        assert_eq!(reply[..4], EX_UNSUPPORTED_OPERATION.to_le_bytes());
    }

    #[test]
    fn it_is_the_interface_libui_knows() {
        let (name, allocator) = service();
        assert_eq!(name, [allocator.descriptor(), "/default"].concat());
        assert_eq!(name, [PACKAGE, ".", INSTANCE].concat());
        assert_eq!(allocator.version(), Some(VERSION));
    }

    #[test]
    fn a_descriptors_name_ends_at_its_nul() {
        let data = request(100, 0, 0);
        let mut r = Reader::new(&data);
        r.interface_token().unwrap();
        let (descriptor, options) = descriptor(&mut r).unwrap();
        assert_eq!(descriptor.name, b"test");
        assert_eq!((descriptor.width, descriptor.height), (100, 50));
        assert!(!options);
    }

    #[test]
    fn it_says_what_it_supports() {
        let supported = |data: &[u8]| call(IS_SUPPORTED, data).into_data()[4];
        assert_eq!(supported(&request(100, 0, 0)), 1);
        assert_eq!(supported(&request(20000, 0, 0)), 0);
        assert_eq!(supported(&request(100, 1, 0)), 0);
        assert_eq!(supported(&[]), 0);
        // No descriptor at all, whatever follows.
        let mut null = request(100, 0, 0);
        let token = Reader::new(&null);
        let present = null.len() - {
            let mut r = token;
            r.interface_token().unwrap();
            let mut left = 0;
            while r.i32().is_some() {
                left += 4;
            }
            left
        };
        null[present] = 0;
        assert_eq!(supported(&null), 0);
    }

    #[test]
    fn it_names_the_mapper() {
        let data = reply(&Allocator, GET_IMAPPER_LIBRARY_SUFFIX).unwrap();
        let mut r = Reader::new(&data);
        assert_eq!(r.i32(), Some(0));
        assert_eq!(r.string(), Some(Some("budwood".to_owned())));
        assert_eq!(reply(&Allocator, 5), Err(UNKNOWN_TRANSACTION));
    }
}
