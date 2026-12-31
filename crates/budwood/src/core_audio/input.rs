//! What the Mac hears: its microphone, and sound in files.
//!
//! An audio queue has the microphone the user has chosen, and converts what it
//! hears to one channel of 16 bits, as Android's is ([`crate::microphone`]).

use core::ffi::c_void;
use core::ptr::{null, null_mut};
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;

use super::{Buffer, Buffers, Format, Status, TimeStamp, code, size_of};
use crate::microphone::FRAME_SIZE;
use crate::speaker::RATE;

/// An `AudioQueueRef`.
type Queue = *mut c_void;

/// The start of an `AudioQueueBuffer`.
#[repr(C)]
struct Heard {
    capacity: u32,
    data: *const u8,
    size: u32,
}

type OnHeard =
    unsafe extern "C" fn(*mut c_void, Queue, *mut Heard, *const TimeStamp, u32, *const c_void);

#[link(name = "AudioToolbox", kind = "framework")]
unsafe extern "C" {
    fn AudioQueueNewInput(
        format: *const Format,
        heard: OnHeard,
        context: *mut c_void,
        run_loop: *const c_void,
        mode: *const c_void,
        flags: u32,
        queue: *mut Queue,
    ) -> Status;
    fn AudioQueueAllocateBuffer(queue: Queue, size: u32, buffer: *mut *mut Heard) -> Status;
    fn AudioQueueEnqueueBuffer(
        queue: Queue,
        buffer: *mut Heard,
        packets: u32,
        descriptions: *const c_void,
    ) -> Status;
    fn AudioQueueStart(queue: Queue, at: *const TimeStamp) -> Status;
    fn AudioQueueDispose(queue: Queue, at_once: u8) -> Status;
    fn ExtAudioFileOpenURL(url: *const c_void, file: *mut *mut c_void) -> Status;
    fn ExtAudioFileSetProperty(
        file: *mut c_void,
        property: u32,
        size: u32,
        value: *const c_void,
    ) -> Status;
    fn ExtAudioFileRead(file: *mut c_void, frames: *mut u32, to: *mut Buffers) -> Status;
    fn ExtAudioFileDispose(file: *mut c_void) -> Status;
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFURLCreateFromFileSystemRepresentation(
        allocator: *const c_void,
        path: *const u8,
        len: isize,
        is_directory: u8,
    ) -> *const c_void;
    fn CFRelease(object: *mut c_void);
}

/// How many frames macOS gives at a time: 10 ms.
const STEP: u32 = RATE / 100;
/// How many such buffers it fills in turn.
const BUFFERS: usize = 4;

/// One channel of 16 bits.
fn format() -> Format {
    Format {
        rate: RATE.into(),
        id: code(*b"lpcm"),
        // Signed integers, packed.
        flags: 4 + 8,
        bytes_per_packet: FRAME_SIZE,
        frames_per_packet: 1,
        bytes_per_frame: FRAME_SIZE,
        channels: 1,
        bits: 16,
        reserved: 0,
    }
}

/// The Mac's microphone, listening.
#[derive(Debug)]
pub(crate) struct Input(Queue);

// SAFETY: any thread may use a queue.
unsafe impl Send for Input {}

/// What hears the samples.
pub(crate) type Hears = fn(&[u8]);

impl Input {
    /// Has `hears` hear what the Mac does, until this is dropped. None if there
    /// is no microphone.
    pub(crate) fn listen(hears: Hears) -> Option<Self> {
        let format = format();
        let mut queue = null_mut();
        let context = (hears as *const c_void).cast_mut();
        // SAFETY: a format, a function that is called on a thread of macOS's,
        // with its context, and a place for the queue.
        let status = unsafe {
            AudioQueueNewInput(
                &raw const format,
                heard,
                context,
                null(),
                null(),
                0,
                &raw mut queue,
            )
        };
        // From here on, dropping it ends it.
        let input = (status == 0).then_some(Self(queue))?;
        for _ in 0..BUFFERS {
            let mut buffer = null_mut();
            // SAFETY: a queue, and a place for a buffer, which it keeps.
            let made =
                unsafe { AudioQueueAllocateBuffer(queue, STEP * FRAME_SIZE, &raw mut buffer) };
            // SAFETY: a buffer of this queue's, for samples of one size.
            if made != 0 || unsafe { AudioQueueEnqueueBuffer(queue, buffer, 0, null()) } != 0 {
                return None;
            }
        }
        // SAFETY: a queue with buffers to fill, from now on.
        (unsafe { AudioQueueStart(queue, null()) } == 0).then_some(input)
    }
}

impl Drop for Input {
    fn drop(&mut self) {
        // SAFETY: a queue, not used again. Nothing is heard once this returns.
        unsafe { AudioQueueDispose(self.0, 1) };
    }
}

/// `buffer` is full: `context` is what hears it.
unsafe extern "C" fn heard(
    context: *mut c_void,
    queue: Queue,
    buffer: *mut Heard,
    _: *const TimeStamp,
    _: u32,
    _: *const c_void,
) {
    // SAFETY: as `Input::listen` gave it.
    let hears = unsafe { core::mem::transmute::<*mut c_void, Hears>(context) };
    // SAFETY: a buffer, which is this function's until it is given back.
    let full = unsafe { &*buffer };
    let len = usize::try_from(full.size).expect("a small buffer");
    // SAFETY: it has as many bytes.
    hears(unsafe { core::slice::from_raw_parts(full.data, len) });
    // SAFETY: a buffer of this queue's. It fails once the queue ends.
    unsafe { AudioQueueEnqueueBuffer(queue, buffer, 0, null()) };
}

/// The sound in the file at `path`, or its first ten minutes, as samples of one
/// channel. None if macOS reads none there.
pub(crate) fn read(path: &OsStr) -> Option<Vec<i16>> {
    const CLIENT_FORMAT: u32 = code(*b"cfmt");
    const LONGEST: usize = RATE as usize * 600;
    let path = path.as_bytes();
    let len = path.len().cast_signed();
    // SAFETY: a path of `len` bytes, and macOS's own allocator.
    let url = unsafe { CFURLCreateFromFileSystemRepresentation(null(), path.as_ptr(), len, 0) };
    if url.is_null() {
        return None;
    }
    let mut file = null_mut();
    // SAFETY: a URL, and a place for the file.
    let opened = unsafe { ExtAudioFileOpenURL(url, &raw mut file) } == 0;
    // SAFETY: made above, and not used again.
    unsafe { CFRelease(url.cast_mut()) };
    if !opened {
        return None;
    }
    let format = format();
    let value = (&raw const format).cast();
    // SAFETY: a file, and the format to convert to.
    let converts =
        unsafe { ExtAudioFileSetProperty(file, CLIENT_FORMAT, size_of::<Format>(), value) } == 0;
    let mut all = Vec::new();
    while converts && all.len() < LONGEST {
        let mut some = vec![0_i16; RATE as usize];
        let mut frames = RATE;
        let mut buffers = Buffers {
            count: 1,
            buffer: Buffer {
                channels: 1,
                size: RATE * FRAME_SIZE,
                data: some.as_mut_ptr().cast(),
            },
        };
        // SAFETY: a file, and a buffer with room for as many frames.
        let status = unsafe { ExtAudioFileRead(file, &raw mut frames, &raw mut buffers) };
        if status != 0 || frames == 0 {
            break;
        }
        some.truncate(usize::try_from(frames).expect("no more than asked"));
        all.append(&mut some);
    }
    // SAFETY: a file, not used again.
    unsafe { ExtAudioFileDispose(file) };
    (!all.is_empty()).then_some(all)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::TempDir;

    /// A WAV file of `samples` of 16 bits, in two channels alike.
    fn wav(rate: u32, samples: &[i16]) -> Vec<u8> {
        let data: Vec<u8> = samples
            .iter()
            .flat_map(|sample| [sample.to_le_bytes(); 2].concat())
            .collect();
        let len = u32::try_from(data.len()).unwrap();
        let mut file = b"RIFF".to_vec();
        file.extend((36 + len).to_le_bytes());
        file.extend(b"WAVEfmt ");
        file.extend(16_u32.to_le_bytes());
        file.extend([1, 0, 2, 0]);
        file.extend(rate.to_le_bytes());
        file.extend((rate * 4).to_le_bytes());
        file.extend([4, 0, 16, 0]);
        file.extend(b"data");
        file.extend(len.to_le_bytes());
        file.extend(data);
        file
    }

    #[test]
    fn sound_in_a_file_is_read_as_one_channel() {
        let dir = TempDir::new("sound");
        let path = dir.join("a b.wav");
        std::fs::write(&path, wav(RATE, &[1000; 480])).unwrap();
        assert_eq!(read(path.as_os_str()), Some(vec![1000; 480]));
        // Of another rate, it lasts as long.
        std::fs::write(&path, wav(RATE / 2, &[0; 2400])).unwrap();
        let len = read(path.as_os_str()).unwrap().len();
        assert!((4700..=4900).contains(&len), "{len}");
        std::fs::write(&path, b"none").unwrap();
        assert_eq!(read(path.as_os_str()), None);
        assert_eq!(read(OsStr::new("/none.wav")), None);
    }
}
