//! Android's camera HAL, answered by budwood: two cameras of a phone, one on its
//! back and one that faces the user, which both see what the Mac's does.
//!
//! cameraserver has the one client of the HAL. It opens a camera, says which
//! streams of pictures it wants, and then asks for one picture after another,
//! each in buffers of those streams. A thread answers while a camera is open, 30
//! times a second at most: `view.rs` has what a phone's camera would see of the
//! Mac's picture, and photos are JPEGs by macOS.
//!
//! macOS is asked for its camera only once a picture is, and by the Mac app that
//! is used, which the user allows to have it ([`crate::serving`],
//! `window/film.rs`). Until there is a picture, and where there is none, it is
//! dark. One of a file may be shown instead.
//!
//! The camera does little itself: it has no zoom, no flash and nothing to focus.
//!
//! Codes are the order of the interfaces' methods, and layouts the order of each
//! parcelable's fields: of `android.hardware.camera.provider` and of
//! `android.hardware.camera.device`, version 3, whose hashes the image's
//! cameraserver has.

mod metadata;
mod view;

use std::collections::{HashMap, VecDeque};
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, Once, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use lx::binder::Sender;
use lx::binder::host::{BAD_VALUE, Callbacks, HostService, Objects, UNKNOWN_TRANSACTION, Version};
use lx::binder::parcel::{EX_SECURITY, Parcel, Reader};
use lx::fs::Description;
use lx::gralloc::{Buffer, format};
use lx::shared::HostMapping;
use lx::syscall::gralloc::pixels_to_write;

use self::metadata::Metadata;
pub(crate) use self::view::Frame;
use self::view::{View, quarters};
use crate::serving;
use crate::turn::Turn;
use crate::window::photo;

/// The HAL's name in servicemanager.
pub const NAME: &str = "android.hardware.camera.provider.ICameraProvider/internal/0";
/// Its package, as a VINTF manifest declares it.
pub const PACKAGE: &str = "android.hardware.camera.provider";
/// Its instance there.
pub const INSTANCE: &str = "ICameraProvider/internal/0";
/// Its interface version, and its hash.
pub const VERSION: Version = Version {
    number: 3,
    hash: "261437c3d7d6ad09d5560eee5196a28c0b27106e",
};
/// Those of a camera's interfaces.
const DEVICE_VERSION: Version = Version {
    number: 3,
    hash: "ac7c7f74993871015f73daff1ea0c7f4d4f85ca7",
};

const PROVIDER: &str = "android.hardware.camera.provider.ICameraProvider";
const DEVICE: &str = "android.hardware.camera.device.ICameraDevice";
const SESSION: &str = "android.hardware.camera.device.ICameraDeviceSession";
const CALLBACK: &str = "android.hardware.camera.device.ICameraDeviceCallback";

/// `ICameraProvider`'s calls.
mod provider {
    pub(super) const SET_CALLBACK: u32 = 1;
    pub(super) const GET_VENDOR_TAGS: u32 = 2;
    pub(super) const GET_CAMERA_ID_LIST: u32 = 3;
    pub(super) const GET_CAMERA_DEVICE_INTERFACE: u32 = 4;
    pub(super) const NOTIFY_DEVICE_STATE_CHANGE: u32 = 5;
    pub(super) const GET_CONCURRENT_CAMERA_IDS: u32 = 6;
    pub(super) const IS_CONCURRENT_STREAM_COMBINATION_SUPPORTED: u32 = 7;
}

/// `ICameraDevice`'s.
mod device {
    pub(super) const GET_CAMERA_CHARACTERISTICS: u32 = 1;
    pub(super) const GET_PHYSICAL_CAMERA_CHARACTERISTICS: u32 = 2;
    pub(super) const GET_RESOURCE_COST: u32 = 3;
    pub(super) const IS_STREAM_COMBINATION_SUPPORTED: u32 = 4;
    pub(super) const OPEN: u32 = 5;
    pub(super) const CONSTRUCT_DEFAULT_REQUEST_SETTINGS: u32 = 10;
    pub(super) const IS_STREAM_COMBINATION_WITH_SETTINGS_SUPPORTED: u32 = 11;
    pub(super) const GET_SESSION_CHARACTERISTICS: u32 = 12;
}

/// `ICameraDeviceSession`'s.
mod session {
    pub(super) const CLOSE: u32 = 1;
    pub(super) const CONFIGURE_STREAMS: u32 = 2;
    pub(super) const CONSTRUCT_DEFAULT_REQUEST_SETTINGS: u32 = 3;
    pub(super) const FLUSH: u32 = 4;
    pub(super) const GET_CAPTURE_REQUEST_METADATA_QUEUE: u32 = 5;
    pub(super) const GET_CAPTURE_RESULT_METADATA_QUEUE: u32 = 6;
    pub(super) const IS_RECONFIGURATION_REQUIRED: u32 = 7;
    pub(super) const PROCESS_CAPTURE_REQUEST: u32 = 8;
    pub(super) const SIGNAL_STREAM_FLUSH: u32 = 9;
    pub(super) const REPEATING_REQUEST_END: u32 = 11;
    pub(super) const CONFIGURE_STREAMS_V2: u32 = 12;
}

/// `ICameraDeviceCallback`'s.
const NOTIFY: u32 = 1;
const PROCESS_CAPTURE_RESULT: u32 = 2;

/// `Status`: what a call may fail with.
const ILLEGAL_ARGUMENT: i32 = 1;
const OPERATION_NOT_SUPPORTED: i32 = 4;

/// `AID_SYSTEM`, and `AID_CAMERASERVER`.
const SYSTEM: u32 = 1000;
const CAMERASERVER: u32 = 1047;

/// The cameras, by their names.
const NAMES: [&str; 2] = ["device@1.1/internal/0", "device@1.1/internal/1"];

/// The sizes of pictures, the largest first: what the Mac's camera sees.
const SIZES: [(i32, i32); 9] = [
    (1920, 1080),
    (1440, 1080),
    (1280, 720),
    (960, 720),
    (720, 480),
    (640, 480),
    (352, 288),
    (320, 240),
    (176, 144),
];
const LARGEST: (i32, i32) = SIZES[0];
/// The formats of streams.
const FORMATS: [i32; 3] = [
    format::IMPLEMENTATION_DEFINED,
    format::YCBCR_420_888,
    format::BLOB,
];
/// The most bytes a photo has, with what is said of it at its end.
const PHOTO: i32 = LARGEST.0 * LARGEST.1 * 3 / 2;

/// The time from one picture to the next.
const PERIOD: Duration = Duration::from_nanos(33_333_333);
/// The longest an app may ask for: 15 pictures a second.
const LONGEST: Duration = Duration::from_nanos(66_666_666);
/// How dark it is where there is no picture.
const DARK: u8 = 24;

/// Where a vendor says what videos its cameras are to make.
pub const PROFILES_PATH: &str = "/vendor/etc/media_profiles_V1_0.xml";
/// The videos of these: their names, sizes, and bits a second.
const VIDEOS: [(&str, (i32, i32), u32); 6] = [
    ("qcif", (176, 144), 192_000),
    ("qvga", (320, 240), 400_000),
    ("cif", (352, 288), 600_000),
    ("480p", (720, 480), 2_000_000),
    ("720p", (1280, 720), 8_000_000),
    ("1080p", (1920, 1080), 14_000_000),
];

/// What the vendor says of them.
pub fn profiles() -> String {
    // Android takes none that is not as its own description of such files says.
    let mut all = String::from(
        r#"<?xml version="1.0" encoding="utf-8"?>
<!DOCTYPE MediaSettings SYSTEM "/system/etc/media_profiles_V1_0.dtd">
<MediaSettings>
"#,
    );
    for camera in 0..NAMES.len() {
        let _ = writeln!(all, "<CamcorderProfiles cameraId=\"{camera}\">");
        for (name, (width, height), bits) in VIDEOS {
            let _ = writeln!(
                all,
                r#"<EncoderProfile quality="{name}" fileFormat="mp4" duration="60">
<Video codec="h264" bitRate="{bits}" width="{width}" height="{height}" frameRate="30" />
<Audio codec="aac" bitRate="96000" sampleRate="48000" channels="1" />
</EncoderProfile>"#
            );
        }
        all.push_str("<ImageEncoding quality=\"95\" />\n<ImageEncoding quality=\"80\" />\n");
        all.push_str("<ImageEncoding quality=\"70\" />\n<ImageDecoding memCap=\"20000000\" />\n");
        all.push_str("</CamcorderProfiles>\n");
    }
    let (width, height) = LARGEST;
    let _ = writeln!(
        all,
        r#"<EncoderOutputFileFormat name="mp4" />
<VideoEncoderCap name="h264" enabled="true" minBitRate="64000" maxBitRate="20000000" minFrameWidth="176" maxFrameWidth="{width}" minFrameHeight="144" maxFrameHeight="{height}" minFrameRate="15" maxFrameRate="30" />
<AudioEncoderCap name="aac" enabled="true" minBitRate="8000" maxBitRate="192000" minSampleRate="8000" maxSampleRate="48000" minChannels="1" maxChannels="2" />
<VideoDecoderCap name="wmv" enabled="false" />
<AudioDecoderCap name="wma" enabled="false" />
</MediaSettings>"#
    );
    all
}

/// One of the two cameras.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Camera {
    faces_user: bool,
}

impl Camera {
    fn named(name: &str) -> Option<Self> {
        let place = NAMES.iter().position(|one| *one == name)?;
        Some(Self {
            faces_user: place == 1,
        })
    }

    /// How it is mounted, in quarters its picture is to be turned to the right.
    fn mounted(self) -> u8 {
        if self.faces_user { 3 } else { 1 }
    }

    /// What Android is told of it.
    fn describe(self) -> Metadata {
        let mut all = Metadata::default();
        let mut streams = Vec::new();
        let mut durations = Vec::new();
        let mut stalls = Vec::new();
        let period = i64::try_from(PERIOD.as_nanos()).expect("a short time");
        for format in FORMATS {
            for (width, height) in SIZES {
                // For pictures it gives, not takes.
                streams.extend([format, width, height, 0]);
                let of = [format, width, height].map(i64::from);
                durations.extend([of[0], of[1], of[2], period]);
                let stall = if format == format::BLOB { period } else { 0 };
                stalls.extend([of[0], of[1], of[2], stall]);
            }
        }
        let (width, height) = LARGEST;
        // Its modes: each has just the one that does nothing, or does it alone.
        for tag in [
            tag::ABERRATION_MODES,
            tag::EDGE_MODES,
            tag::HOT_PIXEL_MODES,
            tag::NOISE_MODES,
            tag::STABILIZATION_MODES,
            tag::OPTICAL_STABILIZATION,
            tag::FACE_MODES,
            tag::HOT_PIXEL_MAP_MODES,
            tag::SHADING_MAP_MODES,
            tag::EFFECTS,
            tag::SCENE_MODES,
            tag::AF_MODES,
        ] {
            all.bytes(tag, &[0]);
        }
        all.bytes(tag::ANTIBANDING_MODES, &[AUTO_ANTIBANDING])
            .bytes(tag::AE_MODES, &[ON])
            .bytes(tag::AWB_MODES, &[ON])
            .bytes(tag::CONTROL_MODES, &[ON])
            .bytes(tag::TONEMAP_MODES, &[FAST])
            .ints(tag::AE_FPS_RANGES, &[15, 30, 30, 30])
            .ints(tag::AE_COMPENSATION_RANGE, &[0, 0])
            .rationals(tag::AE_COMPENSATION_STEP, &[(0, 1)])
            .bytes(tag::AE_LOCK_AVAILABLE, &[0])
            .bytes(tag::AWB_LOCK_AVAILABLE, &[0])
            .ints(tag::MAX_REGIONS, &[0, 0, 0])
            .bytes(tag::FLASH_AVAILABLE, &[0])
            .ints(tag::THUMBNAIL_SIZES, &[0, 0, 160, 120, 240, 180, 320, 180])
            .ints(tag::JPEG_MAX_SIZE, &[PHOTO])
            .bytes(tag::LENS_FACING, &[u8::from(!self.faces_user)])
            .floats(tag::APERTURES, &[2.0])
            .floats(tag::FOCAL_LENGTHS, &[3.6])
            .floats(tag::FILTER_DENSITIES, &[0.0])
            .floats(tag::MIN_FOCUS_DISTANCE, &[0.0])
            .floats(tag::HYPERFOCAL_DISTANCE, &[0.0])
            .bytes(tag::FOCUS_CALIBRATION, &[0])
            .ints(tag::MAX_OUTPUT_STREAMS, &[0, 3, 1])
            .ints(tag::MAX_INPUT_STREAMS, &[0])
            .bytes(tag::PIPELINE_MAX_DEPTH, &[4])
            .ints(tag::PARTIAL_RESULT_COUNT, &[1])
            // `BACKWARD_COMPATIBLE`.
            .bytes(tag::CAPABILITIES, &[0])
            .floats(tag::MAX_DIGITAL_ZOOM, &[1.0])
            .ints(tag::STREAM_CONFIGURATIONS, &streams)
            .longs(tag::MIN_FRAME_DURATIONS, &durations)
            .longs(tag::STALL_DURATIONS, &stalls)
            .bytes(tag::CROPPING_TYPE, &[0])
            .ints(tag::SENSOR_ORIENTATION, &[i32::from(self.mounted()) * 90])
            .ints(tag::TEST_PATTERN_MODES, &[0])
            .ints(tag::ACTIVE_ARRAY, &[0, 0, width, height])
            .ints(tag::PRE_CORRECTION_ARRAY, &[0, 0, width, height])
            .ints(tag::PIXEL_ARRAY, &[width, height])
            .floats(tag::PHYSICAL_SIZE, &[4.8, 2.7])
            // Of the monotonic clock, not the one of motion sensors.
            .bytes(tag::TIMESTAMP_SOURCE, &[0])
            .longs(tag::MAX_FRAME_DURATION, &[nanos(LONGEST)])
            .ints(tag::MAX_FACES, &[0])
            // `LIMITED`: each picture is as asked, and nothing more is there.
            .bytes(tag::HARDWARE_LEVEL, &[0])
            .ints(tag::SYNC_MAX_LATENCY, &[-1]);
        let asks = settings(PREVIEW).tags();
        let tells = settings(PREVIEW).with(taken(Duration::ZERO, PERIOD)).tags();
        all.ints(tag::REQUEST_KEYS, &asks)
            .ints(tag::RESULT_KEYS, &tells);
        let mut told = all.tags();
        told.push(tag::CHARACTERISTICS_KEYS.cast_signed());
        all.ints(tag::CHARACTERISTICS_KEYS, &told);
        all
    }
}

fn nanos(time: Duration) -> i64 {
    i64::try_from(time.as_nanos()).expect("a time within centuries")
}

/// Modes: of what works by itself, of what is done fast, and against flicker.
const ON: u8 = 1;
const FAST: u8 = 1;
const AUTO_ANTIBANDING: u8 = 3;

/// Tags, by Android's numbers.
mod tag {
    pub(super) const ABERRATION_MODE: u32 = 0x3;
    pub(super) const ABERRATION_MODES: u32 = 0x4;
    pub(super) const ANTIBANDING_MODE: u32 = 0x1_0000;
    pub(super) const AE_COMPENSATION: u32 = 0x1_0001;
    pub(super) const AE_LOCK: u32 = 0x1_0002;
    pub(super) const AE_MODE: u32 = 0x1_0003;
    pub(super) const AE_FPS_RANGE: u32 = 0x1_0005;
    pub(super) const AE_PRECAPTURE: u32 = 0x1_0006;
    pub(super) const AF_MODE: u32 = 0x1_0007;
    pub(super) const AF_TRIGGER: u32 = 0x1_0009;
    pub(super) const AWB_LOCK: u32 = 0x1_000a;
    pub(super) const AWB_MODE: u32 = 0x1_000b;
    pub(super) const CAPTURE_INTENT: u32 = 0x1_000d;
    pub(super) const EFFECT_MODE: u32 = 0x1_000e;
    pub(super) const CONTROL_MODE: u32 = 0x1_000f;
    pub(super) const SCENE_MODE: u32 = 0x1_0010;
    pub(super) const STABILIZATION_MODE: u32 = 0x1_0011;
    pub(super) const ANTIBANDING_MODES: u32 = 0x1_0012;
    pub(super) const AE_MODES: u32 = 0x1_0013;
    pub(super) const AE_FPS_RANGES: u32 = 0x1_0014;
    pub(super) const AE_COMPENSATION_RANGE: u32 = 0x1_0015;
    pub(super) const AE_COMPENSATION_STEP: u32 = 0x1_0016;
    pub(super) const AF_MODES: u32 = 0x1_0017;
    pub(super) const EFFECTS: u32 = 0x1_0018;
    pub(super) const SCENE_MODES: u32 = 0x1_0019;
    pub(super) const STABILIZATION_MODES: u32 = 0x1_001a;
    pub(super) const AWB_MODES: u32 = 0x1_001b;
    pub(super) const MAX_REGIONS: u32 = 0x1_001c;
    pub(super) const AE_STATE: u32 = 0x1_001f;
    pub(super) const AF_STATE: u32 = 0x1_0020;
    pub(super) const AWB_STATE: u32 = 0x1_0022;
    pub(super) const AE_LOCK_AVAILABLE: u32 = 0x1_0024;
    pub(super) const AWB_LOCK_AVAILABLE: u32 = 0x1_0025;
    pub(super) const CONTROL_MODES: u32 = 0x1_0026;
    pub(super) const EDGE_MODE: u32 = 0x3_0000;
    pub(super) const EDGE_MODES: u32 = 0x3_0002;
    pub(super) const FLASH_MODE: u32 = 0x4_0002;
    pub(super) const FLASH_STATE: u32 = 0x4_0005;
    pub(super) const FLASH_AVAILABLE: u32 = 0x5_0000;
    pub(super) const HOT_PIXEL_MODE: u32 = 0x6_0000;
    pub(super) const HOT_PIXEL_MODES: u32 = 0x6_0001;
    pub(super) const JPEG_ORIENTATION: u32 = 0x7_0003;
    pub(super) const JPEG_QUALITY: u32 = 0x7_0004;
    pub(super) const THUMBNAIL_QUALITY: u32 = 0x7_0005;
    pub(super) const THUMBNAIL_SIZE: u32 = 0x7_0006;
    pub(super) const THUMBNAIL_SIZES: u32 = 0x7_0007;
    pub(super) const JPEG_MAX_SIZE: u32 = 0x7_0008;
    pub(super) const APERTURE: u32 = 0x8_0000;
    pub(super) const FILTER_DENSITY: u32 = 0x8_0001;
    pub(super) const FOCAL_LENGTH: u32 = 0x8_0002;
    pub(super) const FOCUS_DISTANCE: u32 = 0x8_0003;
    pub(super) const OPTICAL_STABILIZATION_MODE: u32 = 0x8_0004;
    pub(super) const LENS_FACING: u32 = 0x8_0005;
    pub(super) const LENS_STATE: u32 = 0x8_0009;
    pub(super) const APERTURES: u32 = 0x9_0000;
    pub(super) const FILTER_DENSITIES: u32 = 0x9_0001;
    pub(super) const FOCAL_LENGTHS: u32 = 0x9_0002;
    pub(super) const OPTICAL_STABILIZATION: u32 = 0x9_0003;
    pub(super) const HYPERFOCAL_DISTANCE: u32 = 0x9_0004;
    pub(super) const MIN_FOCUS_DISTANCE: u32 = 0x9_0005;
    pub(super) const FOCUS_CALIBRATION: u32 = 0x9_0007;
    pub(super) const NOISE_MODE: u32 = 0xa_0000;
    pub(super) const NOISE_MODES: u32 = 0xa_0002;
    pub(super) const MAX_OUTPUT_STREAMS: u32 = 0xc_0006;
    pub(super) const MAX_INPUT_STREAMS: u32 = 0xc_0008;
    pub(super) const PIPELINE_DEPTH: u32 = 0xc_0009;
    pub(super) const PIPELINE_MAX_DEPTH: u32 = 0xc_000a;
    pub(super) const PARTIAL_RESULT_COUNT: u32 = 0xc_000b;
    pub(super) const CAPABILITIES: u32 = 0xc_000c;
    pub(super) const REQUEST_KEYS: u32 = 0xc_000d;
    pub(super) const RESULT_KEYS: u32 = 0xc_000e;
    pub(super) const CHARACTERISTICS_KEYS: u32 = 0xc_000f;
    pub(super) const CROP_REGION: u32 = 0xd_0000;
    pub(super) const MAX_DIGITAL_ZOOM: u32 = 0xd_0004;
    pub(super) const STREAM_CONFIGURATIONS: u32 = 0xd_000a;
    pub(super) const MIN_FRAME_DURATIONS: u32 = 0xd_000b;
    pub(super) const STALL_DURATIONS: u32 = 0xd_000c;
    pub(super) const CROPPING_TYPE: u32 = 0xd_000d;
    pub(super) const EXPOSURE_TIME: u32 = 0xe_0000;
    pub(super) const FRAME_DURATION: u32 = 0xe_0001;
    pub(super) const SENSITIVITY: u32 = 0xe_0002;
    pub(super) const SENSOR_ORIENTATION: u32 = 0xe_000e;
    pub(super) const TIMESTAMP: u32 = 0xe_0010;
    pub(super) const TEST_PATTERN_MODE: u32 = 0xe_0018;
    pub(super) const TEST_PATTERN_MODES: u32 = 0xe_0019;
    pub(super) const ROLLING_SHUTTER: u32 = 0xe_001a;
    pub(super) const ACTIVE_ARRAY: u32 = 0xf_0000;
    pub(super) const MAX_FRAME_DURATION: u32 = 0xf_0004;
    pub(super) const PHYSICAL_SIZE: u32 = 0xf_0005;
    pub(super) const PIXEL_ARRAY: u32 = 0xf_0006;
    pub(super) const TIMESTAMP_SOURCE: u32 = 0xf_0008;
    pub(super) const PRE_CORRECTION_ARRAY: u32 = 0xf_000a;
    pub(super) const FACE_MODE: u32 = 0x11_0000;
    pub(super) const HOT_PIXEL_MAP_MODE: u32 = 0x11_0003;
    pub(super) const SCENE_FLICKER: u32 = 0x11_000e;
    pub(super) const SHADING_MAP_MODE: u32 = 0x11_0010;
    pub(super) const FACE_MODES: u32 = 0x12_0000;
    pub(super) const MAX_FACES: u32 = 0x12_0002;
    pub(super) const HOT_PIXEL_MAP_MODES: u32 = 0x12_0006;
    pub(super) const SHADING_MAP_MODES: u32 = 0x12_0007;
    pub(super) const TONEMAP_MODE: u32 = 0x13_0003;
    pub(super) const TONEMAP_MODES: u32 = 0x13_0005;
    pub(super) const HARDWARE_LEVEL: u32 = 0x15_0000;
    pub(super) const SYNC_MAX_LATENCY: u32 = 0x17_0001;
}

/// `RequestTemplate`s: the first, that of video, and the last a camera has whose
/// pictures nobody makes by hand.
const PREVIEW: i32 = 1;
const VIDEO_RECORD: i32 = 3;
const VIDEO_SNAPSHOT: i32 = 4;
const ZERO_SHUTTER_LAG: i32 = 5;

/// What an app starts from as it asks for a picture of the kind `template`.
fn settings(template: i32) -> Metadata {
    let mut all = Metadata::default();
    for tag in [
        tag::ABERRATION_MODE,
        tag::AE_LOCK,
        tag::AE_PRECAPTURE,
        tag::AF_MODE,
        tag::AF_TRIGGER,
        tag::AWB_LOCK,
        tag::EFFECT_MODE,
        tag::SCENE_MODE,
        tag::STABILIZATION_MODE,
        tag::EDGE_MODE,
        tag::FLASH_MODE,
        tag::HOT_PIXEL_MODE,
        tag::OPTICAL_STABILIZATION_MODE,
        tag::NOISE_MODE,
        tag::FACE_MODE,
        tag::HOT_PIXEL_MAP_MODE,
        tag::SHADING_MAP_MODE,
    ] {
        all.bytes(tag, &[0]);
    }
    let films = matches!(template, VIDEO_RECORD | VIDEO_SNAPSHOT);
    let least = if films { 30 } else { 15 };
    let (width, height) = LARGEST;
    all.bytes(tag::ANTIBANDING_MODE, &[AUTO_ANTIBANDING])
        .ints(tag::AE_COMPENSATION, &[0])
        .bytes(tag::AE_MODE, &[ON])
        .ints(tag::AE_FPS_RANGE, &[least, 30])
        .bytes(tag::AWB_MODE, &[ON])
        .bytes(tag::CAPTURE_INTENT, &[u8::try_from(template).unwrap_or(0)])
        .bytes(tag::CONTROL_MODE, &[ON])
        .ints(tag::JPEG_ORIENTATION, &[0])
        .bytes(tag::JPEG_QUALITY, &[90])
        .bytes(tag::THUMBNAIL_QUALITY, &[90])
        .ints(tag::THUMBNAIL_SIZE, &[0, 0])
        .floats(tag::APERTURE, &[2.0])
        .floats(tag::FILTER_DENSITY, &[0.0])
        .floats(tag::FOCAL_LENGTH, &[3.6])
        .floats(tag::FOCUS_DISTANCE, &[0.0])
        .ints(tag::CROP_REGION, &[0, 0, width, height])
        .ints(tag::TEST_PATTERN_MODE, &[0])
        .bytes(tag::TONEMAP_MODE, &[FAST]);
    all
}

/// What is told of a picture taken at `time`, besides what was asked.
fn taken(time: Duration, period: Duration) -> Metadata {
    /// `CONVERGED`, of the light and of the white; there is no more to wait for.
    const CONVERGED: u8 = 2;
    let mut all = Metadata::default();
    all.longs(tag::TIMESTAMP, &[nanos(time)])
        .longs(tag::EXPOSURE_TIME, &[nanos(PERIOD) / 2])
        .longs(tag::FRAME_DURATION, &[nanos(period)])
        .longs(tag::ROLLING_SHUTTER, &[0])
        .ints(tag::SENSITIVITY, &[100])
        .bytes(tag::AE_STATE, &[CONVERGED])
        .bytes(tag::AF_STATE, &[0])
        .bytes(tag::AWB_STATE, &[CONVERGED])
        .bytes(tag::FLASH_STATE, &[0])
        .bytes(tag::LENS_STATE, &[0])
        .bytes(tag::SCENE_FLICKER, &[0])
        .bytes(tag::PIPELINE_DEPTH, &[1]);
    all
}

/// How long the picture that `asked` is for takes: the least that is allowed.
fn period(asked: &Metadata) -> Duration {
    let most = asked.all_ints(tag::AE_FPS_RANGE).get(1).copied();
    let most = most.and_then(|n| u32::try_from(n).ok()).filter(|&n| n > 0);
    let time = most.map_or(PERIOD, |most| Duration::from_secs(1) / most);
    time.clamp(PERIOD, LONGEST)
}

/// What the Mac's camera sees.
#[derive(Debug, Default)]
struct Sight {
    /// The picture, and how many there were.
    frame: Mutex<(u64, Option<Arc<Frame>>)>,
    changed: Condvar,
    /// The one of a file, shown instead.
    fixed: OnceLock<Arc<Frame>>,
    /// How far the phone is turned, in quarters to the left.
    turned: AtomicU8,
}

static SIGHT: Sight = Sight {
    frame: Mutex::new((0, None)),
    changed: Condvar::new(),
    fixed: OnceLock::new(),
    turned: AtomicU8::new(0),
};

/// The phone is turned so.
pub(crate) fn hold(turn: Turn) {
    let turned = u8::try_from(turn.rotation()).expect("a quarter");
    SIGHT.turned.store(turned, Ordering::Relaxed);
}

/// macOS's camera is for Mac apps only: said once.
pub(crate) fn cannot_film() {
    static SAID: Once = Once::new();
    SAID.call_once(|| {
        eprintln!(
            "budwood: an app takes pictures, and only a Mac app films with the Mac's camera: \
             make it one with File > Make Mac App, or start Android with --camera"
        );
    });
}

/// The Mac's camera sees `frame`.
pub(crate) fn sees(frame: Frame) {
    let mut now = lock(&SIGHT.frame);
    *now = (now.0 + 1, Some(Arc::new(frame)));
    drop(now);
    SIGHT.changed.notify_all();
}

/// Has the cameras see the picture in `file` instead of what the Mac's does.
pub fn show(file: &[u8]) -> Result<(), &'static str> {
    let read = photo::read(file).and_then(|(pixels, size)| Frame::of(&pixels, size));
    let frame = read.ok_or("it is no picture that macOS reads")?;
    // There is one.
    let _ = SIGHT.fixed.set(Arc::new(frame));
    Ok(())
}

impl Sight {
    /// The picture there is, once there is one after the one with number
    /// `seen`, or it is `until`. Not much `early`, if the Mac's come faster than
    /// they are asked for.
    fn after(&self, seen: u64, until: Instant, early: Duration) -> (u64, Arc<Frame>) {
        let rest = until.saturating_duration_since(Instant::now());
        if let Some(fixed) = self.fixed.get() {
            std::thread::sleep(rest);
            return (0, Arc::clone(fixed));
        }
        std::thread::sleep(rest.saturating_sub(early));
        let mut now = lock(&self.frame);
        loop {
            let rest = until.saturating_duration_since(Instant::now());
            if now.0 != seen || rest.is_zero() {
                break;
            }
            let waited = self.changed.wait_timeout(now, rest);
            now = waited.unwrap_or_else(PoisonError::into_inner).0;
        }
        let frame = now.1.clone();
        (now.0, frame.unwrap_or_else(|| Arc::new(Frame::grey(DARK))))
    }
}

fn lock<T>(what: &Mutex<T>) -> MutexGuard<'_, T> {
    // Every update leaves what is there consistent.
    what.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Has the Mac's camera film while a camera of Android's takes pictures.
#[derive(Debug)]
struct Films;

/// How many do.
static FILMS: Mutex<u32> = Mutex::new(0);

impl Films {
    fn new() -> Self {
        let mut count = lock(&FILMS);
        *count += 1;
        if *count == 1 && SIGHT.fixed.get().is_none() {
            serving::film(true);
        }
        Self
    }
}

impl Drop for Films {
    fn drop(&mut self) {
        let mut count = lock(&FILMS);
        *count -= 1;
        if *count == 0 && SIGHT.fixed.get().is_none() {
            serving::film(false);
            // An old one is not shown to who comes next.
            lock(&SIGHT.frame).1 = None;
        }
    }
}

/// Reads a parcelable that has to be there: what `read` does of it, whatever
/// more it has.
fn inside<'a, T>(r: &mut Reader<'a>, read: impl FnOnce(&mut Reader<'a>) -> Option<T>) -> Option<T> {
    (r.i32()? != 0).then_some(())?;
    let start = r.at();
    let size = usize::try_from(r.i32()?).ok()?;
    let value = read(r)?;
    r.skip(start.checked_add(size)?.checked_sub(r.at())?)?;
    Some(value)
}

/// Reads as many parcelables as there are said to be.
fn each<'a, T>(
    r: &mut Reader<'a>,
    mut read: impl FnMut(&mut Reader<'a>) -> Option<T>,
) -> Option<Vec<T>> {
    /// More than anyone has.
    const MOST: i32 = 256;
    let count = r.i32().filter(|&count| count <= MOST)?;
    (0..count).map(|_| inside(r, &mut read)).collect()
}

/// A stream of pictures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Stream {
    id: i32,
    /// Whether it gives them to the camera.
    goes_in: bool,
    size: (i32, i32),
    format: i32,
    space: i32,
    /// How far they are to be turned.
    rotation: i32,
}

impl Stream {
    fn read(r: &mut Reader<'_>) -> Option<Self> {
        let (id, goes_in) = (r.i32()?, r.i32()? != 0);
        let size = (r.i32()?, r.i32()?);
        let format = r.i32()?;
        // What it is used for.
        r.i64()?;
        Some(Self {
            id,
            goes_in,
            size,
            format,
            space: r.i32()?,
            rotation: r.i32()?,
        })
    }

    /// Whether there are such.
    fn is_there(self) -> bool {
        !self.goes_in
            && self.rotation == 0
            && FORMATS.contains(&self.format)
            && SIZES.contains(&self.size)
    }

    /// The `Dataspace` its colours are in: as asked, or, where that is left to the
    /// camera, as the GPU takes them, or as in a JPEG.
    fn shown_in(self) -> i32 {
        const BT709: i32 = 0x10c1_0000;
        const JFIF: i32 = 0x08c2_0000;
        match (self.space, self.format) {
            (0, format::IMPLEMENTATION_DEFINED) => BT709,
            (0, _) => JFIF,
            (asked, _) => asked,
        }
    }

    /// Whether these are colours as video has them, and not all of a byte.
    fn is_video(self) -> bool {
        const RANGE: i32 = 7 << 27;
        const LIMITED: i32 = 2 << 27;
        self.shown_in() & RANGE == LIMITED
    }

    /// `HalStream`.
    fn write(self, p: &mut Parcel) {
        /// `CAMERA_OUTPUT`, and `CPU_WRITE_OFTEN`.
        const WRITES: i64 = 1 << 17 | 0x30;
        let format = if self.format == format::IMPLEMENTATION_DEFINED {
            format::YCBCR_420_888
        } else {
            self.format
        };
        p.i32(1).parcelable(|p| {
            p.i32(self.id).i32(format).i64(WRITES).i64(0);
            // How many it has at a time.
            p.i32(4).i32(self.shown_in()).string(Some(""));
            p.bool(false).bool(false);
        });
    }
}

/// `StreamConfiguration`: the streams, if there can be these at a time.
fn read_streams(r: &mut Reader<'_>) -> Option<Option<Vec<Stream>>> {
    let streams = inside(r, |r| each(r, Stream::read))?;
    let photos = |stream: &&Stream| stream.format == format::BLOB;
    let photos = streams.iter().filter(photos).count();
    let fits = streams.iter().all(|stream| stream.is_there())
        && photos <= 1
        && (1..=3).contains(&(streams.len() - photos).max(1));
    Some((fits && !streams.is_empty()).then_some(streams))
}

/// `StreamBuffer`: a buffer to put a picture in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Place {
    stream: i32,
    buffer: i64,
}

impl Place {
    /// Reads one, and the file it comes with at the first.
    fn read(r: &mut Reader<'_>, objects: &Objects) -> Option<(Self, Option<Arc<Description>>)> {
        let place = Self {
            stream: r.i32()?,
            buffer: r.i64()?,
        };
        let file = inside(r, |r| {
            // Its files, the first of them not null and with no other to say when
            // it closes.
            if r.i32()? < 1 || r.i32()? == 0 || r.i32()? != 0 {
                return Some(None);
            }
            Some(objects.file(r.at()).cloned())
        })?;
        Some((place, file))
    }

    /// Writes it back, with a picture in it, or without.
    fn write(self, p: &mut Parcel, is_taken: bool) {
        p.i32(1).parcelable(|p| {
            p.i32(self.stream).i64(self.buffer);
            write_no_handle(p);
            p.i32(i32::from(!is_taken));
            // There is nothing to wait for.
            write_no_handle(p);
            write_no_handle(p);
        });
    }
}

/// `NativeHandle`, of nothing.
fn write_no_handle(p: &mut Parcel) {
    p.i32(1).parcelable(|p| {
        p.i32(0).i32(0);
    });
}

/// `CameraMetadata`.
fn write_metadata(p: &mut Parcel, metadata: &Metadata) {
    p.i32(1).parcelable(|p| {
        write_bytes(p, &metadata.pack());
    });
}

fn write_bytes(p: &mut Parcel, bytes: &[u8]) {
    p.i32(i32::try_from(bytes.len()).expect("a small pack"));
    for word in bytes.chunks(4) {
        let mut whole = [0; 4];
        whole[..word.len()].copy_from_slice(word);
        p.i32(i32::from_le_bytes(whole));
    }
}

/// `CaptureRequest`.
#[derive(Debug)]
struct Request {
    number: i32,
    /// How the picture is to be, unless that is as the last was.
    settings: Option<Metadata>,
    places: Vec<Place>,
}

/// A buffer of Android's, where a picture goes.
#[derive(Debug)]
struct Canvas {
    buffer: Buffer,
    pixels: HostMapping,
}

impl Canvas {
    /// Puts `bytes` at `at`, if there is room.
    fn put(&self, at: usize, bytes: &[u8]) -> Option<()> {
        (at.checked_add(bytes.len())? <= self.pixels.len()).then_some(())?;
        // SAFETY: within the mapping, as was just seen.
        let to = unsafe { self.pixels.base().as_ptr().add(at) };
        // SAFETY: there is room for the bytes, which are the host's own.
        unsafe { to.copy_from_nonoverlapping(bytes.as_ptr(), bytes.len()) };
        Some(())
    }

    /// Draws `frame`, which is as large as it.
    fn draw(&self, frame: &Frame) -> Option<()> {
        let [bright, blue, red] = self.buffer.video()?;
        if (bright.step, blue.step, red.offset) != (1, 2, blue.offset + 1) {
            return None;
        }
        for (plane, rows) in [(bright, &frame.bright), (blue, &frame.colors)] {
            for (y, row) in rows.chunks_exact(frame.width).enumerate() {
                self.put(plane.offset + y * plane.stride, row)?;
            }
        }
        Some(())
    }

    /// Writes a photo, and at the end of the buffer that it is one and how long.
    fn write_photo(&self, photo: &[u8]) -> Option<()> {
        /// `CameraBlobId.JPEG`.
        const JPEG: u32 = 0xff;
        let len = u32::try_from(photo.len()).ok()?;
        // As wide as it has bytes.
        let size = usize::try_from(self.buffer.descriptor.width).ok()?;
        let says = size.checked_sub(8)?;
        (photo.len() <= says).then_some(())?;
        self.put(0, photo)?;
        self.put(says, &[JPEG.to_le_bytes(), len.to_le_bytes()].concat())
    }
}

/// What a session has to do.
#[derive(Debug, Default)]
struct Work {
    streams: HashMap<i32, Stream>,
    canvases: HashMap<Place, Arc<Canvas>>,
    requests: VecDeque<Request>,
    /// Those that are not to be done any more, but told of.
    dropped: Vec<Request>,
    is_closed: bool,
}

/// An open camera.
#[derive(Debug)]
struct Open {
    camera: Camera,
    /// Whom to give the pictures.
    callback: u32,
    callbacks: Callbacks,
    work: Mutex<Work>,
    changed: Condvar,
}

/// What is next.
enum Next {
    Take(Request, HashMap<Place, (Stream, Arc<Canvas>)>),
    Drop(Vec<Request>),
}

impl Open {
    /// What is next, once there is something. None once it is closed.
    fn next(&self) -> Option<Next> {
        let mut work = lock(&self.work);
        loop {
            if !work.dropped.is_empty() {
                return Some(Next::Drop(std::mem::take(&mut work.dropped)));
            }
            if work.is_closed {
                return None;
            }
            if let Some(request) = work.requests.pop_front() {
                let places = request.places.iter().filter_map(|place| {
                    let stream = *work.streams.get(&place.stream)?;
                    let canvas = Arc::clone(work.canvases.get(place)?);
                    Some((*place, (stream, canvas)))
                });
                let places = places.collect();
                return Some(Next::Take(request, places));
            }
            let waited = self.changed.wait(work);
            work = waited.unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// Takes the pictures it is asked for until it is closed.
    fn run(&self) {
        let mut films = None;
        let mut settings = settings(PREVIEW);
        let mut seen = 0;
        let mut due = Instant::now();
        while let Some(next) = self.next() {
            match next {
                Next::Drop(requests) => {
                    for request in requests {
                        self.tell(&request, None);
                    }
                }
                Next::Take(mut request, places) => {
                    films.get_or_insert_with(Films::new);
                    if let Some(asked) = request.settings.take() {
                        settings = asked;
                    }
                    let period = period(&settings);
                    let frame;
                    (seen, frame) = SIGHT.after(seen, due, period / 4);
                    let now = Instant::now();
                    // One that is late does not have the next hurry.
                    due = (due + period).max(now + period / 2);
                    let time = monotonic();
                    let turned = SIGHT.turned.load(Ordering::Relaxed);
                    let turns = quarters(self.camera.mounted(), self.camera.faces_user, turned);
                    let taken = settings.clone().with(taken(time, period));
                    let mut seen_as = HashMap::new();
                    let done = request.places.iter().map(|place| {
                        places.get(place).and_then(|(stream, canvas)| {
                            let size = |side: i32| usize::try_from(side).unwrap_or(0);
                            let size = (size(stream.size.0), size(stream.size.1));
                            let picture = seen_as.entry(size).or_insert_with(|| {
                                View::new(&frame, size, turns).take(&frame, size)
                            });
                            if stream.format == format::BLOB {
                                canvas.write_photo(&photo(&picture.colored(false), &settings)?)
                            } else {
                                canvas.draw(&picture.colored(stream.is_video()))
                            }
                        })
                    });
                    let done: Vec<bool> = done.map(|done| done.is_some()).collect();
                    self.tell(&request, Some((time, &taken, &done)));
                }
            }
        }
        self.callbacks.send(Vec::new(), &[self.callback]);
    }

    /// Tells of the picture that `request` is for: when it was taken, what is
    /// told of it, and which buffers have it; or that there is none.
    fn tell(&self, request: &Request, taken: Option<(Duration, &Metadata, &[bool])>) {
        /// `NotifyMsg`'s, and `ErrorCode.ERROR_REQUEST`.
        const ERROR: i32 = 0;
        const SHUTTER: i32 = 1;
        const ERROR_REQUEST: i32 = 2;
        let mut notice = Parcel::new();
        notice.interface_token(CALLBACK).i32(1);
        // It is a union: which it is, and not how long.
        let p = notice.i32(1);
        match taken {
            Some((time, ..)) => p.i32(SHUTTER).i32(1).parcelable(|p| {
                p.i32(request.number).i64(nanos(time)).i64(nanos(time));
            }),
            None => p.i32(ERROR).i32(1).parcelable(|p| {
                p.i32(request.number).i32(-1).i32(ERROR_REQUEST);
            }),
        };
        let mut result = Parcel::new();
        result.interface_token(CALLBACK).i32(1);
        result.i32(1).parcelable(|p| {
            p.i32(request.number).i64(0);
            match taken {
                Some((_, metadata, _)) => write_metadata(p, metadata),
                None => {
                    p.i32(1).parcelable(|p| write_bytes(p, &[]));
                }
            }
            p.i32(i32::try_from(request.places.len()).expect("a few"));
            for (i, place) in request.places.iter().enumerate() {
                place.write(p, taken.is_some_and(|(.., done)| done[i]));
            }
            // None that went in.
            let none = Place {
                stream: -1,
                buffer: 0,
            };
            none.write(p, true);
            // All that is told of it is here, or nothing.
            p.i32(i32::from(taken.is_some())).i32(0);
        });
        let calls = vec![
            (self.callback, NOTIFY, notice),
            (self.callback, PROCESS_CAPTURE_RESULT, result),
        ];
        self.callbacks.send(calls, &[]);
    }
}

/// The photo of `picture`, as `settings` ask for it.
fn photo(picture: &Frame, settings: &Metadata) -> Option<Vec<u8>> {
    let turn = settings.all_ints(tag::JPEG_ORIENTATION);
    let turn = turn
        .first()
        .map_or(0, |degrees| degrees.rem_euclid(360) / 90);
    let quality = settings.byte(tag::JPEG_QUALITY).unwrap_or(90);
    let size = (picture.width, picture.height);
    let turn = u8::try_from(turn).expect("a quarter");
    photo::jpeg(picture.pixels(), size, quality, turn)
}

/// The time now by the clock pictures are timed with, `CLOCK_MONOTONIC`.
fn monotonic() -> Duration {
    const CLOCK_MONOTONIC: u64 = 1;
    let clock = lx::clock::host_clock(CLOCK_MONOTONIC).expect("the host has it");
    lx::clock::now(clock)
}

/// `ICameraDeviceSession`.
#[derive(Debug)]
struct Session(Arc<Open>);

impl Session {
    fn configure(&self, r: &mut Reader<'_>, wrapped: bool) -> Result<Parcel, i32> {
        let Some(streams) = read_streams(r).ok_or(BAD_VALUE)? else {
            return Parcel::service_specific(ILLEGAL_ARGUMENT, "there are no such streams");
        };
        let mut work = lock(&self.0.work);
        work.streams = streams.iter().map(|&stream| (stream.id, stream)).collect();
        let Work {
            streams: there,
            canvases,
            ..
        } = &mut *work;
        canvases.retain(|place, _| there.contains_key(&place.stream));
        drop(work);
        let write = |p: &mut Parcel| {
            p.i32(i32::try_from(streams.len()).expect("a few"));
            for stream in streams {
                stream.write(p);
            }
        };
        Parcel::ok(|p| {
            if wrapped {
                p.i32(1).parcelable(write);
            } else {
                write(p);
            }
        })
    }

    /// `processCaptureRequest`: takes the requests, and says how many.
    fn ask(&self, r: &mut Reader<'_>, objects: &Objects) -> Option<Result<Parcel, i32>> {
        let requests = each(r, |r| {
            let number = r.i32()?;
            // It is told that there is no queue for them.
            (r.i64()? == 0).then_some(())?;
            let settings = inside(r, Reader::bytes)?;
            // None goes in.
            inside(r, |_| Some(()))?;
            r.skip(8)?;
            let places = each(r, |r| Place::read(r, objects))?;
            Some((number, settings.to_vec(), places))
        })?;
        let gone = each(r, |r| {
            Some(Place {
                stream: r.i32()?,
                buffer: r.i64()?,
            })
        })?;
        let mut work = lock(&self.0.work);
        for place in gone {
            work.canvases.remove(&place);
        }
        let count = i32::try_from(requests.len()).ok()?;
        for (number, settings, places) in requests {
            let settings = (!settings.is_empty()).then(|| Metadata::parse(&settings));
            if matches!(settings, Some(None)) {
                let why = "its settings are none";
                return Some(Parcel::service_specific(ILLEGAL_ARGUMENT, why));
            }
            for (place, file) in &places {
                let Some(file) = file else {
                    continue;
                };
                if let Some((buffer, pixels)) = pixels_to_write(file) {
                    let canvas = Arc::new(Canvas { buffer, pixels });
                    work.canvases.insert(*place, canvas);
                }
            }
            work.requests.push_back(Request {
                number,
                settings: settings.flatten(),
                places: places.into_iter().map(|(place, _)| place).collect(),
            });
        }
        drop(work);
        self.0.changed.notify_one();
        Some(Parcel::ok(|p| {
            p.i32(count);
        }))
    }

    fn close(&self) {
        let mut work = lock(&self.0.work);
        work.is_closed = true;
        work.requests.clear();
        drop(work);
        self.0.changed.notify_one();
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        // cameraserver may end without a word.
        self.close();
    }
}

/// Whether `sender` may call: an app asks cameraserver, which knows whether the
/// user lets it.
fn may_call(sender: Sender) -> bool {
    matches!(sender.euid, 0 | SYSTEM | CAMERASERVER)
}

fn refuse() -> Parcel {
    let mut p = Parcel::new();
    p.exception(EX_SECURITY, "only for the camera service");
    p
}

/// `constructDefaultRequestSettings`.
fn defaults(r: &mut Reader<'_>) -> Result<Parcel, i32> {
    let template = r.i32().ok_or(BAD_VALUE)?;
    if !(PREVIEW..=ZERO_SHUTTER_LAG).contains(&template) {
        return Parcel::service_specific(ILLEGAL_ARGUMENT, "it does all by itself");
    }
    Parcel::ok(|p| write_metadata(p, &settings(template)))
}

/// Does what `answer` does with the arguments of an allowed call for `interface`.
fn answer(
    interface: &str,
    data: &[u8],
    sender: Sender,
    answer: impl FnOnce(&mut Reader<'_>) -> Result<Parcel, i32>,
) -> Result<Parcel, i32> {
    if !may_call(sender) {
        return Ok(refuse());
    }
    let mut r = Reader::new(data);
    let token = r.interface_token();
    if token.is_none_or(|token| token != interface) {
        return Err(BAD_VALUE);
    }
    answer(&mut r)
}

impl HostService for Session {
    fn descriptor(&self) -> &str {
        SESSION
    }

    fn version(&self) -> Option<Version> {
        Some(DEVICE_VERSION)
    }

    fn call(&self, code: u32, data: &[u8], sender: Sender) -> Result<Parcel, i32> {
        self.call_with_objects(code, data, &Objects::default(), sender)
    }

    fn call_with_objects(
        &self,
        code: u32,
        data: &[u8],
        objects: &Objects,
        sender: Sender,
    ) -> Result<Parcel, i32> {
        answer(SESSION, data, sender, |r| match code {
            session::CLOSE => {
                self.close();
                Parcel::ok(|_| {})
            }
            session::CONFIGURE_STREAMS => self.configure(r, false),
            session::CONFIGURE_STREAMS_V2 => self.configure(r, true),
            session::CONSTRUCT_DEFAULT_REQUEST_SETTINGS => defaults(r),
            session::FLUSH => {
                let mut work = lock(&self.0.work);
                let requests = std::mem::take(&mut work.requests);
                work.dropped.extend(requests);
                drop(work);
                self.0.changed.notify_one();
                Parcel::ok(|_| {})
            }
            // There is none: requests and results are small.
            session::GET_CAPTURE_REQUEST_METADATA_QUEUE
            | session::GET_CAPTURE_RESULT_METADATA_QUEUE => Parcel::ok(|p| {
                p.i32(1).parcelable(|p| {
                    p.i32(0);
                    write_no_handle(p);
                    p.i32(1).i32(0);
                });
            }),
            session::IS_RECONFIGURATION_REQUIRED => Parcel::ok(|p| {
                p.bool(false);
            }),
            session::PROCESS_CAPTURE_REQUEST => self.ask(r, objects).ok_or(BAD_VALUE)?,
            session::SIGNAL_STREAM_FLUSH | session::REPEATING_REQUEST_END => Parcel::ok(|_| {}),
            // `switchToOffline`.
            10 => Parcel::service_specific(OPERATION_NOT_SUPPORTED, "it stays"),
            _ => Err(UNKNOWN_TRANSACTION),
        })
    }
}

/// `ICameraDevice`.
#[derive(Debug)]
struct Device {
    camera: Camera,
    callbacks: Callbacks,
}

impl Device {
    fn open(&self, callback: u32) -> Result<Parcel, i32> {
        let open = Arc::new(Open {
            camera: self.camera,
            callback,
            callbacks: self.callbacks.clone(),
            work: Mutex::default(),
            changed: Condvar::new(),
        });
        let takes = Arc::clone(&open);
        let thread = std::thread::Builder::new().name("camera".into());
        if thread.spawn(move || takes.run()).is_err() {
            const INTERNAL_ERROR: i32 = 6;
            return Parcel::service_specific(INTERNAL_ERROR, "there is no thread for it");
        }
        Parcel::ok(|p| {
            p.keep(callback).service(Arc::new(Session(open)));
        })
    }
}

impl HostService for Device {
    fn descriptor(&self) -> &str {
        DEVICE
    }

    fn version(&self) -> Option<Version> {
        Some(DEVICE_VERSION)
    }

    fn call(&self, code: u32, data: &[u8], sender: Sender) -> Result<Parcel, i32> {
        self.call_with_objects(code, data, &Objects::default(), sender)
    }

    fn call_with_objects(
        &self,
        code: u32,
        data: &[u8],
        objects: &Objects,
        sender: Sender,
    ) -> Result<Parcel, i32> {
        /// Its last call.
        const LAST: u32 = device::GET_SESSION_CHARACTERISTICS;
        answer(DEVICE, data, sender, |r| match code {
            device::GET_CAMERA_CHARACTERISTICS | device::GET_SESSION_CHARACTERISTICS => {
                Parcel::ok(|p| write_metadata(p, &self.camera.describe()))
            }
            device::GET_PHYSICAL_CAMERA_CHARACTERISTICS => {
                Parcel::service_specific(ILLEGAL_ARGUMENT, "it is one camera")
            }
            device::GET_RESOURCE_COST => Parcel::ok(|p| {
                let other = NAMES[usize::from(!self.camera.faces_user)];
                p.i32(1).parcelable(|p| {
                    // All there is: the Mac's camera is both.
                    p.i32(100).i32(1).string(Some(other));
                });
            }),
            device::IS_STREAM_COMBINATION_SUPPORTED
            | device::IS_STREAM_COMBINATION_WITH_SETTINGS_SUPPORTED => {
                let can = read_streams(r).ok_or(BAD_VALUE)?.is_some();
                Parcel::ok(|p| {
                    p.bool(can);
                })
            }
            device::OPEN => self.open(objects.binder(r.at()).ok_or(BAD_VALUE)?),
            device::CONSTRUCT_DEFAULT_REQUEST_SETTINGS => defaults(r),
            // Its light, and pictures put in place of its own.
            1..=LAST => Parcel::service_specific(OPERATION_NOT_SUPPORTED, "it has none"),
            _ => Err(UNKNOWN_TRANSACTION),
        })
    }
}

/// `ICameraProvider`: the two cameras.
#[derive(Debug, Default)]
pub struct Cameras(OnceLock<Callbacks>);

impl HostService for Cameras {
    fn descriptor(&self) -> &str {
        PROVIDER
    }

    fn version(&self) -> Option<Version> {
        Some(VERSION)
    }

    fn served(&self, callbacks: Callbacks) {
        let _ = self.0.set(callbacks);
    }

    fn call(&self, code: u32, data: &[u8], sender: Sender) -> Result<Parcel, i32> {
        answer(PROVIDER, data, sender, |r| match code {
            // There is nothing to tell: they stay.
            provider::SET_CALLBACK | provider::NOTIFY_DEVICE_STATE_CHANGE => Parcel::ok(|_| {}),
            // No tags of its own, and none that work at the same time.
            provider::GET_VENDOR_TAGS | provider::GET_CONCURRENT_CAMERA_IDS => Parcel::ok(|p| {
                p.i32(0);
            }),
            provider::IS_CONCURRENT_STREAM_COMBINATION_SUPPORTED => Parcel::ok(|p| {
                p.bool(false);
            }),
            provider::GET_CAMERA_ID_LIST => Parcel::ok(|p| {
                p.i32(2);
                for name in NAMES {
                    p.string(Some(name));
                }
            }),
            provider::GET_CAMERA_DEVICE_INTERFACE => {
                let name = r.string().flatten().ok_or(BAD_VALUE)?;
                let Some(camera) = Camera::named(&name) else {
                    return Parcel::service_specific(ILLEGAL_ARGUMENT, "there is none so named");
                };
                let callbacks = self.0.get().cloned().unwrap_or_default();
                Parcel::ok(|p| {
                    p.service(Arc::new(Device { camera, callbacks }));
                })
            }
            _ => Err(UNKNOWN_TRANSACTION),
        })
    }
}

#[cfg(test)]
mod tests {
    use lx::binder::parcel::EX_SERVICE_SPECIFIC;

    use super::*;
    use crate::testing::SENDER;

    const BACK: Camera = Camera { faces_user: false };

    /// Calls `service`, and gives what it answers after the exception.
    fn call(
        service: &dyn HostService,
        code: u32,
        write: impl FnOnce(&mut Parcel),
    ) -> Result<(i32, Vec<u8>), i32> {
        let mut p = Parcel::new();
        p.interface_token(service.descriptor());
        write(&mut p);
        let reply = service.call(code, p.data(), SENDER)?.into_data();
        let exception = Reader::new(&reply).i32().unwrap();
        Ok((exception, reply[4..].to_vec()))
    }

    fn device() -> Device {
        Device {
            camera: BACK,
            callbacks: Callbacks::default(),
        }
    }

    fn session() -> Session {
        Session(Arc::new(Open {
            camera: BACK,
            callback: 1,
            callbacks: Callbacks::default(),
            work: Mutex::default(),
            changed: Condvar::new(),
        }))
    }

    /// Writes a configuration of streams of these formats and sizes.
    fn streams(p: &mut Parcel, all: &[(i32, (i32, i32))]) {
        p.i32(1).parcelable(|p| {
            p.i32(i32::try_from(all.len()).unwrap());
            for (id, (format, size)) in (0..).zip(all) {
                p.i32(1).parcelable(|p| {
                    p.i32(id).i32(0).i32(size.0).i32(size.1);
                    p.i32(*format).i64(0).i32(0).i32(0);
                });
            }
            // More of it, which is not looked at.
            p.i32(5);
        });
    }

    /// Writes one request: number `number`, for buffer 9 of stream 0.
    fn request(p: &mut Parcel, number: i32, settings: &[u8]) {
        p.i32(1).i32(1).parcelable(|p| {
            p.i32(number).i64(0);
            p.i32(1).parcelable(|p| write_bytes(p, settings));
            p.i32(1).parcelable(|p| {
                p.i32(-1);
            });
            p.i32(0).i32(0).i32(1);
            p.i32(1).parcelable(|p| {
                p.i32(0).i64(9);
                write_no_handle(p);
            });
        });
        // No buffer is gone.
        p.i32(0);
    }

    #[test]
    fn it_has_two_cameras_that_are_one() {
        let cameras = Cameras::default();
        let (_, list) = call(&cameras, provider::GET_CAMERA_ID_LIST, |_| {}).unwrap();
        let mut r = Reader::new(&list);
        assert_eq!(r.i32(), Some(2));
        for name in NAMES {
            assert_eq!(r.string().flatten().as_deref(), Some(name));
        }
        let get = |name| {
            let code = provider::GET_CAMERA_DEVICE_INTERFACE;
            call(&cameras, code, |p| _ = p.string(Some(name)))
                .unwrap()
                .0
        };
        assert_eq!((get(NAMES[1]), get("other")), (0, EX_SERVICE_SPECIFIC));
        // Whoever has one keeps the other from being opened.
        let (_, cost) = call(&device(), device::GET_RESOURCE_COST, |_| {}).unwrap();
        let mut r = Reader::new(&cost[8..]);
        assert_eq!((r.i32(), r.i32()), (Some(100), Some(1)));
        assert_eq!(r.string().flatten().as_deref(), Some(NAMES[1]));
    }

    #[test]
    fn only_the_camera_service_may_call() {
        let app = Sender {
            euid: 10_123,
            ..SENDER
        };
        for service in [
            &device() as &dyn HostService,
            &session(),
            &Cameras::default(),
        ] {
            let mut p = Parcel::new();
            p.interface_token(service.descriptor());
            let reply = service.call(1, p.data(), app).unwrap();
            assert_eq!(Reader::new(reply.data()).i32(), Some(EX_SECURITY));
            let other = Parcel::new();
            assert_eq!(service.call(1, other.data(), SENDER).err(), Some(BAD_VALUE));
        }
    }

    #[test]
    fn what_is_told_of_a_camera_is_there() {
        let (_, reply) = call(&device(), device::GET_CAMERA_CHARACTERISTICS, |_| {}).unwrap();
        let mut r = Reader::new(&reply);
        let pack = inside(&mut r, |r| Some(r.bytes()?.to_vec())).unwrap();
        let told = Metadata::parse(&pack).expect("a pack");
        assert_eq!(told.all_ints(tag::SENSOR_ORIENTATION), [90]);
        assert_eq!(told.byte(tag::LENS_FACING), Some(1));
        // Every tag that it is said to have.
        assert_eq!(
            told.all_ints(tag::CHARACTERISTICS_KEYS).len(),
            told.tags().len()
        );
        let front = Camera { faces_user: true }.describe();
        assert_eq!(front.all_ints(tag::SENSOR_ORIENTATION), [270]);
        assert_eq!(front.byte(tag::LENS_FACING), Some(0));
    }

    #[test]
    fn it_has_the_streams_it_says() {
        let video = format::YCBCR_420_888;
        let shown = format::IMPLEMENTATION_DEFINED;
        let large = (1920, 1080);
        let can = |all: &[(i32, (i32, i32))]| {
            let code = device::IS_STREAM_COMBINATION_SUPPORTED;
            let (_, reply) = call(&device(), code, |p| streams(p, all)).unwrap();
            Reader::new(&reply).i32() == Some(1)
        };
        assert!(can(&[
            (shown, large),
            (video, (640, 480)),
            (format::BLOB, large)
        ]));
        assert!(can(&[(format::BLOB, large)]));
        assert!(!can(&[]));
        assert!(!can(&[(shown, (1921, 1080))]), "of no such size");
        assert!(!can(&[(1, large)]), "of no such format");
        assert!(!can(&[(format::BLOB, large); 2]), "one photo at a time");
        assert!(!can(&[(shown, large); 4]), "too many");

        // What is shown is as the GPU takes it, and the rest as in a JPEG.
        let all = [(shown, large), (video, large)];
        let session = session();
        let code = session::CONFIGURE_STREAMS;
        let (_, reply) = call(&session, code, |p| streams(p, &all)).unwrap();
        let mut r = Reader::new(&reply);
        assert_eq!(r.i32(), Some(2));
        for space in [0x10c1_0000, 0x08c2_0000] {
            let read = inside(&mut r, |r| {
                r.i32()?;
                assert_eq!(r.i32(), Some(video));
                r.skip(16)?;
                Some((r.i32()?, r.i32()?))
            });
            assert_eq!(read, Some((4, space)));
        }
        let work = lock(&session.0.work);
        assert!(work.streams[&0].is_video() && !work.streams[&1].is_video());
    }

    #[test]
    fn requests_wait_until_they_are_done_or_dropped() {
        let session = session();
        let ask = |number, settings: &[u8]| {
            let code = session::PROCESS_CAPTURE_REQUEST;
            call(&session, code, |p| request(p, number, settings)).unwrap()
        };
        let pack = settings(PREVIEW).pack();
        let (exception, count) = ask(1, &pack);
        assert_eq!((exception, Reader::new(&count).i32()), (0, Some(1)));
        ask(2, &[]);
        let Some(Next::Take(first, places)) = session.0.next() else {
            panic!("there is one");
        };
        assert_eq!(first.number, 1);
        assert_eq!(first.settings, Some(settings(PREVIEW)));
        assert_eq!(
            first.places,
            [Place {
                stream: 0,
                buffer: 9
            }]
        );
        assert!(places.is_empty(), "no buffer came with it");
        assert_eq!(ask(3, b"none").0, EX_SERVICE_SPECIFIC);

        call(&session, session::FLUSH, |_| {}).unwrap();
        let Some(Next::Drop(dropped)) = session.0.next() else {
            panic!("they are told of");
        };
        let numbers: Vec<i32> = dropped.iter().map(|request| request.number).collect();
        assert_eq!(numbers, [2]);
        assert_eq!(dropped[0].settings, None, "as the last");
        call(&session, session::CLOSE, |_| {}).unwrap();
        assert!(session.0.next().is_none());
    }

    #[test]
    fn the_latest_picture_is_seen_in_its_time() {
        let sight = Sight {
            frame: Mutex::new((1, Some(Arc::new(Frame::grey(9))))),
            changed: Condvar::new(),
            fixed: OnceLock::new(),
            turned: AtomicU8::new(0),
        };
        let after = |seen, wait, early| {
            let start = Instant::now();
            let time = Duration::from_millis(wait);
            let (number, frame) = sight.after(seen, start + time, Duration::from_millis(early));
            assert_eq!(number, 1);
            assert_eq!(frame.bright[0], 9);
            start.elapsed().as_millis()
        };
        // There is one: it waits for no other, but until it is asked for.
        assert!(after(0, 10_000, 10_000) < 5_000);
        assert!(after(0, 40, 10) >= 30);
        // There is no other, and so it is the same again.
        assert!(after(1, 40, 10) >= 40);
        *lock(&sight.frame) = (2, None);
        let (_, dark) = sight.after(0, Instant::now(), Duration::ZERO);
        assert_eq!(dark.bright[0], DARK, "there is none any more");
    }

    #[test]
    fn a_picture_takes_as_long_as_is_asked() {
        let of = |range: &[i32]| {
            let mut asked = Metadata::default();
            asked.ints(tag::AE_FPS_RANGE, range);
            period(&asked)
        };
        assert_eq!(
            (of(&[15, 30]), of(&[]), of(&[60, 60])),
            (PERIOD, PERIOD, PERIOD)
        );
        assert_eq!(of(&[15, 20]), Duration::from_millis(50));
        assert_eq!(of(&[1, 1]), LONGEST);
        assert_eq!(of(&[0, 0]), PERIOD);
    }

    #[test]
    fn its_videos_are_of_sizes_it_has() {
        assert!(VIDEOS.iter().all(|(_, size, _)| SIZES.contains(size)));
        let profiles = profiles();
        assert_eq!(
            profiles.matches("<EncoderProfile ").count(),
            2 * VIDEOS.len()
        );
        assert_eq!(profiles.matches("cameraId=").count(), 2);
    }
}
