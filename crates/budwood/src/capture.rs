//! Pictures of the display, or of some of its layers, for Android's programs:
//! the cards of Recent Apps, screenshots, and what fades as the display turns
//! or goes off.
//!
//! A program says what is to be in the picture (`LayerCaptureArgs` or
//! `DisplayCaptureArgs`), and gets a new graphics buffer with it
//! (`ScreenCaptureResults`). It is drawn as the window is
//! ([`crate::scene`]), but with nothing behind it, and with what is secure
//! black. Only programs that Android lets read the display get one.
//!
//! What it leaves out: gain maps, grey pictures and colours but sRGB.

use std::sync::Arc;

use lx::binder::host::Objects;
use lx::binder::parcel::{Parcel, Reader};
use lx::fs::Description;
use lx::gralloc::Descriptor;
use lx::syscall::gralloc::HANDLE_INTS;

use crate::compositor::Layers;
use crate::gralloc;
use crate::scene::{self, Frame, RGBA_8888, Rect, Rows, Scene};

/// `ISurfaceComposer`'s calls for a picture. The first two and the last are
/// one-way, and tell a listener once there is one.
pub(crate) const DISPLAY: u32 = 26;
pub(crate) const DISPLAY_BY_ID: u32 = 27;
pub(crate) const LAYERS_SYNC: u32 = 28;
pub(crate) const LAYERS: u32 = 29;

/// `IScreenCaptureListener`, and its call.
const LISTENER: &str = "android.gui.IScreenCaptureListener";
pub(crate) const ON_COMPLETED: u32 = 1;

/// Why there is no picture: `PERMISSION_DENIED`, `BAD_VALUE`,
/// `NAME_NOT_FOUND` and `NO_MEMORY`.
pub(crate) const DENIED: i32 = -1;
const BAD: i32 = -22;
const NOT_FOUND: i32 = -2;
const NO_MEMORY: i32 = -12;

/// The size of a binder in a parcel: its object, and its stability.
const BINDER_SIZE: usize = 28;
/// The most pixels a picture has on a side: as SurfaceFlinger's renderer.
const MAX_SIDE: f32 = 16384.0;

/// What is to be in a picture.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Capture {
    /// The layer it is of, and whether without itself; the whole display if
    /// none.
    layer: Option<(i32, bool)>,
    /// The part of that, or all of it if empty.
    crop: Rect,
    /// How large it is to be.
    size: Size,
    /// The layers to leave out, with those in them.
    without: Vec<i32>,
    /// Whether it may show what is secure.
    pub(crate) secure: bool,
}

/// A picture's size: as a part of the size on the display, or in pixels.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Size {
    Scaled(f32, f32),
    Pixels(f32, f32),
}

/// A call for a picture: what of, or why there can be none; and the listener
/// to tell, if the call has one.
#[derive(Debug, PartialEq)]
pub(crate) struct Asked {
    pub(crate) what: Result<Capture, i32>,
    pub(crate) listener: Option<u32>,
}

/// Reads call `code` for a picture. `None` if it is not understood.
pub(crate) fn read(code: u32, data: &[u8], objects: &Objects, layers: &Layers) -> Option<Asked> {
    let mut r = Reader::new(data);
    r.interface_token()?;
    if code == DISPLAY_BY_ID {
        // There is one display.
        r.i64()?;
    }
    let mut call = Call { r, objects, layers };
    call.present()?;
    let what = match code {
        DISPLAY => {
            // Its size, which its parts give.
            call.r.i32()?;
            call.present()?;
            let what = call.capture()?;
            call.r.skip(BINDER_SIZE)?;
            let (width, height) = (call.side()?, call.side()?);
            what.map(|what| match width * height {
                0.0 => what,
                _ => Capture {
                    size: Size::Pixels(width, height),
                    ..what
                },
            })
        }
        DISPLAY_BY_ID => call.capture()?,
        _ => {
            call.r.i32()?;
            call.present()?;
            let what = call.capture()?;
            let layer = call.layer()?;
            let children_only = call.r.i32()? != 0;
            what.and_then(|what| {
                Ok(Capture {
                    layer: Some((layer.ok_or(NOT_FOUND)?, children_only)),
                    ..what
                })
            })
        }
    };
    let listener = objects.binder(call.r.at());
    if listener.is_none() && code != LAYERS_SYNC {
        return None;
    }
    Some(Asked { what, listener })
}

/// A call as it is read.
struct Call<'a> {
    r: Reader<'a>,
    objects: &'a Objects,
    layers: &'a Layers,
}

impl Call<'_> {
    /// That a parcelable is there.
    fn present(&mut self) -> Option<()> {
        (self.r.i32()? == 1).then_some(())
    }

    fn f32(&mut self) -> Option<f32> {
        Some(f32::from_bits(self.r.i32()?.cast_unsigned()))
    }

    #[expect(clippy::cast_precision_loss, reason = "sides are small")]
    fn side(&mut self) -> Option<f32> {
        Some(self.r.i32()? as f32)
    }

    /// The layer whose handle is next, or `None` in it if it is none.
    fn layer(&mut self) -> Option<Option<i32>> {
        let at = self.r.at();
        self.r.skip(BINDER_SIZE)?;
        let handle = self.objects.service(at);
        Some(handle.and_then(|handle| self.layers.id_of(handle)))
    }

    /// `CaptureArgs`, for a picture of the display.
    fn capture(&mut self) -> Option<Result<Capture, i32>> {
        // Its size, and the format, which is always RGBA.
        self.r.skip(8)?;
        self.present()?;
        // The crop's size, and the crop.
        self.r.i32()?;
        let crop = Rect::new(self.side()?, self.side()?, self.side()?, self.side()?);
        let size = Size::Scaled(self.f32()?, self.f32()?);
        let secure = self.r.i32()? != 0;
        // Of whom, in which colours, and whether protected or grey.
        self.r.skip(16)?;
        let count = self.r.i32()?;
        let mut without = Vec::new();
        for _ in 0..count {
            without.push(self.layer()?);
        }
        // Whether something is to go on from it unseen.
        self.r.i32()?;
        let without: Option<Vec<i32>> = without.into_iter().collect();
        Some(without.ok_or(NOT_FOUND).map(|without| Capture {
            layer: None,
            crop,
            size,
            without,
            secure,
        }))
    }
}

/// A picture that is to be drawn: what is in it, and its size.
#[derive(Debug)]
pub(crate) struct Planned {
    frame: Frame,
    size: (usize, usize),
    /// Whether something secure is there, shown or not.
    secure: bool,
}

/// A picture, in a new graphics buffer.
#[derive(Debug)]
pub(crate) struct Taken {
    file: Arc<Description>,
    buffer: lx::gralloc::Buffer,
    secure: bool,
}

impl Capture {
    /// What of `scene`, on a display of `size`, is in the picture; or why
    /// there can be none.
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        clippy::cast_precision_loss,
        reason = "from 1 to the most pixels"
    )]
    pub(crate) fn plan(&self, scene: &Scene, size: (f32, f32)) -> Result<Planned, i32> {
        let whole = match self.layer {
            Some((layer, _)) => scene.size_of(layer).ok_or(NOT_FOUND)?,
            None => size,
        };
        let mut crop = self.crop;
        if crop.right <= crop.left {
            (crop.left, crop.right) = (0.0, whole.0);
        }
        if crop.bottom <= crop.top {
            (crop.top, crop.bottom) = (0.0, whole.1);
        }
        let across = (crop.right - crop.left, crop.bottom - crop.top);
        let (width, height) = match self.size {
            Size::Scaled(x, y) => (across.0 * x, across.1 * y),
            Size::Pixels(x, y) => (x, y),
        };
        let side = |side: f32| {
            let there = (1.0..=MAX_SIDE).contains(&side);
            there.then_some(side as usize).ok_or(BAD)
        };
        let size = (side(width)?, side(height)?);
        let scale = (across.0 / size.0 as f32, across.1 / size.1 as f32);
        let view = scene::View {
            layer: self.layer,
            crop,
            scale,
            without: &self.without,
            secure: self.secure,
        };
        let (items, secure) = scene.view(&view);
        Ok(Planned {
            frame: Frame(items),
            size,
            secure,
        })
    }
}

impl Planned {
    /// Draws it.
    pub(crate) fn take(&self) -> Result<Taken, i32> {
        /// Read and written by the CPU and the GPU.
        const USAGE: u64 = 0x333;
        let (width, height) = self.size;
        let side = |side: usize| i32::try_from(side).map_err(|_| BAD);
        let descriptor = Descriptor {
            name: b"screenshot".to_vec(),
            width: side(width)?,
            height: side(height)?,
            layers: 1,
            format: RGBA_8888,
            usage: USAGE,
            reserved: 0,
        };
        let draw = |pixels: &mut [u32], stride: usize| {
            self.frame
                .draw_clear(width, pixels, stride, &Rows::all(height));
        };
        let drawn = gralloc::drawn(descriptor, draw).ok_or(NO_MEMORY)?;
        Ok(Taken {
            file: drawn.1,
            buffer: drawn.0,
            secure: self.secure,
        })
    }
}

/// Writes `ScreenCaptureResults`, present: with a picture, or why there is
/// none.
pub(crate) fn write(p: &mut Parcel, taken: Result<&Taken, i32>) {
    /// sRGB (`Dataspace::V0_SRGB`).
    const SRGB: i32 = 142_671_872;
    p.i32(1).bool(taken.is_ok());
    if let Ok(taken) = taken {
        write_buffer(p, taken);
    }
    // No fence: it is drawn, or this is why not.
    p.bool(false).i32(taken.err().unwrap_or(0));
    // Whether something in it is secure, or of a high range; its colours; no
    // gain map, and the ratio of its range.
    p.bool(taken.is_ok_and(|taken| taken.secure)).bool(false);
    p.i32(SRGB).bool(false).f32(1.0);
}

/// A `GraphicBuffer`, as its `flatten` has it.
fn write_buffer(p: &mut Parcel, taken: &Taken) {
    const MAGIC: i32 = i32::from_be_bytes(*b"GB01");
    let [int] = HANDLE_INTS;
    let asked = &taken.buffer.descriptor;
    let halves = |n: u64| {
        let half = |n: u64| u32::try_from(n & 0xffff_ffff).expect("half").cast_signed();
        (half(n >> 32), half(n))
    };
    let (usage, id) = (halves(asked.usage), halves(taken.buffer.id));
    let words = [
        MAGIC,
        asked.width,
        asked.height,
        taken.buffer.stride().cast_signed(),
        asked.format,
        asked.layers,
        usage.1,
        id.0,
        id.1,
        // Its generation, and how many files and words its handle has.
        0,
        1,
        1,
        usage.0,
        int,
    ];
    // Its bytes and files.
    p.i32(56).i32(1);
    for word in words {
        p.i32(word);
    }
    p.file(Arc::clone(&taken.file));
}

/// `onScreenCaptureCompleted(results)`'s parcel.
pub(crate) fn completed(taken: Result<&Taken, i32>) -> Parcel {
    let mut call = Parcel::new();
    call.interface_token(LISTENER);
    write(&mut call, taken);
    call
}

/// Android's service that says what a program may do, and its call.
pub(crate) const PERMISSIONS: &str = "permission";
pub(crate) const CHECK_PERMISSION: u32 = 1;

/// What a program may have in a picture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct May {
    /// What is on the display.
    pub(crate) read: bool,
    /// Also what is secure.
    pub(crate) secure: bool,
}

impl May {
    /// What user `uid` may whatever Android says, if anything: root, the
    /// system and what draws for it.
    pub(crate) fn always(uid: u32) -> Option<Self> {
        let all = Self {
            read: true,
            secure: true,
        };
        [0, 1000, 1003].contains(&uid).then_some(all)
    }

    /// The permissions that say so, in order.
    pub(crate) const PERMISSIONS: [&str; 2] = [
        "android.permission.READ_FRAME_BUFFER",
        "android.permission.CAPTURE_BLACKOUT_CONTENT",
    ];

    /// Whether it may have `what`.
    pub(crate) fn have(self, what: &Capture) -> bool {
        self.read && (self.secure || !what.secure)
    }
}

/// `checkPermission(permission, pid, uid)`'s parcel.
pub(crate) fn check(permission: &str, pid: u32, uid: u32) -> Parcel {
    let mut call = Parcel::new();
    call.interface_token("android.os.IPermissionController");
    call.string(Some(permission))
        .i32(pid.cast_signed())
        .i32(uid.cast_signed());
    call
}

/// Whether `reply` to that says it is granted.
pub(crate) fn is_granted(reply: Option<&[u8]>) -> bool {
    // No exception, and `PERMISSION_GRANTED`.
    let mut r = Reader::new(reply.unwrap_or_default());
    (r.i32(), r.i32()) == (Some(0), Some(0))
}

#[cfg(test)]
mod tests {
    use lx::binder::host::HostService;

    use super::*;
    use crate::scene::Place;

    /// A call as Android 16 makes it, and what it carries.
    #[derive(Default)]
    struct Sent {
        p: Parcel,
        objects: Objects,
    }

    impl Sent {
        fn new() -> Self {
            let mut sent = Self::default();
            sent.p.interface_token("android.gui.ISurfaceComposer");
            sent
        }

        fn words(&mut self, words: &[i32]) -> &mut Self {
            for &word in words {
                self.p.i32(word);
            }
            self
        }

        /// A service of the runtime's, or none.
        fn service(&mut self, service: Option<Arc<dyn HostService>>) -> &mut Self {
            let at = self.p.data().len();
            self.objects.services.extend(service.map(|s| (at, s)));
            self.p.null_binder();
            self
        }

        /// `CaptureArgs`: of 1080 by 2400 or all, at half its size if `half`.
        fn args(&mut self, crop: bool, half: bool, secure: bool) -> &mut Self {
            let one = 1f32.to_bits().cast_signed();
            let scale = if half {
                0.5f32.to_bits().cast_signed()
            } else {
                one
            };
            let (width, height) = if crop { (1080, 2400) } else { (0, 0) };
            self.words(&[1, 68, 1, 1, 20, 0, 0, width, height, scale, scale]);
            self.words(&[secure.into(), -1, 0, 1, 0])
        }

        fn listener(&mut self) -> &mut Self {
            self.objects.binders.push((self.p.data().len(), 8));
            self.p.null_binder();
            self
        }

        fn read(&self, code: u32, layers: &Layers) -> Option<Asked> {
            read(code, self.p.data(), &self.objects, layers)
        }
    }

    const PANEL: Rect = Rect {
        left: 0.0,
        top: 0.0,
        right: 1080.0,
        bottom: 2400.0,
    };

    fn what() -> Capture {
        Capture {
            layer: None,
            crop: Rect::default(),
            size: Size::Scaled(1.0, 1.0),
            without: Vec::new(),
            secure: false,
        }
    }

    #[test]
    fn calls_are_read_as_android_makes_them() {
        let layers = Layers::default();
        let (_, first) = layers.add(None, 0).unwrap();
        let (_, second) = layers.add(None, 0).unwrap();
        // `captureLayersSync`, without a layer.
        let mut sent = Sent::new();
        sent.words(&[1, 136]).args(true, true, true).words(&[1]);
        sent.service(Some(second.clone())).words(&[1]);
        sent.service(Some(first)).words(&[1]);
        let capture = Capture {
            layer: Some((1, true)),
            crop: PANEL,
            size: Size::Scaled(0.5, 0.5),
            without: vec![2],
            secure: true,
        };
        let asked = |what, listener| Some(Asked { what, listener });
        assert_eq!(
            sent.read(LAYERS_SYNC, &layers),
            asked(Ok(capture.clone()), None)
        );
        assert_eq!(sent.read(LAYERS, &layers), None, "no listener");
        sent.listener();
        assert_eq!(sent.read(LAYERS, &layers), asked(Ok(capture), Some(8)));
        // Of no layer, or without one that is none.
        let mut sent = Sent::new();
        sent.words(&[1, 108])
            .args(true, false, false)
            .words(&[0, 1]);
        sent.service(None).words(&[0]);
        assert_eq!(sent.read(LAYERS_SYNC, &layers), asked(Err(NOT_FOUND), None));
        let mut sent = Sent::new();
        sent.p.i64(1);
        sent.args(false, false, false).words(&[1]).service(None);
        sent.words(&[0]).listener();
        assert_eq!(
            sent.read(DISPLAY_BY_ID, &layers),
            asked(Err(NOT_FOUND), Some(8))
        );
        // Of the display, as large as asked.
        for (sides, size) in [
            ([0, 0], Size::Scaled(1.0, 1.0)),
            ([540, 1200], Size::Pixels(540.0, 1200.0)),
        ] {
            let mut sent = Sent::new();
            sent.words(&[1, 112]).args(false, false, false);
            sent.words(&[0, 1]).service(Some(second.clone()));
            sent.words(&sides).listener();
            let capture = Capture { size, ..what() };
            assert_eq!(sent.read(DISPLAY, &layers), asked(Ok(capture), Some(8)));
        }
        assert_eq!(Sent::new().read(DISPLAY, &layers), None);
    }

    #[test]
    fn a_picture_comes_in_a_buffer_of_its_own() {
        let mut scene = Scene::default();
        scene.add(1, None, false, true);
        let place = Place {
            crop: Rect::new(0.0, 0.0, 4.0, 2.0),
            ..Place::default()
        };
        scene.change(1, 0x10_0000, &place);
        let plan = |what: &Capture| what.plan(&scene, (8.0, 6.0));
        let half = Capture {
            layer: Some((1, false)),
            size: Size::Scaled(0.5, 0.5),
            ..what()
        };
        let taken = plan(&half).unwrap().take().unwrap();
        let mut p = Parcel::new();
        write(&mut p, Ok(&taken));
        let mut r = Reader::new(p.data());
        let mut words = |n: usize| (0..n).map(|_| r.i32().unwrap()).collect::<Vec<_>>();
        // Present, with a buffer: 14 words and a file.
        assert_eq!(words(4), [1, 1, 56, 1]);
        let magic = 0x4742_3031;
        assert_eq!(words(8), [magic, 2, 1, 64, 1, 1, 0x333, 0]);
        let id = i32::try_from(taken.buffer.id).unwrap();
        assert_eq!(words(6), [id, 0, 1, 1, 0, HANDLE_INTS[0]]);
        // The file; no fence, and no error.
        words(6);
        assert_eq!(words(2), [0, 0]);
        assert_eq!(words(4), [0, 0, 142_671_872, 0]);
        assert_eq!(p.files().len(), 1);
        let (_, pixels) = lx::syscall::gralloc::pixels(&taken.file).unwrap();
        // SAFETY: the first two pixels are in the mapping.
        let pixels = unsafe { pixels.base().cast::<[u32; 2]>().read() };
        assert_eq!(pixels, [255 << 24; 2]);
        // The display, and what no picture can be of.
        assert_eq!(plan(&what()).unwrap().size, (8, 6));
        let of = |layer, size| {
            let what = Capture {
                layer,
                size,
                ..what()
            };
            plan(&what).map(|planned| planned.size)
        };
        let one = Size::Scaled(1.0, 1.0);
        assert_eq!(of(Some((2, false)), one), Err(NOT_FOUND));
        for size in [
            Size::Scaled(0.1, 1.0),
            Size::Scaled(1.0, -1.0),
            Size::Scaled(f32::NAN, 1.0),
            Size::Pixels(8.0, 16385.0),
        ] {
            assert_eq!(of(None, size), Err(BAD));
        }
    }

    #[test]
    fn who_gets_none_is_told_why() {
        let call = completed(Err(DENIED));
        let mut r = Reader::new(call.data());
        assert_eq!(r.interface_token().as_deref(), Some(LISTENER));
        let fields: Vec<_> = std::iter::from_fn(|| r.i32()).collect();
        let one = 1f32.to_bits().cast_signed();
        assert_eq!(fields, [1, 0, 0, -1, 0, 0, 142_671_872, 0, one]);
    }

    #[test]
    fn only_those_who_may_have_a_picture_do() {
        let secure = Capture {
            secure: true,
            ..what()
        };
        let may = |read, secure| May { read, secure };
        let has = |may: May| (may.have(&what()), may.have(&secure));
        assert_eq!(has(may(false, true)), (false, false));
        assert_eq!(has(may(true, false)), (true, false));
        assert_eq!(has(may(true, true)), (true, true));
        assert_eq!(May::always(1000), Some(may(true, true)));
        assert_eq!((May::always(2000), May::always(10117)), (None, None));
        let words = |words: &[i32]| -> Vec<u8> {
            words.iter().flat_map(|word| word.to_le_bytes()).collect()
        };
        assert!(is_granted(Some(&words(&[0, 0]))));
        assert!(!is_granted(Some(&words(&[0, -1]))));
        assert!(!is_granted(Some(&words(&[-1, 0]))));
        assert!(!is_granted(None));
        let call = check("a.permission", 7, 10117);
        let mut r = Reader::new(call.data());
        assert!(r.interface_token().is_some());
        assert_eq!(r.string(), Some(Some("a.permission".into())));
        assert_eq!((r.i32(), r.i32()), (Some(7), Some(10117)));
    }
}
