//! Android's compositor, answered by budwood, with one display nothing is
//! drawn on yet.
//!
//! On a device SurfaceFlinger composes the screen, through the GPU and the
//! display HAL, and tells the framework what displays there are. budwood
//! has neither, and a program's window is a macOS window, which macOS
//! composes: so budwood answers the compositor's interface itself
//! (`android.gui.ISurfaceComposer`, as `SurfaceFlingerAIDL`), and
//! describes one [`Display`] to DisplayManager.
//!
//! - The display: its ID and token, its static and dynamic information
//!   (one mode), and the mode specs DisplayManager wants before it takes a
//!   display as its default.
//! - Display event connections, whose channel is a socket pair, as on a
//!   device. No vsync or hotplug event is sent on it yet.
//! - Listeners for region sampling, FPS, tunnel mode and HDR layers are
//!   accepted, and never called: nothing is sampled or counted, no layer
//!   is tunnelled, and none is HDR.
//! - Boot display modes and brightness are unsupported; every other call
//!   is an unsupported operation.
//!
//! Codes are the order of the interface's methods, as the image's
//! `libgui.so` sends them; layouts are its parcelables'. A structured
//! parcelable gives its size, and its reader takes the fields left out as
//! their defaults, so the replies give only the fields up to the last one
//! that matters.

use std::sync::Arc;

use lx::binder::Sender;
use lx::binder::host::{HostService, UNKNOWN_TRANSACTION};
use lx::binder::parcel::{EX_UNSUPPORTED_OPERATION, Parcel};
use lx::fs::{Description, SocketType, Ucred, UnixSocket};

/// The compositor's name in servicemanager.
pub const NAME: &str = "SurfaceFlingerAIDL";

/// `ISurfaceComposer`'s calls budwood answers.
const CREATE_DISPLAY_EVENT_CONNECTION: u32 = 2;
const GET_PHYSICAL_DISPLAY_IDS: u32 = 6;
const GET_PHYSICAL_DISPLAY_TOKEN: u32 = 7;
const GET_STATIC_DISPLAY_INFO: u32 = 12;
const GET_DYNAMIC_DISPLAY_INFO_FROM_ID: u32 = 13;
const GET_DYNAMIC_DISPLAY_INFO_FROM_TOKEN: u32 = 14;
const GET_BOOT_DISPLAY_MODE_SUPPORT: u32 = 19;
const GET_DESIRED_DISPLAY_MODE_SPECS: u32 = 47;
const GET_DISPLAY_BRIGHTNESS_SUPPORT: u32 = 48;
/// The listeners' registrations: region sampling, FPS, tunnel mode and
/// HDR layer information, each added and then removed.
const ADD_REGION_SAMPLING_LISTENER: u32 = 40;
const REMOVE_REGION_SAMPLING_LISTENER: u32 = 41;
const ADD_FPS_LISTENER: u32 = 42;
const REMOVE_FPS_LISTENER: u32 = 43;
const ADD_TUNNEL_MODE_ENABLED_LISTENER: u32 = 44;
const REMOVE_TUNNEL_MODE_ENABLED_LISTENER: u32 = 45;
const ADD_HDR_LAYER_INFO_LISTENER: u32 = 50;
const REMOVE_HDR_LAYER_INFO_LISTENER: u32 = 51;
/// Its last call: `removeActivePictureListener`.
const LAST_CALL: u32 = 76;

/// `IDisplayEventConnection`'s.
const STEAL_RECEIVE_CHANNEL: u32 = 1;
const SET_VSYNC_RATE: u32 = 2;
const REQUEST_NEXT_VSYNC: u32 = 3;
/// Its last call: `getSchedulingPolicy`.
const LAST_EVENT_CALL: u32 = 5;

/// The display's physical ID. There is one display, so any ID a caller
/// gives names it.
const DISPLAY_ID: i64 = 1;
/// `DisplayConnectionType.INTERNAL`.
const INTERNAL: i32 = 0;
/// `Rotation.ROTATION_0`.
const ROTATION_0: i32 = 0;
/// `ColorMode.NATIVE`.
const NATIVE: i32 = 0;
/// The one mode's ID, and its group.
const MODE: i32 = 0;
/// The density `1.0` stands for, in dots per inch.
const DENSITY_MEDIUM: f32 = 160.0;
/// SurfaceFlinger's user, who the event channel's sockets belong to.
const AID_SYSTEM: u32 = 1000;

/// A display, as budwood describes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Display {
    /// Its size in pixels.
    pub width: i32,
    /// Its height in pixels.
    pub height: i32,
    /// Its density, in dots per inch.
    pub dpi: u16,
    /// Its refresh rate, in hertz.
    pub hertz: u16,
}

/// The display budwood describes when there is no window: a phone's
/// portrait screen.
pub const HEADLESS: Display = Display {
    width: 1080,
    height: 2400,
    dpi: 420,
    hertz: 60,
};

impl Display {
    /// Nanoseconds between two refreshes.
    fn period(self) -> i64 {
        1_000_000_000 / i64::from(self.hertz)
    }

    /// Its `StaticDisplayInfo`.
    fn write_static(self, p: &mut Parcel) {
        p.i32(INTERNAL)
            // No `DeviceProductInfo`: there is no EDID.
            .i32(0)
            .f32(f32::from(self.dpi) / DENSITY_MEDIUM)
            // Secure: nothing it shows is seen elsewhere.
            .bool(true)
            .i32(ROTATION_0);
    }

    /// Its one `DisplayMode`.
    fn write_mode(self, p: &mut Parcel) {
        let hertz = f32::from(self.hertz);
        p.i32(MODE).i32(1).parcelable(|size| {
            size.i32(self.width).i32(self.height);
        });
        p.f32(f32::from(self.dpi))
            .f32(f32::from(self.dpi))
            // No HDR types.
            .i32(0)
            .f32(hertz)
            .f32(hertz)
            // The app's and SurfaceFlinger's vsync offsets, then the
            // presentation deadline: a frame is due a period on.
            .i64(0)
            .i64(0)
            .i64(self.period())
            .i32(MODE);
    }

    /// Its `DynamicDisplayInfo`.
    fn write_dynamic(self, p: &mut Parcel) {
        // One mode, present.
        p.i32(1).i32(1).parcelable(|mode| self.write_mode(mode));
        p.i32(MODE)
            .f32(f32::from(self.hertz))
            // One color mode, the native one, active.
            .i32(1)
            .i32(NATIVE)
            .i32(NATIVE);
    }

    /// Its `DisplayModeSpecs`: its mode, at its rate.
    fn write_specs(self, p: &mut Parcel) {
        let hertz = f32::from(self.hertz);
        // `RefreshRateRanges`: the physical and render ranges.
        let ranges = |p: &mut Parcel| {
            p.i32(1).parcelable(|ranges| {
                for _ in 0..2 {
                    ranges.i32(1).parcelable(|range| {
                        range.f32(hertz).f32(hertz);
                    });
                }
            });
        };
        // No group switching.
        p.i32(MODE).bool(false);
        // The primary ranges, then the app's.
        ranges(p);
        ranges(p);
        // No idle screen refresh rate config.
        p.i32(0);
    }
}

/// A reply with no exception, and then, present, the parcelable `write`
/// writes.
fn present(write: impl FnOnce(&mut Parcel)) -> Result<Parcel, i32> {
    let mut reply = Parcel::new();
    reply.no_exception().i32(1).parcelable(write);
    Ok(reply)
}

/// What a call in the interface that is not answered gives.
fn unsupported(code: u32, last: u32) -> Result<Parcel, i32> {
    if code > last {
        return Err(UNKNOWN_TRANSACTION);
    }
    let mut reply = Parcel::new();
    reply.exception(
        EX_UNSUPPORTED_OPERATION,
        "budwood's display has no such feature",
    );
    Ok(reply)
}

/// `ISurfaceComposer`.
#[derive(Debug)]
pub struct Compositor {
    display: Display,
    /// The display's token: a node, and nothing else.
    token: Arc<dyn HostService>,
}

impl Compositor {
    /// The compositor, with `display` its one display.
    pub fn new(display: Display) -> Self {
        Self {
            display,
            token: Arc::new(Token),
        }
    }
}

impl HostService for Compositor {
    fn descriptor(&self) -> &str {
        "android.gui.ISurfaceComposer"
    }

    fn call(&self, code: u32, _data: &[u8], _sender: Sender) -> Result<Parcel, i32> {
        let display = self.display;
        match code {
            CREATE_DISPLAY_EVENT_CONNECTION => Parcel::ok(|r| {
                r.service(Arc::new(EventConnection));
            }),
            GET_PHYSICAL_DISPLAY_IDS => Parcel::ok(|r| {
                r.i32(1).i64(DISPLAY_ID);
            }),
            GET_PHYSICAL_DISPLAY_TOKEN => Parcel::ok(|r| {
                r.service(Arc::clone(&self.token));
            }),
            GET_STATIC_DISPLAY_INFO => present(|p| display.write_static(p)),
            GET_DYNAMIC_DISPLAY_INFO_FROM_ID | GET_DYNAMIC_DISPLAY_INFO_FROM_TOKEN => {
                present(|p| display.write_dynamic(p))
            }
            GET_DESIRED_DISPLAY_MODE_SPECS => present(|p| display.write_specs(p)),
            ADD_REGION_SAMPLING_LISTENER
            | REMOVE_REGION_SAMPLING_LISTENER
            | ADD_FPS_LISTENER
            | REMOVE_FPS_LISTENER
            | ADD_TUNNEL_MODE_ENABLED_LISTENER
            | REMOVE_TUNNEL_MODE_ENABLED_LISTENER
            | ADD_HDR_LAYER_INFO_LISTENER
            | REMOVE_HDR_LAYER_INFO_LISTENER => Parcel::ok(|_| {}),
            GET_BOOT_DISPLAY_MODE_SUPPORT | GET_DISPLAY_BRIGHTNESS_SUPPORT => Parcel::ok(|r| {
                r.bool(false);
            }),
            _ => unsupported(code, LAST_CALL),
        }
    }
}

/// The display's token, which callers name it by: it answers nothing.
#[derive(Debug)]
struct Token;

impl HostService for Token {
    fn descriptor(&self) -> &str {
        ""
    }

    fn call(&self, _code: u32, _data: &[u8], _sender: Sender) -> Result<Parcel, i32> {
        Err(UNKNOWN_TRANSACTION)
    }
}

/// An `IDisplayEventConnection`.
#[derive(Debug)]
struct EventConnection;

impl HostService for EventConnection {
    fn descriptor(&self) -> &str {
        "android.gui.IDisplayEventConnection"
    }

    fn call(&self, code: u32, _data: &[u8], _sender: Sender) -> Result<Parcel, i32> {
        match code {
            // A `BitTube`, present: its receiving end, then its sending
            // end, as SurfaceFlinger sends both.
            STEAL_RECEIVE_CHANNEL => Parcel::ok(|r| {
                let creds = Ucred {
                    pid: 0,
                    uid: AID_SYSTEM,
                    gid: AID_SYSTEM,
                };
                let (receive, send) = UnixSocket::pair(SocketType::SeqPacket, creds);
                r.i32(1)
                    .file(Arc::new(Description::socket(receive, 0)))
                    .file(Arc::new(Description::socket(send, 0)));
            }),
            // There are no events to pace or ask for.
            SET_VSYNC_RATE | REQUEST_NEXT_VSYNC => Parcel::ok(|_| {}),
            _ => unsupported(code, LAST_EVENT_CALL),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SENDER: Sender = Sender {
        tid: 1,
        pid: 1,
        euid: 1000,
    };

    /// A parcel of 32-bit words.
    fn words(words: &[u32]) -> Vec<u8> {
        words.iter().flat_map(|w| w.to_le_bytes()).collect()
    }

    fn f(value: f32) -> u32 {
        value.to_bits()
    }

    fn call(service: &dyn HostService, code: u32) -> Result<Vec<u8>, i32> {
        service.call(code, &[], SENDER).map(Parcel::into_data)
    }

    #[test]
    fn there_is_one_display() {
        let compositor = Compositor::new(HEADLESS);
        assert_eq!(compositor.descriptor(), "android.gui.ISurfaceComposer");
        // No exception; one ID.
        assert_eq!(call(&compositor, 6), Ok(words(&[0, 1, 1, 0])));
        let token = compositor.call(7, &[], SENDER).unwrap();
        assert_eq!(token.into_parts().1, [4], "a binder after no exception");
        // No exception, present, its size; internal, no product info,
        // density 420 / 160, secure, not rotated.
        assert_eq!(
            call(&compositor, 12),
            Ok(words(&[0, 1, 4 * 6, 0, 0, f(2.625), 1, 0]))
        );
        for code in [19, 48] {
            assert_eq!(call(&compositor, code), Ok(words(&[0, 0])), "unsupported");
        }
    }

    #[test]
    fn listeners_are_accepted() {
        let compositor = Compositor::new(HEADLESS);
        for code in [40, 41, 42, 43, 44, 45, 50, 51] {
            assert_eq!(call(&compositor, code), Ok(words(&[0])), "{code}");
        }
    }

    #[test]
    fn the_display_has_one_mode() {
        let compositor = Compositor::new(HEADLESS);
        let mode = [
            &[4 * 18, 0, 1, 4 * 3, 1080, 2400][..],
            &[f(420.0), f(420.0), 0, f(60.0), f(60.0)],
            // The offsets, then the deadline: 16,666,666 ns.
            &[0, 0, 0, 0, 16_666_666, 0],
            &[0],
        ]
        .concat();
        let dynamic = [&[0, 1, 4 * 26, 1, 1][..], &mode, &[0, f(60.0), 1, 0, 0]].concat();
        for code in [13, 14] {
            assert_eq!(call(&compositor, code), Ok(words(&dynamic)), "{code}");
        }
    }

    #[test]
    fn the_modes_specs_are_its_one_mode_and_rate() {
        let compositor = Compositor::new(HEADLESS);
        let range = [1, 4 * 3, f(60.0), f(60.0)];
        let ranges = [&[1, 4 * 9][..], &range, &range].concat();
        let specs = [&[0, 1, 4 * 24, 0, 0][..], &ranges, &ranges, &[0]].concat();
        assert_eq!(call(&compositor, 47), Ok(words(&specs)));
    }

    #[test]
    fn other_calls_are_unsupported() {
        let compositor = Compositor::new(HEADLESS);
        let mut refused = Parcel::new();
        refused.exception(
            EX_UNSUPPORTED_OPERATION,
            "budwood's display has no such feature",
        );
        for code in [1, 34, 68, 76] {
            assert_eq!(
                call(&compositor, code),
                Ok(refused.clone().into_data()),
                "{code}"
            );
        }
        assert_eq!(call(&compositor, 77), Err(UNKNOWN_TRANSACTION));
        assert_eq!(call(&Token, 1), Err(UNKNOWN_TRANSACTION));
        assert_eq!(Token.descriptor(), "");
    }

    #[test]
    fn an_event_connection_gives_a_socket_pair() {
        let compositor = Compositor::new(HEADLESS);
        let connection = compositor.call(2, &[], SENDER).unwrap();
        assert_eq!(connection.into_parts().1, [4]);
        let events = EventConnection;
        assert_eq!(events.descriptor(), "android.gui.IDisplayEventConnection");
        let channel = events.call(1, &[], SENDER).unwrap();
        let [receive, send] = channel.files() else {
            panic!("two ends");
        };
        for end in [receive, send] {
            let socket = end.as_socket().unwrap();
            assert_eq!(socket.kind(), SocketType::SeqPacket);
            assert_eq!(socket.peer_creds().map(|c| c.uid), Some(AID_SYSTEM));
        }
        // What is sent on one end is received on the other.
        assert_eq!(send.write(b"vsync", false), Ok(5));
        let mut event = [0; 8];
        assert_eq!(receive.read(&mut event), Ok(5));
        assert_eq!(&event[..5], b"vsync");
        // No exception, present, then the two ends.
        let (data, objects) = channel.into_parts();
        assert_eq!(&data[..8], &words(&[0, 1])[..]);
        assert_eq!(objects, [8, 32]);
        for code in [2, 3] {
            assert_eq!(call(&events, code), Ok(words(&[0])));
        }
        assert!(
            call(&events, 4)
                .is_ok_and(|r| r[..4] == words(&[EX_UNSUPPORTED_OPERATION.cast_unsigned()])[..])
        );
        assert_eq!(call(&events, 6), Err(UNKNOWN_TRANSACTION));
    }
}
