//! Android's network: one, which is the Mac's.
//!
//! Android's ConnectivityService tells apps whether there is a network, and
//! learns of networks from those who run them, as Wi-Fi's service does. Each
//! registers an agent for its network, and gets back a registry to tell of
//! changes. budwood registers one network, called Ethernet, while the Mac
//! has one, and takes it away when the Mac's goes. Android then checks the
//! internet through it, as through any.
//!
//! Its addresses are the made-up ones programs are told of elsewhere (see
//! [`RouteSocket`](lx::fs::RouteSocket)), and it is unmetered: how the Mac is
//! connected is not Android's to know.
//!
//! The parcels are those of the image's `framework-connectivity.jar`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, UdpSocket};
use std::os::fd::{FromRawFd as _, OwnedFd};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use lx::binder::Sender;
use lx::binder::host::{Callbacks, HostService, Objects};
use lx::binder::parcel::Parcel;
use lx::fs::{OWN_V4, OWN_V6};

use crate::expected;

/// ConnectivityService's name in servicemanager.
const SERVICE: &str = "connectivity";
/// `IConnectivityManager.registerNetworkAgent`.
const REGISTER_NETWORK_AGENT: u32 = 41;
/// `INetworkAgentRegistry`'s interface, and its `sendLinkProperties` and
/// `sendNetworkInfo`.
const REGISTRY: &str = "android.net.INetworkAgentRegistry";
const SEND_LINK_PROPERTIES: u32 = 2;
const SEND_NETWORK_INFO: u32 = 3;

/// `ConnectivityManager.TYPE_ETHERNET`, and its name.
const TYPE_ETHERNET: i32 = 9;
const TYPE_NAME: &str = "Ethernet";
/// `NetworkCapabilities.TRANSPORT_ETHERNET`.
const TRANSPORT_ETHERNET: i64 = 3;
/// `NetworkCapabilities.NET_CAPABILITY_*`: not metered, the internet, not
/// restricted, trusted, not a VPN, not roaming, not congested, not
/// suspended, not managed by a carrier, and not short of bandwidth.
const CAPABILITIES: [i64; 10] = [11, 12, 13, 14, 15, 18, 20, 21, 28, 37];
/// How good the network is, as Android's own Ethernet says.
const SCORE: i32 = 70;
/// The network's interface, as netlink has it.
const INTERFACE: &str = "eth0";
const MTU: i32 = 1500;
/// The network's router and name server, which nothing needs to reach.
const ROUTER_V4: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 2);
const ROUTER_V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2);
const NAMES_V4: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 3);
const NAMES_V6: Ipv6Addr = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 3);
/// How much it carries each way, in kbit/s, as Android's own Ethernet says.
const BANDWIDTH: i32 = 100_000;

/// The Mac's network changes in several steps, which this long takes in.
const SETTLED: Duration = Duration::from_millis(300);

/// Which of the internet's addresses the Mac's network leads to, one kind at
/// least.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Link {
    ipv4: bool,
    ipv6: bool,
}

impl Link {
    /// The Mac's as it is now, if it has one.
    fn now() -> Option<Self> {
        // Connecting a UDP socket sends nothing: it only looks for a route.
        let leads = |from: IpAddr, to: IpAddr| {
            let socket = UdpSocket::bind((from, 0));
            socket.is_ok_and(|socket| socket.connect((to, 9)).is_ok())
        };
        // Addresses for documentation, which lead where most do.
        let link = Self {
            ipv4: leads(
                Ipv4Addr::UNSPECIFIED.into(),
                Ipv4Addr::new(192, 0, 2, 1).into(),
            ),
            ipv6: leads(
                Ipv6Addr::UNSPECIFIED.into(),
                Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).into(),
            ),
        };
        (link.ipv4 || link.ipv6).then_some(link)
    }

    /// Its addresses: its own, the size of the network's prefix, and the
    /// router's.
    fn addresses(self) -> impl Iterator<Item = (IpAddr, i32, IpAddr)> {
        let v4 = (OWN_V4.into(), 24, ROUTER_V4.into());
        let v6 = (OWN_V6.into(), 64, ROUTER_V6.into());
        let v4 = self.ipv4.then_some(v4);
        v4.into_iter().chain(self.ipv6.then_some(v6))
    }
}

/// Where the network stands with Android.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// Android has none.
    Out,
    /// It was asked to take this one.
    Asked(Link),
    /// It has one, and was last told this of it.
    In { registry: u32, link: Link },
}

/// What to tell Android.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum News {
    /// ConnectivityService, at this handle: of a new network.
    Register(u32, Link),
    /// A network's registry: that it changed.
    Changed(u32, Link),
    /// Or that it is gone.
    Gone(u32),
}

#[derive(Debug)]
struct State {
    /// ConnectivityService's handle, once it is there.
    service: Option<u32>,
    phase: Phase,
    /// Whether something changed since it was last looked at.
    changed: bool,
}

impl State {
    /// What Android needs to hear now that the Mac's network is `link`.
    fn news(&mut self, now: Option<Link>) -> Option<News> {
        let (phase, news) = match (self.phase, now) {
            (Phase::Out, Some(link)) => {
                let service = self.service?;
                (Phase::Asked(link), News::Register(service, link))
            }
            (Phase::In { registry, .. }, None) => (Phase::Out, News::Gone(registry)),
            (Phase::In { registry, link }, Some(now)) if link != now => {
                let phase = Phase::In {
                    registry,
                    link: now,
                };
                (phase, News::Changed(registry, now))
            }
            _ => return None,
        };
        self.phase = phase;
        Some(news)
    }

    /// Android took the network, with `registry`, or refused.
    fn answered(&mut self, registry: Option<u32>) {
        if let Phase::Asked(link) = self.phase {
            self.phase = match registry {
                Some(registry) => {
                    // The Mac's may have changed in the meantime.
                    self.changed = true;
                    Phase::In { registry, link }
                }
                None => Phase::Out,
            };
        }
    }
}

/// The network, for Android to be told of.
#[derive(Debug, Clone)]
pub struct Connectivity(Arc<Shared>);

#[derive(Debug)]
struct Shared {
    state: Mutex<State>,
    wake: Condvar,
}

impl Default for Connectivity {
    fn default() -> Self {
        Self(Arc::new(Shared {
            state: Mutex::new(State {
                service: None,
                phase: Phase::Out,
                changed: true,
            }),
            wake: Condvar::new(),
        }))
    }
}

impl Connectivity {
    fn lock(&self) -> MutexGuard<'_, State> {
        let state = self.0.state.lock();
        // Every update leaves the state consistent.
        state.unwrap_or_else(PoisonError::into_inner)
    }

    /// Changes the state, and has it looked at.
    fn change(&self, change: impl FnOnce(&mut State)) {
        let mut state = self.lock();
        change(&mut state);
        if state.changed {
            self.0.wake.notify_all();
        }
    }

    /// Keeps Android told of the Mac's network from now on, on threads of
    /// its own. There must be a context manager.
    pub(crate) fn start(&self, callbacks: Callbacks) {
        let watch = self.clone();
        let tell = self.clone();
        let threads = [
            spawn("mac-network", move || watch.watch()),
            spawn("connectivity", move || tell.tell(&callbacks)),
        ];
        if threads.contains(&false) {
            eprintln!("budwood: warning: Android may not hear of the network: no thread");
        }
    }

    /// Hears of each change of the Mac's network.
    fn watch(&self) {
        // SAFETY: `socket` has no memory-safety preconditions.
        let fd = unsafe { libc::socket(libc::PF_ROUTE, libc::SOCK_RAW, 0) };
        if fd < 0 {
            eprintln!("budwood: warning: Android will not hear of the network changing");
            return;
        }
        // SAFETY: just opened, and owned by nothing else.
        let socket = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(fd) });
        let mut message = [0; 2048];
        // What changed does not matter: the network is looked at again.
        while std::io::Read::read(&mut &socket, &mut message).is_ok() {
            self.change(|state| state.changed = true);
        }
    }

    /// Tells Android what it needs to hear, forever.
    fn tell(&self, callbacks: &Callbacks) {
        let this = self.clone();
        let on_service = move |service| {
            this.change(|state| {
                state.service = Some(service);
                // A new one knows no network.
                state.phase = Phase::Out;
                state.changed = true;
            });
        };
        expected::expect(callbacks, SERVICE, Box::new(on_service));
        loop {
            let state = self.lock();
            let waited = self.0.wake.wait_while(state, |state| !state.changed);
            drop(waited.unwrap_or_else(PoisonError::into_inner));
            std::thread::sleep(SETTLED);
            self.lock().changed = false;
            let link = Link::now();
            let news = self.lock().news(link);
            // Not with the state locked: a call holds the device's lock when
            // it takes that one.
            match news {
                Some(News::Register(service, link)) => {
                    let this = self.clone();
                    let on_reply = Box::new(move |reply: Option<(&[u8], &Objects)>| {
                        let registry = reply.and_then(registry);
                        if registry.is_none() {
                            eprintln!("budwood: warning: Android did not take the network");
                        }
                        this.change(|state| state.answered(registry));
                        let mut then = Parcel::new();
                        if let Some(registry) = registry {
                            then.keep(registry);
                        }
                        then
                    });
                    callbacks.ask(
                        service,
                        REGISTER_NETWORK_AGENT,
                        registration(link),
                        on_reply,
                    );
                }
                Some(News::Changed(registry, link)) => {
                    let mut call = Parcel::new();
                    call.interface_token(REGISTRY);
                    put_link(&mut call, link);
                    callbacks.send(vec![(registry, SEND_LINK_PROPERTIES, call)], &[]);
                }
                Some(News::Gone(registry)) => {
                    let mut call = Parcel::new();
                    call.interface_token(REGISTRY);
                    put_info(&mut call, false);
                    callbacks.send(vec![(registry, SEND_NETWORK_INFO, call)], &[registry]);
                }
                None => {}
            }
        }
    }
}

/// Runs `what` on a thread called `name`; whether it could.
fn spawn(name: &str, what: impl FnOnce() + Send + 'static) -> bool {
    let thread = std::thread::Builder::new().name(name.into());
    thread.spawn(what).is_ok()
}

/// The registry in the reply to `registerNetworkAgent`: no exception, and
/// then the network's number and the registry, which is its only binder.
fn registry((data, objects): (&[u8], &Objects)) -> Option<u32> {
    let fine = data.starts_with(&[0; 4]);
    let [(_, registry)] = objects.binders[..] else {
        return None;
    };
    fine.then_some(registry)
}

/// The arguments of `registerNetworkAgent`.
fn registration(link: Link) -> Parcel {
    let mut call = Parcel::new();
    call.interface_token("android.net.IConnectivityManager")
        .service(Arc::new(Agent));
    put_info(&mut call, true);
    put_link(&mut call, link);
    put_capabilities(&mut call);
    // A `NetworkScore`: its number, its policies, and why to keep it.
    call.i32(1).i32(SCORE).i64(0).i32(0);
    // No `LocalNetworkConfig`.
    call.i32(0);
    put_agent_config(&mut call);
    // From no `NetworkProvider`.
    call.i32(-1);
    call
}

/// A `NetworkInfo`.
fn put_info(call: &mut Parcel, connected: bool) {
    let state = if connected {
        "CONNECTED"
    } else {
        "DISCONNECTED"
    };
    call.i32(1)
        .i32(TYPE_ETHERNET)
        // Its subtype, and that one's name.
        .i32(0)
        .string(Some(TYPE_NAME))
        .string(Some(""))
        // Roughly, and in detail.
        .string(Some(state))
        .string(Some(state))
        // A failover, available, and roaming.
        .bool(false)
        .bool(connected)
        .bool(false)
        // The reason, and anything else.
        .string(None)
        .string(None);
}

/// The bytes of `address`, as `writeByteArray` writes them.
fn put_address(call: &mut Parcel, address: IpAddr) {
    let bytes = match address {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => v6.octets().to_vec(),
    };
    call.i32(i32::try_from(bytes.len()).expect("small"));
    for word in bytes.as_chunks::<4>().0 {
        call.i32(i32::from_le_bytes(*word));
    }
}

/// A `LinkProperties`.
fn put_link(call: &mut Parcel, link: Link) {
    let count = i32::try_from(link.addresses().count()).expect("two");
    call.i32(1).string(Some(INTERFACE)).i32(count);
    for (own, prefix, _) in link.addresses() {
        call.string(Some("android.net.LinkAddress"));
        put_address(call, own);
        // Its flags and scope, and no end.
        call.i32(prefix).i32(0).i32(0).i64(-1).i64(-1);
    }
    // Its name server, of a kind that it leads to.
    call.i32(1);
    let names = if link.ipv4 {
        NAMES_V4.into()
    } else {
        NAMES_V6.into()
    };
    put_address(call, names);
    // No validated ones, no private DNS nor its name; no PCSCF servers, and
    // no search domains.
    call.i32(0).bool(false).string(None).i32(0).string(None);
    // No DHCP server; then the MTU, and TCP's buffer sizes as they are.
    call.i32(-1).i32(MTU).string(None);
    call.i32(count);
    for (own, _, router) in link.addresses() {
        call.string(Some("android.net.RouteInfo"))
            .string(Some("android.net.IpPrefix"));
        let anywhere: IpAddr = if own.is_ipv4() {
            Ipv4Addr::UNSPECIFIED.into()
        } else {
            Ipv6Addr::UNSPECIFIED.into()
        };
        put_address(call, anywhere);
        call.i32(0);
        put_address(call, router);
        // `RTN_UNICAST`, and the link's MTU.
        call.string(Some(INTERFACE)).i32(1).i32(0);
    }
    // No proxy, NAT64 prefix or stacked links; it wakes nobody; and no
    // captive portal.
    call.i32(0)
        .string(None)
        .i32(0)
        .bool(false)
        .string(None)
        .string(None);
}

/// A `NetworkCapabilities`.
fn put_capabilities(call: &mut Parcel) {
    let has = CAPABILITIES.iter().fold(0, |all, one| all + (1 << one));
    // What it has, what it must not, and what it goes over.
    call.i32(1).i64(has).i64(0).i64(1 << TRANSPORT_ETHERNET);
    // Its bandwidth up and down; no specifier and no transport information; no
    // signal strength; no users of its own.
    call.i32(BANDWIDTH).i32(BANDWIDTH).string(None).string(None);
    call.i32(i32::MIN).i32(-1).i32(0);
    // No SSID, not private DNS's doing, no administrators, no owner, nobody
    // who asked for it, no subscriptions, no enterprise, and no networks
    // under it.
    call.string(None).bool(false).i32(0).i32(-1).i32(-1);
    call.string(None).i32(0).i32(-1).i32(0).i32(0).bool(false);
}

/// A `NetworkAgentConfig`.
fn put_agent_config(call: &mut Parcel) {
    call.i32(1);
    // Nobody chose it, nor accepted it as it is; no notification of its
    // provisioning, and no subscriber.
    call.i32(0).i32(0).i32(0).i32(0).string(None);
    call.i32(0).i32(0);
    // What older apps are told of it: a type, and a subtype.
    call.i32(TYPE_ETHERNET).string(Some(TYPE_NAME));
    call.i32(0).string(Some("")).string(Some(""));
    call.i32(0).i32(0);
}

/// `INetworkAgent`, which Android tells what it makes of the network. There
/// is nothing to do about any of it.
#[derive(Debug)]
struct Agent;

impl HostService for Agent {
    fn descriptor(&self) -> &str {
        "android.net.INetworkAgent"
    }

    fn call(&self, _code: u32, _data: &[u8], _sender: Sender) -> Result<Parcel, i32> {
        Ok(Parcel::new())
    }
}

#[cfg(test)]
mod tests {
    use lx::binder::parcel::Reader;

    use super::*;

    const V4: Link = Link {
        ipv4: true,
        ipv6: false,
    };
    const BOTH: Link = Link {
        ipv4: true,
        ipv6: true,
    };

    #[test]
    fn android_hears_of_the_network_as_it_comes_changes_and_goes() {
        let network = Connectivity::default();
        let mut state = network.lock();
        assert!(state.changed, "it is looked at first");
        assert_eq!(state.news(Some(V4)), None, "nobody to tell");
        state.service = Some(7);
        assert_eq!(state.news(None), None);
        assert_eq!(state.news(Some(V4)), Some(News::Register(7, V4)));
        state.changed = false;
        assert_eq!(state.news(None), None, "it is asked already");
        assert_eq!(state.news(Some(BOTH)), None);
        state.answered(Some(9));
        assert!(state.changed, "it may have changed since");
        assert_eq!(state.news(Some(V4)), None);
        assert_eq!(state.news(Some(BOTH)), Some(News::Changed(9, BOTH)));
        assert_eq!(state.news(Some(BOTH)), None);
        assert_eq!(state.news(None), Some(News::Gone(9)));
        assert_eq!(state.news(None), None);
        // Refused, it is asked again only once something changes.
        assert_eq!(state.news(Some(V4)), Some(News::Register(7, V4)));
        state.changed = false;
        state.answered(None);
        assert_eq!((state.phase, state.changed), (Phase::Out, false));
        // An answer nobody waits for says nothing.
        state.answered(Some(9));
        assert_eq!((state.phase, state.changed), (Phase::Out, false));
    }

    #[test]
    fn the_registry_is_in_a_reply_without_an_exception() {
        let objects = |handles: &[u32]| Objects {
            binders: handles.iter().map(|&handle| (24, handle)).collect(),
            ..Objects::default()
        };
        assert_eq!(registry((&[0; 48], &objects(&[5]))), Some(5));
        assert_eq!(registry((&[0; 48], &objects(&[]))), None);
        assert_eq!(registry((&[], &objects(&[5]))), None);
        assert_eq!(registry((&[255; 48], &objects(&[5]))), None);
    }

    /// The parcel `put` writes, to read.
    fn written(put: impl FnOnce(&mut Parcel)) -> Vec<u8> {
        let mut call = Parcel::new();
        put(&mut call);
        call.into_data()
    }

    #[test]
    fn its_state_is_said_twice() {
        for (connected, expected) in [(true, "CONNECTED"), (false, "DISCONNECTED")] {
            let data = written(|call| put_info(call, connected));
            let mut data = Reader::new(&data);
            assert_eq!([(); 3].map(|()| data.i32()), [1, 9, 0].map(Some));
            let names = [(); 4].map(|()| data.string().unwrap().unwrap());
            assert_eq!(names, ["Ethernet", "", expected, expected]);
            let available = i32::from(connected);
            let flags = [(); 3].map(|()| data.i32().unwrap());
            assert_eq!(flags, [0, available, 0]);
        }
    }

    #[test]
    fn it_has_an_address_and_a_route_for_each_kind() {
        for (link, sizes) in [(V4, &[4][..]), (BOTH, &[4, 16])] {
            let data = written(|call| put_link(call, link));
            let mut data = Reader::new(&data);
            let count = i32::try_from(sizes.len()).unwrap();
            assert_eq!(data.i32(), Some(1));
            assert_eq!(data.string(), Some(Some("eth0".into())));
            assert_eq!(data.i32(), Some(count));
            for (&size, prefix) in sizes.iter().zip([24, 64]) {
                let class = data.string().unwrap().unwrap();
                assert_eq!(class, "android.net.LinkAddress");
                assert_eq!(data.bytes().unwrap().len(), size);
                assert_eq!([(); 3].map(|()| data.i32()), [prefix, 0, 0].map(Some));
                assert_eq!([(); 2].map(|()| data.i64()), [-1, -1].map(Some));
            }
            assert_eq!(data.i32(), Some(1));
            assert_eq!(data.bytes(), Some(&[10, 0, 2, 3][..]));
            assert_eq!([(); 2].map(|()| data.i32()), [0, 0].map(Some));
            assert_eq!(data.string(), Some(None));
            assert_eq!(data.i32(), Some(0));
            assert_eq!(data.string(), Some(None));
            assert_eq!([(); 2].map(|()| data.i32()), [-1, 1500].map(Some));
            assert_eq!(data.string(), Some(None));
            assert_eq!(data.i32(), Some(count));
            for &size in sizes {
                let class = data.string().unwrap().unwrap();
                assert_eq!(class, "android.net.RouteInfo");
                let class = data.string().unwrap().unwrap();
                assert_eq!(class, "android.net.IpPrefix");
                assert_eq!(data.bytes().unwrap(), vec![0; size]);
                assert_eq!(data.i32(), Some(0));
                assert_eq!(data.bytes().unwrap().len(), size);
                assert_eq!(data.string(), Some(Some("eth0".into())));
                assert_eq!([(); 2].map(|()| data.i32()), [1, 0].map(Some));
            }
        }
    }

    #[test]
    fn its_name_server_is_of_a_kind_it_leads_to() {
        let v6 = Link {
            ipv4: false,
            ipv6: true,
        };
        for (link, server) in [
            (V4, IpAddr::from(NAMES_V4)),
            (BOTH, NAMES_V4.into()),
            (v6, NAMES_V6.into()),
        ] {
            let data = written(|call| put_link(call, link));
            let mut data = Reader::new(&data);
            data.i32();
            data.string();
            for _ in 0..data.i32().unwrap() {
                data.string();
                data.bytes();
                assert_eq!([(); 3].map(|()| data.i32().is_some()), [true; 3]);
                assert_eq!([(); 2].map(|()| data.i64()), [Some(-1); 2]);
            }
            assert_eq!(data.i32(), Some(1));
            let expected = match server {
                IpAddr::V4(server) => server.octets().to_vec(),
                IpAddr::V6(server) => server.octets().to_vec(),
            };
            assert_eq!(data.bytes().unwrap(), expected);
        }
    }

    #[test]
    fn it_is_unmetered_and_leads_to_the_internet() {
        let data = written(put_capabilities);
        let mut data = Reader::new(&data);
        data.i32();
        let has = data.i64().unwrap();
        for capability in [11, 12] {
            assert_ne!(has & 1 << capability, 0, "{capability}");
        }
        // Whether it is validated, behind a portal or in the foreground is
        // Android's to say.
        for capability in [16, 17, 19] {
            assert_eq!(has & 1 << capability, 0, "{capability}");
        }
        assert_eq!([(); 2].map(|()| data.i64()), [0, 1 << 3].map(Some));
        assert_eq!([(); 2].map(|()| data.i32()), [BANDWIDTH; 2].map(Some));
    }

    #[test]
    fn the_macs_network_is_heard_of() {
        // Whether this Mac has one or not, it is looked at without a word.
        if let Some(link) = Link::now() {
            assert!(link.ipv4 || link.ipv6);
        }
        let agent = Agent;
        assert_eq!(agent.descriptor(), "android.net.INetworkAgent");
        let reply = agent.call(1, &[], crate::testing::SENDER).unwrap();
        assert!(reply.data().is_empty());
    }
}
