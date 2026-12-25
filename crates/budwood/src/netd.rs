//! Android's network daemon, answered by budwood, for a Mac whose network
//! is macOS's.
//!
//! On a device netd sets the network up for the framework: it creates
//! networks and routes, programs the firewall, quotas and permissions
//! through iptables and BPF, sets addresses and DNS on interfaces, and
//! shares the connection by tethering. It does so through netlink,
//! iptables, BPF maps and network namespaces, none of which budwood has,
//! and a Mac's network is macOS's anyway: a guest's sockets are the
//! Mac's. So budwood's netd configures nothing, and says so:
//!
//! - Networks, routes, interfaces, firewall and bandwidth rules,
//!   permissions and DNS: accepted, as already as they should be.
//! - No interfaces of its own to list, no forwarding and no tethering.
//! - A network's mark for sockets is its number.
//! - IPsec, the CLAT, tethering and its offload, an interface's
//!   configuration, `/proc/sys/net` and the OEM extension are not
//!   supported.
//!
//! Codes are the order of `INetd`'s methods, as the image's
//! `services.jar` numbers them.

use std::sync::{Arc, Mutex, PoisonError};

use lx::binder::Sender;
use lx::binder::host::{BAD_VALUE, Callbacks, HostService, UNKNOWN_TRANSACTION, Version};
use lx::binder::parcel::{Parcel, Reader};

use crate::connectivity::Connectivity;

/// Why netd refuses what it does not do.
const REFUSAL: &str = "macOS runs a Mac's network";

/// netd's name in servicemanager.
pub const NAME: &str = "netd";

/// The version of `INetd` the image's framework was built against.
pub const VERSION: Version = Version {
    number: 17,
    hash: "a786da2fe41bda627a8c1e63b99264a415e769c8",
};

/// `INetd`'s calls that give an answer.
const IS_ALIVE: u32 = 1;
const FIREWALL_REPLACE_UID_CHAIN: u32 = 2;
const BANDWIDTH_ENABLE_DATA_SAVER: u32 = 3;
const TETHER_APPLY_DNS_INTERFACES: u32 = 13;
const TETHER_GET_STATS: u32 = 14;
const GET_PROC_SYS_NET: u32 = 17;
const IPSEC_SET_ENCAP_SOCKET_OWNER: u32 = 19;
const IPSEC_REMOVE_TUNNEL_INTERFACE: u32 = 30;
const CLATD_START: u32 = 37;
const CLATD_STOP: u32 = 38;
const IPFWD_ENABLED: u32 = 39;
const IPFWD_GET_REQUESTER_LIST: u32 = 40;
const IPFWD_ENABLE_FORWARDING: u32 = 41;
const IPFWD_ADD_INTERFACE_FORWARD: u32 = 43;
const TETHER_START: u32 = 54;
const TETHER_IS_ENABLED: u32 = 56;
const TETHER_INTERFACE_ADD: u32 = 57;
const TETHER_INTERFACE_LIST: u32 = 59;
const TETHER_DNS_LIST: u32 = 61;
const NETWORK_GET_DEFAULT: u32 = 66;
const NETWORK_CAN_PROTECT: u32 = 75;
const INTERFACE_GET_LIST: u32 = 80;
const INTERFACE_GET_CFG: u32 = 81;
const TETHER_ADD_FORWARD: u32 = 87;
const GET_OEM_NETD: u32 = 94;
const TETHER_START_WITH_CONFIGURATION: u32 = 95;
const GET_FWMARK_FOR_NETWORK: u32 = 96;
const TETHER_OFFLOAD_RULE_ADD: u32 = 100;
const TETHER_OFFLOAD_GET_STATS: u32 = 102;
const TETHER_OFFLOAD_SET_INTERFACE_QUOTA: u32 = 103;
const TETHER_OFFLOAD_GET_AND_CLEAR_STATS: u32 = 104;
const IPSEC_MIGRATE: u32 = 108;
/// Its last call: `networkAllowBypassVpnOnNetwork`. Every call up to it
/// not named here gives no answer, and is accepted.
const LAST_CALL: u32 = 110;

/// Which bits of a socket's mark say its network.
const MARK_NETWORK: i32 = 0xffff;
/// `NETID_UNSET`: there is no default network of netd's making.
const NETID_UNSET: i32 = 0;

/// `INetd`, with the Mac's network already set up.
#[derive(Debug, Default)]
pub struct Netd {
    /// The network Android is to be told of, if there is one, and how, until
    /// it is.
    network: Option<Connectivity>,
    callbacks: Mutex<Option<Callbacks>>,
}

impl HostService for Netd {
    fn descriptor(&self) -> &str {
        "android.net.INetd"
    }

    fn served(&self, callbacks: Callbacks) {
        *self
            .callbacks
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(callbacks);
    }

    fn call(&self, code: u32, data: &[u8], _sender: Sender) -> Result<Parcel, i32> {
        if let Some(network) = &self.network {
            // The context manager is there, as the caller found this service.
            let callbacks = self.callbacks.lock();
            let callbacks = callbacks.unwrap_or_else(PoisonError::into_inner).take();
            if let Some(callbacks) = callbacks {
                network.start(callbacks);
            }
        }
        match code {
            // Alive, and every rule is as asked.
            IS_ALIVE
            | FIREWALL_REPLACE_UID_CHAIN
            | BANDWIDTH_ENABLE_DATA_SAVER
            | TETHER_APPLY_DNS_INTERFACES
            | NETWORK_CAN_PROTECT => Parcel::ok(|r| {
                r.bool(true);
            }),
            IPFWD_ENABLED | TETHER_IS_ENABLED => Parcel::ok(|r| {
                r.bool(false);
            }),
            // Empty lists: of strings, or of statistics parcels.
            TETHER_GET_STATS
            | IPFWD_GET_REQUESTER_LIST
            | TETHER_INTERFACE_LIST
            | TETHER_DNS_LIST
            | INTERFACE_GET_LIST
            | TETHER_OFFLOAD_GET_STATS => Parcel::ok(|r| {
                r.i32(0);
            }),
            NETWORK_GET_DEFAULT => Parcel::ok(|r| {
                r.i32(NETID_UNSET);
            }),
            GET_FWMARK_FOR_NETWORK => {
                let mut data = Reader::new(data);
                data.interface_token().ok_or(BAD_VALUE)?;
                let network = data.i32().ok_or(BAD_VALUE)?;
                // A `MarkMaskParcel`.
                Parcel::ok(|r| {
                    r.i32(1).parcelable(|mark| {
                        mark.i32(network).i32(MARK_NETWORK);
                    });
                })
            }
            // Sharing the connection, IPsec, the CLAT, and what only a
            // kernel's network stack could tell.
            GET_PROC_SYS_NET
            | IPSEC_SET_ENCAP_SOCKET_OWNER..=IPSEC_REMOVE_TUNNEL_INTERFACE
            | CLATD_START
            | CLATD_STOP
            | IPFWD_ENABLE_FORWARDING
            | IPFWD_ADD_INTERFACE_FORWARD
            | TETHER_START
            | TETHER_INTERFACE_ADD
            | INTERFACE_GET_CFG
            | TETHER_ADD_FORWARD
            | GET_OEM_NETD
            | TETHER_START_WITH_CONFIGURATION
            | TETHER_OFFLOAD_RULE_ADD
            | TETHER_OFFLOAD_SET_INTERFACE_QUOTA
            | TETHER_OFFLOAD_GET_AND_CLEAR_STATS
            | IPSEC_MIGRATE => Parcel::unsupported(REFUSAL),
            // Networks, routes, interfaces, rules, permissions, DNS, and
            // the event listener: accepted. The Mac's network is set up
            // already, and no interface of netd's changes to tell of.
            1..=LAST_CALL => Parcel::ok(|_| {}),
            _ => Err(UNKNOWN_TRANSACTION),
        }
    }

    fn version(&self) -> Option<Version> {
        Some(VERSION)
    }
}

/// netd, by its name in servicemanager. Once Android runs, it is told of
/// `network`.
pub fn service(network: Option<Connectivity>) -> (String, Arc<dyn HostService>) {
    let netd = Netd {
        network,
        ..Netd::default()
    };
    (NAME.to_owned(), Arc::new(netd))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{SENDER, reply, words};

    /// What netd replies to `code`.
    fn call(code: u32) -> Result<Vec<u8>, i32> {
        reply(&Netd::default(), code)
    }

    #[test]
    fn it_is_alive_and_every_rule_is_as_asked() {
        for code in [1, 2, 3, 13, 75] {
            assert_eq!(call(code), Ok(words(&[0, 1])), "{code}");
        }
        for code in [39, 56] {
            assert_eq!(call(code), Ok(words(&[0, 0])), "{code}");
        }
        assert_eq!(call(66), Ok(words(&[0, 0])), "no default network");
    }

    #[test]
    fn there_are_no_interfaces_tethers_or_statistics() {
        for code in [14, 40, 59, 61, 80, 102] {
            assert_eq!(call(code), Ok(words(&[0, 0])), "{code}");
        }
    }

    #[test]
    fn networks_routes_and_rules_are_accepted() {
        // Every call with no answer that isn't refused: creating networks,
        // routes, rules, permissions, DNS, the listener.
        let refused = [
            17, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 37, 38, 41, 43, 54, 57, 81, 87, 94,
            95, 100, 103, 104, 108,
        ];
        let answering = [1, 2, 3, 13, 14, 39, 40, 56, 59, 61, 66, 75, 80, 96, 102];
        for code in (1..=LAST_CALL).filter(|c| !refused.contains(c) && !answering.contains(c)) {
            assert_eq!(call(code), Ok(words(&[0])), "{code}");
        }
        let refusal = Parcel::unsupported(REFUSAL).map(Parcel::into_data);
        for code in refused {
            assert_eq!(call(code), refusal, "{code}");
        }
        assert_eq!(call(0), Err(UNKNOWN_TRANSACTION));
        assert_eq!(call(LAST_CALL + 1), Err(UNKNOWN_TRANSACTION));
    }

    #[test]
    fn a_networks_mark_is_its_number() {
        let mut data = Parcel::new();
        data.interface_token("android.net.INetd").i32(100);
        let mark = |data: &[u8]| {
            let reply = Netd::default().call(96, data, SENDER);
            reply.map(Parcel::into_data)
        };
        assert_eq!(mark(data.data()), Ok(words(&[0, 1, 12, 100, 0xffff])));
        assert_eq!(mark(&data.data()[4..]), Err(BAD_VALUE));
        assert_eq!(call(96), Err(BAD_VALUE));
    }

    #[test]
    fn it_is_version_17_of_the_interface() {
        assert_eq!(Netd::default().version().map(|v| v.number), Some(17));
        assert_eq!(Netd::default().descriptor(), "android.net.INetd");
        assert_eq!(service(None).0, NAME);
    }
}
