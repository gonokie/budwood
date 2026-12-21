//! Android's DNS resolver, answered by budwood, for a Mac whose names are
//! resolved by macOS.
//!
//! On a device, netd's process serves `dnsresolver` from the DNS Resolver
//! module. Apps' lookups reach it through netd's socket, and it caches
//! answers and asks each network's servers, over TLS if they are set up
//! for it. ConnectivityService looks the service up as it is made. It
//! registers its listeners with it, and tells it each network's servers,
//! search domains and NAT64 prefix as networks come and go.
//!
//! A guest's sockets are the Mac's, and a Mac's names are macOS's to
//! resolve. So budwood's resolver keeps none of that configuration, and
//! says so:
//!
//! - It is alive, and every network's configuration, cache, prefix, log
//!   level and listener is accepted.
//! - What only a resolver that resolves could tell, the servers it uses
//!   and their statistics and a network's discovered prefix, is not
//!   supported.
//!
//! Codes are the order of `IDnsResolver`'s methods, as the DNS Resolver
//! module's interface numbers them.

use std::sync::Arc;

use lx::binder::Sender;
use lx::binder::host::{HostService, UNKNOWN_TRANSACTION, Version};
use lx::binder::parcel::Parcel;

/// Why the resolver refuses what it does not do.
const REFUSAL: &str = "macOS resolves a Mac's names";

/// The resolver's name in servicemanager.
pub const NAME: &str = "dnsresolver";

/// The version of the DNS Resolver module's interfaces the image's
/// Connectivity module was built against.
pub const VERSION: Version = Version {
    number: 15,
    hash: "638faa4a7decbe576465ac472371727d077aa246",
};

/// `isAlive`.
const IS_ALIVE: u32 = 1;
/// `registerEventListener`, the first call after `isAlive`.
const REGISTER_EVENT_LISTENER: u32 = 2;
/// `getResolverInfo`: a network's servers, domains and their statistics.
const GET_RESOLVER_INFO: u32 = 4;
/// `getPrefix64`: a network's discovered NAT64 prefix.
const GET_PREFIX64: u32 = 7;
/// `setResolverOptions`, the last.
const LAST_CALL: u32 = 14;

/// `IDnsResolver`, configured as networks come and go, and resolving
/// nothing.
#[derive(Debug, Default)]
pub struct DnsResolver;

impl HostService for DnsResolver {
    fn descriptor(&self) -> &str {
        "android.net.IDnsResolver"
    }

    fn call(&self, code: u32, _data: &[u8], _sender: Sender) -> Result<Parcel, i32> {
        match code {
            IS_ALIVE => Parcel::ok(|r| {
                r.bool(true);
            }),
            GET_RESOLVER_INFO | GET_PREFIX64 => Parcel::unsupported(REFUSAL),
            // Event listeners, networks' configurations and caches, NAT64
            // prefixes and their discovery, the log level and options:
            // accepted, with no lookup of the resolver's to use them.
            REGISTER_EVENT_LISTENER..=LAST_CALL => Parcel::ok(|_| {}),
            _ => Err(UNKNOWN_TRANSACTION),
        }
    }

    fn version(&self) -> Option<Version> {
        Some(VERSION)
    }
}

/// The resolver, by its name in servicemanager.
pub fn service() -> (String, Arc<dyn HostService>) {
    (NAME.to_owned(), Arc::new(DnsResolver))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{reply, words};

    /// What the resolver replies to `code`.
    fn call(code: u32) -> Result<Vec<u8>, i32> {
        reply(&DnsResolver, code)
    }

    #[test]
    fn it_is_alive_and_takes_every_configuration() {
        assert_eq!(call(IS_ALIVE), Ok(words(&[0, 1])));
        for code in (2..=LAST_CALL).filter(|&c| c != GET_RESOLVER_INFO && c != GET_PREFIX64) {
            assert_eq!(call(code), Ok(words(&[0])), "{code}");
        }
    }

    #[test]
    fn what_only_resolving_could_tell_is_refused() {
        let refusal = Parcel::unsupported(REFUSAL).map(Parcel::into_data);
        assert_eq!(call(GET_RESOLVER_INFO), refusal);
        assert_eq!(call(GET_PREFIX64), refusal);
        assert_eq!(call(0), Err(UNKNOWN_TRANSACTION));
        assert_eq!(call(LAST_CALL + 1), Err(UNKNOWN_TRANSACTION));
    }

    #[test]
    fn it_is_version_15_of_the_interface() {
        assert_eq!(DnsResolver.version().map(|v| v.number), Some(15));
        assert_eq!(DnsResolver.descriptor(), "android.net.IDnsResolver");
        assert_eq!(service().0, NAME);
    }
}
