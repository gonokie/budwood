//! How host file owners appear in the guest.

/// What Linux shows for an ID that a user namespace does not map
/// (`overflowuid` and `overflowgid`, "nobody").
pub const OVERFLOW_ID: u32 = 65534;

/// The mapping from host to guest user and group IDs for file owners.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum IdMap {
    /// IDs appear as they are on the host.
    #[default]
    Identity,
    /// Like a Linux user namespace with one mapping: the host user and group
    /// appear as `guest_uid` and `guest_gid`, and every other ID as
    /// [`OVERFLOW_ID`]. Running with the host user as the guest's root makes
    /// an extracted system image look root-owned, as it is on a device.
    Single {
        /// The host user ID that is mapped.
        host_uid: u32,
        /// The host group ID that is mapped.
        host_gid: u32,
        /// What the host user appears as.
        guest_uid: u32,
        /// What the host group appears as.
        guest_gid: u32,
    },
}

impl IdMap {
    /// Maps the runtime's own user and group to `guest_uid` and `guest_gid`.
    pub fn current_user_as(guest_uid: u32, guest_gid: u32) -> Self {
        Self::Single {
            // SAFETY: getuid and getgid have no preconditions.
            host_uid: unsafe { libc::getuid() },
            // SAFETY: as above.
            host_gid: unsafe { libc::getgid() },
            guest_uid,
            guest_gid,
        }
    }

    /// The guest's view of host user ID `host`.
    pub fn uid(self, host: u32) -> u32 {
        match self {
            Self::Identity => host,
            Self::Single {
                host_uid,
                guest_uid,
                ..
            } => {
                if host == host_uid {
                    guest_uid
                } else {
                    OVERFLOW_ID
                }
            }
        }
    }

    /// The host user ID that guest user ID `guest` is, if it is mapped.
    pub fn host_uid(self, guest: u32) -> Option<u32> {
        match self {
            Self::Identity => Some(guest),
            Self::Single {
                host_uid,
                guest_uid,
                ..
            } => (guest == guest_uid).then_some(host_uid),
        }
    }

    /// The host group ID that guest group ID `guest` is, if it is mapped.
    pub fn host_gid(self, guest: u32) -> Option<u32> {
        match self {
            Self::Identity => Some(guest),
            Self::Single {
                host_gid,
                guest_gid,
                ..
            } => (guest == guest_gid).then_some(host_gid),
        }
    }

    /// The guest's view of host group ID `host`.
    pub fn gid(self, host: u32) -> u32 {
        match self {
            Self::Identity => host,
            Self::Single {
                host_gid,
                guest_gid,
                ..
            } => {
                if host == host_gid {
                    guest_gid
                } else {
                    OVERFLOW_ID
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guest_ids_map_back_to_the_host() {
        let single = IdMap::Single {
            host_uid: 501,
            host_gid: 20,
            guest_uid: 0,
            guest_gid: 1,
        };
        assert_eq!(
            (single.host_uid(0), single.host_gid(1)),
            (Some(501), Some(20))
        );
        assert_eq!((single.host_uid(1), single.host_gid(0)), (None, None));
        assert_eq!((single.host_uid(501), single.host_gid(20)), (None, None));
        let identity = IdMap::Identity;
        assert_eq!(
            (identity.host_uid(7), identity.host_gid(8)),
            (Some(7), Some(8))
        );
    }

    #[test]
    fn identity_passes_ids_through() {
        assert_eq!(IdMap::Identity.uid(501), 501);
        assert_eq!(IdMap::Identity.gid(0), 0);
    }

    #[test]
    fn single_mapping_is_like_a_user_namespace() {
        let map = IdMap::Single {
            host_uid: 501,
            host_gid: 20,
            guest_uid: 0,
            guest_gid: 0,
        };
        assert_eq!(map.uid(501), 0);
        assert_eq!(map.gid(20), 0);
        assert_eq!(map.uid(0), OVERFLOW_ID, "host root is not mapped");
        assert_eq!(map.gid(501), OVERFLOW_ID, "user and group IDs are separate");
    }
}
