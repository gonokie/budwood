//! SELinux as programs see it: present, and permissive.
//!
//! The runtime has no policy. Programs such as servicemanager insist that
//! SELinux be there (libselinux's `selinux_status_open` fails without
//! selinuxfs, and servicemanager aborts), so the runtime shows a selinuxfs
//! at `/sys/fs/selinux` describing a policy that denies nothing:
//!
//! - `status`, the page libselinux maps to learn of policy changes, says
//!   the policy is permissive and allows what it does not know;
//! - `enforce` and `deny_unknown` say the same;
//! - there are no classes under `class/`, so libselinux finds none it
//!   knows, and with `deny_unknown` 0, `selinux_check_access` allows every
//!   check without asking the kernel.
//!
//! Every process has the one context [`CONTEXT`], in
//! `/proc/<pid>/attr/current` (as `getcon` reads it) and as the security
//! context Binder gives the nodes that ask for their callers'.

/// Every process's context, as the kernel gives it: NUL-terminated.
pub const CONTEXT: &[u8] = b"u:r:su:s0\0";

/// Where selinuxfs is mounted.
pub const MOUNT: &[u8] = b"/sys/fs/selinux";

/// `SELINUX_MAGIC`: selinuxfs's type, as `statfs` reports it.
pub const SELINUX_MAGIC: u64 = 0xf97c_ff8c;

/// `struct selinux_kernel_status`'s version.
const STATUS_VERSION: u32 = 1;

/// Whether canonical guest path `path` is selinuxfs or in it.
pub fn in_selinuxfs(path: &[u8]) -> bool {
    path.strip_prefix(MOUNT)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with(b"/"))
}

/// The selinuxfs file at canonical guest path `path`, if it is one.
pub fn selinuxfs_file(path: &[u8]) -> Option<Vec<u8>> {
    match path.strip_prefix(MOUNT)? {
        // `struct selinux_kernel_status`: version, sequence (even: no
        // update under way), enforcing, policy loads, deny_unknown.
        b"/status" => Some(
            [STATUS_VERSION, 0, 0, 0, 0]
                .iter()
                .flat_map(|word| word.to_le_bytes())
                .collect(),
        ),
        b"/enforce" | b"/deny_unknown" => Some(b"0".to_vec()),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selinuxfs_is_permissive() {
        assert!(in_selinuxfs(b"/sys/fs/selinux"));
        assert!(in_selinuxfs(b"/sys/fs/selinux/status"));
        assert!(!in_selinuxfs(b"/sys/fs/selinuxx"));
        assert!(!in_selinuxfs(b"/sys/fs"));
        let status = selinuxfs_file(b"/sys/fs/selinux/status").unwrap();
        assert_eq!(status.len(), 20);
        assert_eq!(status[..4], STATUS_VERSION.to_le_bytes());
        assert!(status[4..].iter().all(|&b| b == 0));
        assert_eq!(selinuxfs_file(b"/sys/fs/selinux/enforce").unwrap(), b"0");
        assert_eq!(
            selinuxfs_file(b"/sys/fs/selinux/deny_unknown").unwrap(),
            b"0"
        );
        assert_eq!(selinuxfs_file(b"/sys/fs/selinux/class/file/index"), None);
        assert_eq!(selinuxfs_file(b"/sys/fs/selinuxenforce"), None);
        assert_eq!(selinuxfs_file(b"/proc/self/status"), None);
    }
}
