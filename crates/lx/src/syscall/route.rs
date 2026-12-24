//! Socket calls for netlink's route sockets, where they differ from those
//! for other sockets (`socket.rs`).

use std::sync::Arc;

use super::socket::{SOCK_CLOEXEC, SOCK_NONBLOCK};
use super::{SysError, SysResult};
use crate::errno::Errno;
use crate::fs::{AF_NETLINK, Description, RouteSocket};
use crate::process::Process;

/// `SOCK_RAW` and `SOCK_DGRAM`, which are the same here.
const SOCK_DGRAM: u64 = 2;
const SOCK_RAW: u64 = 3;
/// `NETLINK_ROUTE`.
const NETLINK_ROUTE: u64 = 0;
/// What `ss` lists sockets with.
const NETLINK_SOCK_DIAG: u64 = 4;
/// Option levels.
const SOL_SOCKET: u64 = 1;
const SOL_NETLINK: u64 = 270;
/// Options of any socket.
const SO_TYPE: u64 = 3;
const SO_ERROR: u64 = 4;
const SO_SNDBUF: u64 = 7;
const SO_RCVBUF: u64 = 8;
const SO_SNDBUFFORCE: u64 = 32;
const SO_RCVBUFFORCE: u64 = 33;
const SO_PROTOCOL: u64 = 38;
const SO_DOMAIN: u64 = 39;
/// Linux's default buffer size, for both ways.
const BUFFER: u32 = 212_992;

/// The netlink socket `file` is.
pub(super) fn route(file: &Description) -> &RouteSocket {
    file.as_route().expect("a route socket")
}

impl Process {
    /// `socket(AF_NETLINK, kind, protocol)`.
    pub(super) fn route_socket(&mut self, kind: u64, protocol: u64) -> SysResult {
        let flags = kind & 0xffff_fff0;
        if flags & !(SOCK_NONBLOCK + SOCK_CLOEXEC) != 0 {
            return Err(Errno::EINVAL.into());
        }
        if !matches!(kind & 0xf, SOCK_DGRAM | SOCK_RAW) {
            return Err(Errno::ESOCKTNOSUPPORT.into());
        }
        let protocol = protocol & 0xffff_ffff;
        if protocol == NETLINK_SOCK_DIAG {
            // As a Linux without it: budwood lists no sockets.
            return Err(Errno::EPROTONOSUPPORT.into());
        }
        if protocol != NETLINK_ROUTE {
            return Err(SysError::Unsupported(format!(
                "netlink sockets of protocol {protocol}"
            )));
        }
        let pid = self.ucred().pid;
        Ok(self.install(|status| Description::route_socket(pid, status), flags)?)
    }

    /// The description behind `fd`, if it is a netlink socket.
    pub(super) fn route_of(&self, fd: u64) -> Option<Arc<Description>> {
        let file = self.fds.get(crate::fs::fd_arg(fd).ok()?).ok()?;
        file.as_route().map(|_| Arc::clone(file))
    }
}

/// `setsockopt` on a netlink socket. Its buffers hold any answer, and what
/// its own options ask for (news of changes, stricter checks) has no effect.
pub(super) fn set_route_option(level: u64, name: u64) -> SysResult {
    match (level, name) {
        (SOL_NETLINK, _) | (SOL_SOCKET, SO_SNDBUF | SO_RCVBUF) => Ok(0),
        // These need `CAP_NET_ADMIN`.
        (SOL_SOCKET, SO_SNDBUFFORCE | SO_RCVBUFFORCE) => Err(Errno::EPERM.into()),
        _ => Err(Errno::ENOPROTOOPT.into()),
    }
}

/// Option `name` of `level` of a netlink socket.
pub(super) fn route_option(level: u64, name: u64) -> Result<Vec<u8>, Errno> {
    let value = match (level, name) {
        (SOL_SOCKET, SO_TYPE) => 3,
        (SOL_SOCKET, SO_ERROR | SO_PROTOCOL) => 0,
        (SOL_SOCKET, SO_SNDBUF | SO_RCVBUF) => BUFFER,
        (SOL_SOCKET, SO_DOMAIN) => AF_NETLINK.into(),
        _ => return Err(Errno::ENOPROTOOPT),
    };
    Ok(value.to_le_bytes().to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::Network;
    use crate::syscall::table::nr;
    use crate::syscall::testing::{err, process, ret};
    use crate::syscall::{SyscallError, SyscallResult};

    const NETLINK: u64 = 16;

    fn networked() -> (Process, u64) {
        let (p, at) = process();
        p.kernel().set_network(Network::default());
        (p, at)
    }

    fn socket(p: &mut Process, kind: u64) -> u64 {
        match p.syscall(nr::SOCKET, [NETLINK, kind, 0, 0, 0, 0]) {
            Ok(SyscallResult::Return(fd)) if fd < 1024 => fd,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn the_kinds_there_are() {
        let (mut p, _) = networked();
        let mut inodes = Vec::new();
        for kind in [SOCK_RAW, SOCK_DGRAM + SOCK_NONBLOCK] {
            let fd = socket(&mut p, kind);
            let file = p.route_of(fd).unwrap();
            assert_eq!(file.is_nonblocking(), kind > 0xf);
            let ino = route(&file).ino();
            inodes.push(ino);
            assert_eq!(file.path(), format!("socket:[{ino}]").into_bytes());
            let stat = file.stat(crate::fs::IdMap::Identity).unwrap();
            assert_eq!(stat[8..16], ino.to_le_bytes(), "st_ino");
            assert_eq!(stat[16..20], 0o140_777u32.to_le_bytes(), "st_mode");
        }
        assert_ne!(inodes[0], inodes[1]);
        let mut made = |kind, protocol| p.syscall(nr::SOCKET, [NETLINK, kind, protocol, 0, 0, 0]);
        assert_eq!(made(1, 0), err(Errno::ESOCKTNOSUPPORT));
        assert_eq!(made(SOCK_RAW + 0x10, 0), err(Errno::EINVAL));
        // `NETLINK_SOCK_DIAG`, of which there is none.
        assert_eq!(made(SOCK_RAW, 4), err(Errno::EPROTONOSUPPORT));
        assert!(matches!(
            made(SOCK_RAW, 5),
            Err(SyscallError::Unsupported(_))
        ));
        let (mut p, _) = process();
        let made = p.syscall(nr::SOCKET, [NETLINK, SOCK_RAW, 0, 0, 0, 0]);
        assert!(
            matches!(made, Err(SyscallError::Unsupported(_))),
            "no network"
        );
    }

    #[test]
    fn asking_as_getifaddrs_does() {
        let (mut p, at) = networked();
        let fd = socket(&mut p, SOCK_RAW);
        let (address, len, data) = (at, at + 64, at + 128);
        let kernel = [16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        p.mm.write_user(address, &kernel).unwrap();
        assert_eq!(p.syscall(nr::BIND, [fd, address, 12, 0, 0, 0]), ret(0));
        for (number, port) in [(nr::GETSOCKNAME, p.ucred().pid), (nr::GETPEERNAME, 0)] {
            p.mm.write_user(len, &[64, 0, 0, 0]).unwrap();
            assert_eq!(p.syscall(number, [fd, address, len, 0, 0, 0]), ret(0));
            let mut own = [0; 12];
            p.mm.read_user(address, &mut own).unwrap();
            assert_eq!(own[..2], [16, 0]);
            assert_eq!(own[4..8], port.to_le_bytes());
        }
        // `RTM_GETADDR`, for all of them.
        let request = [17, 0, 0, 0, 22, 0, 1, 3, 7, 0, 0, 0, 0, 0, 0, 0, 0];
        let ask = |p: &mut Process, number, args: [u64; 6]| {
            p.mm.write_user(data, &request).unwrap();
            assert_eq!(p.syscall(number, args), ret(17));
        };
        ask(&mut p, nr::SENDTO, [fd, data, 17, 0, address, 12]);
        ask(&mut p, nr::WRITE, [fd, data, 17, 0, 0, 0]);
        let mut sizes = [0; 2];
        for (number, size) in [nr::RECVFROM, nr::READ].into_iter().zip(&mut sizes) {
            p.mm.write_user(len, &[64, 0, 0, 0]).unwrap();
            let args = [fd, data, 2048, 0, address, len];
            let Ok(SyscallResult::Return(n)) = p.syscall(number, args) else {
                panic!("nothing received");
            };
            *size = n;
            let mut start = [0; 12];
            p.mm.read_user(data, &mut start).unwrap();
            assert_eq!(start[4..], [20, 0, 2, 0, 7, 0, 0, 0], "RTM_NEWADDR");
            let mut from = [1; 12];
            p.mm.read_user(address, &mut from).unwrap();
            assert_eq!(from, kernel);
        }
        assert!((100..2048).contains(&sizes[0]));
        assert_eq!(sizes[0], sizes[1]);
    }

    #[test]
    fn options() {
        let (mut p, at) = networked();
        let fd = socket(&mut p, SOCK_DGRAM);
        p.mm.write_user(at, &[1, 0, 0, 0]).unwrap();
        let mut set = |level, name| p.syscall(nr::SETSOCKOPT, [fd, level, name, at, 4, 0]);
        for (level, name) in [
            (SOL_NETLINK, 1),
            (SOL_SOCKET, SO_SNDBUF),
            (SOL_SOCKET, SO_RCVBUF),
        ] {
            assert_eq!(set(level, name), ret(0));
        }
        for name in [SO_SNDBUFFORCE, SO_RCVBUFFORCE] {
            assert_eq!(set(SOL_SOCKET, name), err(Errno::EPERM));
        }
        assert_eq!(set(SOL_SOCKET, 60), err(Errno::ENOPROTOOPT));
        assert_eq!(set(6, SO_SNDBUF), err(Errno::ENOPROTOOPT));
        let mut get = |name| {
            p.mm.write_user(at, &[4, 0, 0, 0]).unwrap();
            let done = p.syscall(nr::GETSOCKOPT, [fd, SOL_SOCKET, name, at + 8, at, 0]);
            let mut value = [0; 4];
            p.mm.read_user(at + 8, &mut value).unwrap();
            (done, u32::from_le_bytes(value))
        };
        for (name, value) in [
            (SO_TYPE, 3),
            (SO_ERROR, 0),
            (SO_DOMAIN, 16),
            (SO_PROTOCOL, 0),
            (SO_SNDBUF, 212_992),
            (SO_RCVBUF, 212_992),
        ] {
            assert_eq!(get(name), (ret(0), value), "{name}");
        }
        assert_eq!(get(60).0, err(Errno::ENOPROTOOPT));
        // How long it waits is kept as for any socket.
        p.mm.write_user(at, &[0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0])
            .unwrap();
        assert_eq!(p.syscall(nr::SETSOCKOPT, [fd, 1, 20, at, 16, 0]), ret(0));
        let file = p.route_of(fd).unwrap();
        let micro = std::time::Duration::from_micros(1);
        assert_eq!(route(&file).timeouts(), (Some(micro), None));
    }

    #[test]
    fn any_socket_tells_of_interfaces() {
        let (mut p, at) = networked();
        for domain in [1, 2, NETLINK] {
            let made = p.syscall(nr::SOCKET, [domain, SOCK_DGRAM, 0, 0, 0, 0]);
            let Ok(SyscallResult::Return(fd)) = made else {
                panic!("{made:?}");
            };
            let mut ifreq = [0; 40];
            ifreq[..4].copy_from_slice(b"eth0");
            p.mm.write_user(at, &ifreq).unwrap();
            assert_eq!(p.syscall(nr::IOCTL, [fd, 0x8933, at, 0, 0, 0]), ret(0));
            p.mm.read_user(at, &mut ifreq).unwrap();
            assert_eq!(ifreq[16..20], [2, 0, 0, 0]);
            // And does as before for other requests: `FIOCLEX`.
            assert_eq!(p.syscall(nr::IOCTL, [fd, 0x5451, at, 0, 0, 0]), ret(0));
        }
        // But not other files, nor without a network.
        let asked = |p: &mut Process, made| {
            let Ok(SyscallResult::Return(fd)) = made else {
                panic!("{made:?}");
            };
            let asked = p.syscall(nr::IOCTL, [fd, 0x8933, at, 0, 0, 0]);
            matches!(asked, Err(SyscallError::Unsupported(_)))
        };
        let eventfd = p.syscall(nr::EVENTFD2, [0; 6]);
        assert!(asked(&mut p, eventfd));
        let (mut p, _) = process();
        let unix = p.syscall(nr::SOCKET, [1, SOCK_DGRAM, 0, 0, 0, 0]);
        assert!(asked(&mut p, unix));
    }
}
