# 3. Networking: guests' sockets are the Mac's, and loopback is budwood's

- **Status:** accepted. All four steps are written; the network is still off by default.
- **Date:** 2026-12-24
- **Issues:** #1 (network sockets), #376, #377, #378 and #379 (the steps), #285 (a
  Wi-Fi service)

## Context

`socket(AF_INET)`, `AF_INET6` and `AF_NETLINK` give `ENOSYS`, so no app can
reach the internet. A large third-party app now installs, opens and stays on
its login screen, and can go no further without a network.

What is known, from the code and from the Android 16 image:

1. **Unix sockets are budwood's own objects.** No host socket is behind them,
   and nothing in budwood waits on host descriptors yet.
2. **budwood already answers as `netd` and as `dnsresolver`**, the services
   that set Android's network up. Both accept what they are told and change
   nothing, because a Mac's network is macOS's. Android's ConnectivityService
   runs on top of them, and has no network to offer apps.
3. **Programs look names up through a socket.** Bionic sends `getaddrinfo` as
   a line of text, and the image's `libnetd_client.so` names
   `/dev/socket/dnsproxyd` for it, and `/dev/socket/fwmarkd` for marking
   sockets. On a device netd listens on both. Nothing does here.
4. **ConnectivityService takes networks from others**, through
   `registerNetworkAgent`. On a device that is Wi-Fi, mobile data or Ethernet.
5. **Which apps may use the network** is kept in a BPF map,
   `map_netd_uid_permission_map`, which a program in the kernel reads when a
   socket is made. budwood has the maps and runs no BPF programs.

## Decision

**A guest's internet socket is a socket of the Mac's. Its loopback is
budwood's own. Android is told of one network, which is always the Mac's.**

- **Sockets.** TCP and UDP, over IPv4 and IPv6, are each backed by a
  non-blocking macOS socket. budwood translates addresses, options, flags and
  errors. macOS does the rest, so VPNs, firewalls and changes of network work
  as for any Mac program, and there is no virtual network card, router or
  second TCP stack.
- **Waiting.** One host thread waits on all those sockets with `kqueue`, and
  wakes budwood's existing `poll`, `epoll` and blocked calls. A guest thread
  that waits holds no host thread.
- **Loopback.** `127.0.0.1` and `::1` reach only guest programs, through the
  objects that carry Unix streams now. Ports are budwood's own: a TCP listener
  takes none on the Mac, and a UDP socket takes the same one there if it is
  free, or another. So an app cannot reach what listens on
  the Mac's own `localhost`, such as a developer's database, and two budwoods
  do not clash over a port.
- **Names.** budwood listens on `dnsproxyd` and asks macOS, so the Mac's DNS
  settings, VPN and `/etc/hosts` apply. The lookup runs on a host thread, as
  it can take seconds.
- **Android's network.** budwood registers one network with
  ConnectivityService, with internet access and unmetered. It goes and comes
  back with the Mac's. Android's own check then marks it as working.
- **Netlink.** `NETLINK_ROUTE` answers only what `getifaddrs` asks: the links
  and addresses. They are made up, one loopback and one network, and do not
  give away the Mac's own interfaces.

## What stays blocked

| What | What happens | Why |
|---|---|---|
| Apps without Android's `INTERNET` permission | `EPERM` on `socket`, from the map in 5 | It is Android's rule |
| The Mac's own `localhost`, by any of the Mac's addresses | refused | Services there trust whoever can reach them |
| TCP connections from outside to a guest | a guest may listen, and only guests can connect | No app needs it yet, and macOS would ask about its firewall |
| Raw and packet sockets | `EPERM`, or unsupported | They need root on the Mac |
| Changing routes, interfaces or the firewall | accepted and ignored, as now | They are the Mac's |

The local network (printers, TVs) stays reachable, as on a phone. macOS may
ask the user about it first.

**On or off:** a `--network` option turns this on while it is being built.
Without it, sockets fail as they do now. Once the steps below are done, it
should become the default for Android.

## Alternatives

- **A user-space network** (a virtual card, NAT and a TCP stack such as
  libslirp or gVisor's). Closer to Linux, with raw sockets and real routes. It
  adds a second TCP stack and a copy of every packet, and that is a virtual
  phone's design. It stays the fallback if apps need what macOS sockets lack.
- **macOS's `vmnet`.** Needs root or a restricted entitlement, and is made for
  virtual machines.
- **Running Android's real `netd`.** It needs iptables, network namespaces,
  policy routing and BPF programs, all to manage a network macOS already
  manages.
- **Android's Ethernet service** instead of registering a network. It finds
  an `eth0` through netlink and runs DHCP on it over packet sockets, so
  budwood would have to imitate both. It is the fallback if registering
  directly does not work.

## Risks

- **Registering a network from the host.** Its arguments are large Android
  structures that differ between versions. On Android 16 it works:
  ConnectivityService takes the network, makes it the default, finds that it
  leads to the internet, and lets go of it. Another version needs its own look.
- **macOS sockets are not Linux's.** Some options have no equivalent, such as
  UDP segmentation, which QUIC uses when it can. An unknown option must fail
  as it does on an older Linux, so that programs fall back.
- **Shared fate.** All apps share one host process
  ([0001](0001-multiple-processes.md)), so to macOS and its firewall they are
  one program, and share one limit on open files.
- **Real apps on a real network.** Once this is on, an app can send what it
  finds. Untrusted APKs should run on a throwaway copy of Android.

## Steps

Each is its own issue and pull request, with tests on loopback or against a
server the test starts, never the internet.

1. **Sockets on the Mac** (#376): TCP and UDP to outside addresses, the `kqueue`
   thread, `--network`, and the blocked list. *Done when* a guest program
   talks to a test server on the Mac, which a test lets through, and one
   thread waits for many sockets.
2. **Loopback and names** (#377): guests reach each other on `127.0.0.1`,
   `getifaddrs` works, and `getaddrinfo` works through `dnsproxyd`. *Done
   when* Android's own tools resolve a name and connect to it.
3. **Android's network** (#378): the experiment, then registration, the `INTERNET`
   permission and the network going away. *Done when* an app sees a working
   connection, and one without the permission is refused.
4. **Speed and gaps** (#379): `sendmmsg` and `recvmmsg`, the options real apps ask
   for, and measurements of throughput, delay and idle CPU use against a
   native Mac program. *Done when* a web page loads in Android's WebView and
   the third-party app above gets past its connection check.

Measured with `cargo bench -p budwood --bench network` on an Apple M3 Max,
against a server on the same Mac, next to a native program that does the same:

| | Guest | Native |
|---|---|---|
| TCP down | 8 GB/s | 14 GB/s |
| TCP up | 5.5 GB/s | 14 GB/s |
| TCP round trip | 28 us | 18 us |
| UDP round trip | 29 us | 18 us |
| UDP datagram of 1200 bytes | 3.7 us | 2.1 us |
| The same, 32 in a `sendmmsg` | 2.7 us | |

An idle Android uses as much of a CPU with the network as without, 2%.

After step 1, 2 can go on beside 3's experiment. A Wi-Fi service (#285) and
Google's services (#340) are separate, and neither is needed for these steps.
