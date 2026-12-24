//! What the network costs a guest, next to a native macOS program that does
//! the same: bytes from and to a server on this Mac, and round trips.
//!
//! Run with `cargo bench -p budwood --bench network`. Nothing leaves the Mac.

#![allow(clippy::print_stdout, reason = "the report is the benchmark's output")]

#[path = "../tests/support/mod.rs"]
mod support;

use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::time::Instant;

/// How much is sent each way, and how many round trips are made.
const MIB: usize = 1024;
const TRIPS: usize = 20_000;
/// As the guest's.
const CHUNK: usize = 64 * 1024;
const DATAGRAM: usize = 1200;

/// Serves one connection: it is told what for, and how many bytes to send.
fn serve(mut stream: TcpStream) -> std::io::Result<()> {
    stream.set_nodelay(true)?;
    let mut ask = [0; 16];
    stream.read_exact(&mut ask)?;
    let mut buffer = vec![0; CHUNK];
    match ask[0] {
        b'd' => {
            let count = u64::from_le_bytes(ask[8..].try_into().expect("8 bytes"));
            for _ in 0..count / CHUNK as u64 {
                stream.write_all(&buffer)?;
            }
        }
        b'u' => {
            while stream.read(&mut buffer)? > 0 {}
            stream.write_all(&[1])?;
        }
        _ => loop {
            let size = stream.read(&mut buffer)?;
            if size == 0 {
                break;
            }
            stream.write_all(&buffer[..size])?;
        },
    }
    Ok(())
}

/// A server for TCP and UDP at one port. It gives datagrams of a byte back.
fn server() -> SocketAddr {
    let (tcp, udp) = (0..100)
        .find_map(|_| {
            let tcp = TcpListener::bind("127.0.0.1:0").ok()?;
            let udp = UdpSocket::bind(tcp.local_addr().ok()?).ok()?;
            Some((tcp, udp))
        })
        .expect("a port free for both");
    let at = tcp.local_addr().expect("its address");
    std::thread::spawn(move || {
        for stream in tcp.incoming().flatten() {
            std::thread::spawn(move || serve(stream));
        }
    });
    std::thread::spawn(move || {
        let mut buffer = [0; DATAGRAM];
        while let Ok((size, from)) = udp.recv_from(&mut buffer) {
            if size == 1 {
                let _ = udp.send_to(&buffer[..1], from);
            }
        }
    });
    at
}

fn stream(to: SocketAddr, what: u8, count: usize) -> std::io::Result<TcpStream> {
    let mut stream = TcpStream::connect(to)?;
    stream.set_nodelay(true)?;
    let mut ask = [0; 16];
    ask[0] = what;
    ask[8..].copy_from_slice(&(count as u64).to_le_bytes());
    stream.write_all(&ask)?;
    Ok(stream)
}

/// What the guest does, natively: its results in the guest's order.
fn native(to: SocketAddr) -> std::io::Result<[f64; 5]> {
    let since = |start: Instant, count: usize| start.elapsed().as_nanos() as f64 / count as f64;
    let mut buffer = vec![0; CHUNK];
    let bytes = MIB << 20;

    let mut down = stream(to, b'd', bytes)?;
    let start = Instant::now();
    while down.read(&mut buffer)? > 0 {}
    let down = since(start, 1);

    let mut up = stream(to, b'u', 0)?;
    let start = Instant::now();
    for _ in 0..bytes / CHUNK {
        up.write_all(&buffer)?;
    }
    up.shutdown(Shutdown::Write)?;
    up.read_exact(&mut buffer[..1])?;
    let up = since(start, 1);

    let mut tcp = stream(to, b'e', 0)?;
    let start = Instant::now();
    for _ in 0..TRIPS {
        tcp.write_all(&buffer[..1])?;
        tcp.read_exact(&mut buffer[..1])?;
    }
    let tcp = since(start, TRIPS);

    let udp = UdpSocket::bind("127.0.0.1:0")?;
    udp.connect(to)?;
    let start = Instant::now();
    for _ in 0..TRIPS {
        udp.send(&buffer[..1])?;
        udp.recv(&mut buffer)?;
    }
    let trip = since(start, TRIPS);
    let start = Instant::now();
    for _ in 0..TRIPS {
        // The buffers may be full, which loses it as a network would.
        let _ = udp.send(&buffer[..DATAGRAM]);
    }
    Ok([down, up, tcp, trip, since(start, TRIPS)])
}

fn main() {
    let at = server();
    let exe = support::guest("transfer", support::Link::Static);
    let allow = at.to_string();
    let args = [at.port().to_string(), MIB.to_string(), TRIPS.to_string()];
    let args = args.each_ref().map(String::as_str);
    let run = support::run(&["--network-allow", &allow], &exe, &args).success();
    let guest = |name: &str| -> f64 {
        let lines = run.stdout.lines();
        let mut values = lines.filter_map(|line| line.strip_prefix(name)?.strip_prefix('='));
        let value = values.next().and_then(|value| value.parse().ok());
        value.unwrap_or_else(|| panic!("no {name} in:\n{}", run.stdout))
    };
    let [down, up, tcp, udp, send] = native(at).expect("this Mac's loopback");
    let speed = |ns: f64| (MIB << 20) as f64 / ns;
    println!("{:27} {:>12} {:>12}", "", "guest", "native");
    for (what, name, native) in [("TCP down", "down_ns", down), ("TCP up", "up_ns", up)] {
        let (guest, native) = (speed(guest(name)), speed(native));
        println!("{what:27} {guest:7.2} GB/s {native:7.2} GB/s");
    }
    for (what, name, native) in [
        ("TCP round trip", "tcp_ns", tcp),
        ("UDP round trip", "udp_ns", udp),
        ("UDP send, 1200 bytes", "sendto_ns", send),
        ("  the same, 32 in a call", "sendmmsg_ns", send),
    ] {
        let (guest, native) = (guest(name) / 1000.0, native / 1000.0);
        println!("{what:27} {guest:9.2} us {native:9.2} us");
    }
}
