//! Android's log daemon, as far as programs writing logs need it.
//!
//! liblog sends each record as a datagram to `/dev/socket/logdw`: an 11-byte
//! header (log id, thread ID, and the time as seconds and nanoseconds) and
//! then the payload. Text logs carry a priority byte, a NUL-terminated tag
//! and a NUL-terminated message; the events, stats and security logs carry
//! binary events, which are dropped.
//!
//! Budwood prints each text record as `logcat -v brief` does, one line per
//! line of the message, so a program's logging reaches the terminal.

use std::fmt;
use std::io::Write;
use std::sync::{Mutex, PoisonError};

use lx::fs::{DatagramService, Ucred};

/// Where liblog sends records.
pub const SOCKET_PATH: &[u8] = b"/dev/socket/logdw";

/// The header before each payload: `u8 id; u16 tid; u32 sec; u32 nsec`.
const HEADER_SIZE: usize = 11;

/// The logs that hold text records: main, radio, system and crash.
const TEXT_LOGS: [u8; 4] = [0, 1, 3, 4];

/// A text record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record<'a> {
    /// The `android_LogPriority`.
    pub priority: u8,
    /// The tag: who logged it.
    pub tag: &'a [u8],
    /// The text.
    pub message: &'a [u8],
}

impl<'a> Record<'a> {
    /// Parses a datagram: `None` for binary or malformed records.
    pub fn parse(datagram: &'a [u8]) -> Option<Self> {
        let (header, payload) = datagram.split_at_checked(HEADER_SIZE)?;
        if !TEXT_LOGS.contains(&header[0]) {
            return None;
        }
        let (&priority, rest) = payload.split_first()?;
        let tag_end = rest.iter().position(|&b| b == 0)?;
        let tag = &rest[..tag_end];
        let message = &rest[tag_end + 1..];
        // The message's NUL is optional to readers; logd keeps what is there.
        let message = message.split(|&b| b == 0).next().unwrap_or_default();
        Some(Self {
            priority,
            tag,
            message,
        })
    }

    /// The priority's letter, as logcat shows it.
    pub fn letter(&self) -> char {
        match self.priority {
            2 => 'V',
            3 => 'D',
            4 => 'I',
            5 => 'W',
            6 => 'E',
            7 => 'F',
            8 => 'S',
            _ => '?',
        }
    }

    /// Writes the record as `logcat -v brief` lines from process `pid`.
    pub fn write_brief(&self, pid: u32, out: &mut impl Write) -> std::io::Result<()> {
        let tag = String::from_utf8_lossy(self.tag);
        let message = self.message.strip_suffix(b"\n").unwrap_or(self.message);
        for line in message.split(|&b| b == b'\n') {
            writeln!(
                out,
                "{}/{tag:<8}({pid:>5}): {}",
                self.letter(),
                String::from_utf8_lossy(line)
            )?;
        }
        Ok(())
    }
}

/// The service at [`SOCKET_PATH`], writing records to `out`.
pub struct Logd<W> {
    out: Mutex<W>,
}

impl<W: Write> Logd<W> {
    /// A service writing to `out`.
    pub fn new(out: W) -> Self {
        Self {
            out: Mutex::new(out),
        }
    }

    /// The writer, once the service is done.
    pub fn into_inner(self) -> W {
        self.out
            .into_inner()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

impl<W> fmt::Debug for Logd<W> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Logd")
    }
}

impl<W: Write + Send> DatagramService for Logd<W> {
    fn receive(&self, data: &[u8], sender: Ucred) {
        let Some(record) = Record::parse(data) else {
            return;
        };
        // The program waits for this, and the others that log meanwhile, so
        // the lines go out in one write, made before the lock is taken.
        let mut lines = Vec::new();
        let made = record.write_brief(sender.pid, &mut lines);
        made.expect("memory takes every write");
        let mut out = self.out.lock().unwrap_or_else(PoisonError::into_inner);
        // Logging that cannot be shown is dropped, as logd drops it.
        let _ = out.write_all(&lines);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn datagram(id: u8, payload: &[u8]) -> Vec<u8> {
        let mut out = vec![id];
        out.extend_from_slice(&7u16.to_le_bytes());
        out.extend_from_slice(&[0; 8]);
        out.extend_from_slice(payload);
        out
    }

    fn logged(datagrams: &[Vec<u8>]) -> String {
        let logd = Logd::new(Vec::new());
        let sender = Ucred {
            pid: 42,
            uid: 0,
            gid: 0,
        };
        for datagram in datagrams {
            logd.receive(datagram, sender);
        }
        String::from_utf8(logd.into_inner()).unwrap()
    }

    #[test]
    fn text_records_print_as_logcat_brief() {
        let out = logged(&[
            datagram(0, b"\x04budwood\0hello\0"),
            datagram(3, b"\x06ActivityManager\0two\nlines\n\0"),
            datagram(4, b"\x07libc\0no terminator"),
        ]);
        assert_eq!(
            out,
            "I/budwood (   42): hello\n\
             E/ActivityManager(   42): two\n\
             E/ActivityManager(   42): lines\n\
             F/libc    (   42): no terminator\n"
        );
    }

    /// The terminal takes far longer over many small writes.
    #[test]
    fn a_record_is_one_write() {
        #[derive(Default)]
        struct Writes(Vec<Vec<u8>>);
        impl Write for Writes {
            fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
                self.0.push(data.to_vec());
                Ok(data.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let logd = Logd::new(Writes::default());
        let sender = Ucred {
            pid: 42,
            uid: 0,
            gid: 0,
        };
        logd.receive(&datagram(0, b"\x04a\0two\nlines\0"), sender);
        logd.receive(&datagram(0, b"\x04b\0one\0"), sender);
        let lines = [
            "I/a       (   42): two\nI/a       (   42): lines\n",
            "I/b       (   42): one\n",
        ];
        assert_eq!(logd.into_inner().0, lines.map(|l| l.as_bytes().to_vec()));
    }

    #[test]
    fn binary_and_malformed_records_are_dropped() {
        let out = logged(&[
            datagram(2, b"\x01\0\0\0binary event"),
            datagram(0, b""),
            datagram(0, b"\x04no tag terminator"),
            vec![0; HEADER_SIZE - 1],
        ]);
        assert_eq!(out, "");
    }

    #[test]
    fn unknown_priorities_and_bad_utf8_still_print() {
        let out = logged(&[datagram(0, b"\x09t\0\xff\0")]);
        assert_eq!(out, "?/t       (   42): \u{fffd}\n");
    }
}
