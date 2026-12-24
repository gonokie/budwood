//! `sendmmsg` and `recvmmsg`: several messages in one call.

use std::time::Instant;

use super::socket::{AnySocket, MSG_DONTWAIT};
use super::{SysError, SyscallResult};
use crate::fs::SocketType;
use crate::process::Process;

/// The size of a `struct mmsghdr`: a `struct msghdr`, and at
/// `MSG_LEN_OFFSET` how many bytes went or came.
const MMSGHDR_SIZE: u64 = 64;
const MSG_LEN_OFFSET: u64 = 56;
/// The most messages in a call (`UIO_MAXIOV`).
const MESSAGES_MAX: u64 = 1024;
/// `recvmmsg` waits for the first message only.
const MSG_WAITFORONE: u64 = 0x1_0000;

/// A call under way.
#[derive(Debug, Clone, Copy)]
struct Messages {
    fd: u64,
    /// Where the `mmsghdr`s are, and how many.
    at: u64,
    count: u64,
    flags: u64,
    /// How many are done.
    done: u64,
    /// Whether it sends on a stream.
    stream: bool,
    /// For `recvmmsg`.
    receive: Option<Receive>,
}

#[derive(Debug, Clone, Copy)]
struct Receive {
    /// Whether to wait for the first only.
    for_one: bool,
    /// Where its time limit is, and when that ends.
    limit: Option<(u64, Instant)>,
}

impl Process {
    /// `sendmmsg(fd, messages, count, flags)`.
    pub(super) fn sys_sendmmsg(
        &mut self,
        fd: u64,
        at: u64,
        count: u64,
        flags: u64,
    ) -> Result<SyscallResult, SysError> {
        self.start_messages(Messages {
            fd,
            at,
            count,
            flags,
            done: 0,
            stream: false,
            receive: None,
        })
    }

    /// `recvmmsg(fd, messages, count, flags, timeout)`. As on Linux, the time
    /// limit is looked at only after each message.
    pub(super) fn sys_recvmmsg(
        &mut self,
        fd: u64,
        at: u64,
        count: u64,
        flags: u64,
        timeout: u64,
    ) -> Result<SyscallResult, SysError> {
        let limit = if timeout == 0 {
            None
        } else {
            let limit = self.read_timespec(timeout)?;
            // One too far away to have an instant is none.
            let end = Instant::now().checked_add(limit);
            end.map(|end| (timeout, end))
        };
        self.start_messages(Messages {
            fd,
            at,
            count,
            flags: flags & !MSG_WAITFORONE,
            done: 0,
            stream: false,
            receive: Some(Receive {
                for_one: flags & MSG_WAITFORONE != 0,
                limit,
            }),
        })
    }

    fn start_messages(&mut self, mut messages: Messages) -> Result<SyscallResult, SysError> {
        messages.count = (messages.count & 0xffff_ffff).min(MESSAGES_MAX);
        let file = self.socket_file(messages.fd)?;
        messages.stream =
            messages.receive.is_none() && AnySocket::of(&file).kind() == SocketType::Stream;
        if messages.count == 0 {
            return Ok(SyscallResult::Return(0));
        }
        let first = self.next_message(messages);
        self.go_on_with_messages(messages, first)
    }

    /// Sends or receives the message after those done.
    fn next_message(&mut self, messages: Messages) -> Result<SyscallResult, SysError> {
        let Messages { fd, flags, .. } = messages;
        let at = messages.at + messages.done * MMSGHDR_SIZE;
        if messages.receive.is_some() {
            self.sys_recvmsg(fd, at, flags)
        } else {
            self.sys_sendmsg(fd, at, flags)
        }
    }

    /// Goes on after a message that gave `result`. An error ends the call,
    /// which then says how many messages were done, if any were.
    fn go_on_with_messages(
        &mut self,
        mut messages: Messages,
        mut result: Result<SyscallResult, SysError>,
    ) -> Result<SyscallResult, SysError> {
        loop {
            let size = match result {
                Ok(SyscallResult::Block(block)) => {
                    let block =
                        block.then(move |p, result| p.go_on_with_messages(messages, result));
                    return Ok(SyscallResult::Block(block));
                }
                // A size, and not an error's number.
                Ok(SyscallResult::Return(size)) if size <= u64::from(u32::MAX) => size,
                Ok(SyscallResult::Return(_)) | Err(_) if messages.done > 0 => break,
                other => return other,
            };
            let at = messages.at + messages.done * MMSGHDR_SIZE;
            let len = &size.to_le_bytes()[..4];
            let written = self.mm.write_user(at + MSG_LEN_OFFSET, len);
            if written.is_err() && messages.done > 0 {
                break;
            }
            written?;
            messages.done += 1;
            if messages.done == messages.count {
                break;
            }
            if let Some(receive) = messages.receive {
                if receive.for_one {
                    messages.flags |= u64::from(MSG_DONTWAIT);
                }
                if receive.limit.is_some_and(|(_, end)| Instant::now() >= end) {
                    break;
                }
            }
            // One sent in part is the last. Only a stream sends so.
            if messages.stream && self.message_size(at)? > size {
                break;
            }
            result = self.next_message(messages);
        }
        if let Some((at, end)) = messages.receive.and_then(|receive| receive.limit) {
            let left = end.saturating_duration_since(Instant::now());
            self.write_timespec(at, left)?;
        }
        Ok(SyscallResult::Return(messages.done))
    }
}
