//! Mach ports, which pictures are sent through to another process.
//!
//! An `IOSurface` is memory that processes can share: one gives another a
//! right to it, in a message to a port of the other's. The other's port has a
//! name that macOS knows while it is there.

use std::ffi::{CString, c_char};

/// `mach_port_t` and `kern_return_t`.
type Port = u32;
type Status = i32;

unsafe extern "C" {
    static bootstrap_port: Port;
    static mach_task_self_: Port;
    fn bootstrap_check_in(bootstrap: Port, name: *const c_char, port: *mut Port) -> Status;
    fn bootstrap_look_up(bootstrap: Port, name: *const c_char, port: *mut Port) -> Status;
    fn mach_port_deallocate(task: Port, port: Port) -> Status;
    fn mach_port_set_attributes(
        task: Port,
        port: Port,
        flavor: i32,
        info: *const u32,
        count: u32,
    ) -> Status;
    fn mach_port_mod_refs(task: Port, port: Port, right: u32, by: i32) -> Status;
    fn mach_msg(
        message: *mut u32,
        option: i32,
        send_size: u32,
        receive_size: u32,
        receive_at: Port,
        timeout: u32,
        notify: Port,
    ) -> Status;
    fn mach_msg_destroy(message: *mut u32);
}

/// `MACH_PORT_RIGHT_RECEIVE`.
const RECEIVES: u32 = 1;
/// `MACH_PORT_LIMITS_INFO`, which is one word: how many messages may wait at a
/// port.
const LIMITS: i32 = 1;
/// How many pictures may: those of a window that is given one size after
/// another, for an app that is busy. macOS has it be 5, fewer than one display
/// may have, and who sends more waits.
const WAITING: u32 = 64;
/// `MACH_SEND_MSG`, `MACH_RCV_MSG`, and `MACH_SEND_TIMEOUT` and
/// `MACH_RCV_TIMEOUT`.
const SEND: i32 = 1;
const RECEIVE: i32 = 2;
const SEND_TIMEOUT: i32 = 0x10;
const RECEIVE_TIMEOUT: i32 = 0x100;
/// How long either may take, in milliseconds: the other is there, and only
/// has to come to it.
const PATIENCE: u32 = 5000;

/// A message with one right, in words: a header of six (its bits, its size,
/// the ports to send to and to answer to, a voucher and an ID), how many
/// rights there are, and the right's port, padding, and what it is.
const WORDS: usize = 10;
const SIZE: u32 = 40;
/// Where in it these are, in words.
const BITS: usize = 0;
const LENGTH: usize = 1;
const TO: usize = 2;
const ID: usize = 5;
const RIGHTS: usize = 6;
const RIGHT: usize = 7;
const KIND: usize = 9;
/// `MACH_MSGH_BITS_COMPLEX`: it has rights in it.
const COMPLEX: u32 = 1 << 31;
/// `MACH_MSG_TYPE_MOVE_SEND` and `MACH_MSG_TYPE_COPY_SEND`.
const MOVE: u32 = 17;
const COPY: u32 = 19;
/// This message's ID: "pict".
const PICTURE: u32 = u32::from_be_bytes(*b"pict");
/// What macOS may add as it is received.
const TRAILER: usize = 17;

/// A right to send to a port, or to what one stands for.
#[derive(Debug)]
pub(crate) struct Right(Port);

impl Right {
    /// Takes the right that `port` is. None if it is none.
    pub(crate) fn from_port(port: Port) -> Option<Self> {
        (port != 0 && port != Port::MAX).then_some(Self(port))
    }

    pub(crate) fn port(&self) -> Port {
        self.0
    }

    /// One to the port with `name`.
    pub(crate) fn named(name: &str) -> Option<Self> {
        let name = CString::new(name).ok()?;
        let mut port = 0;
        // SAFETY: set as the process starts.
        let bootstrap = unsafe { bootstrap_port };
        // SAFETY: a C string, and a place for a port.
        let status = unsafe { bootstrap_look_up(bootstrap, name.as_ptr(), &raw mut port) };
        (status == 0).then(|| Self::from_port(port)).flatten()
    }

    /// Sends `right` there. Whether that worked.
    pub(crate) fn send(&self, right: Self) -> bool {
        let mut message = [0; WORDS];
        message[BITS] = COMPLEX | COPY;
        message[LENGTH] = SIZE;
        message[TO] = self.0;
        message[ID] = PICTURE;
        message[RIGHTS] = 1;
        message[RIGHT] = right.0;
        // The last byte is `MACH_MSG_PORT_DESCRIPTOR`, 0.
        message[KIND] = MOVE << 16;
        // The message has it now.
        std::mem::forget(right);
        let option = SEND | SEND_TIMEOUT;
        let at = message.as_mut_ptr();
        // SAFETY: `message` is one of `SIZE` bytes, with rights this process
        // has.
        let status = unsafe { mach_msg(at, option, SIZE, 0, 0, PATIENCE, 0) };
        if status != 0 {
            // SAFETY: it was not sent, and so the right is here still.
            unsafe { mach_msg_destroy(at) };
        }
        status == 0
    }
}

impl Drop for Right {
    fn drop(&mut self) {
        // SAFETY: this process's own task, and a right that this has.
        unsafe { mach_port_deallocate(mach_task_self_, self.0) };
    }
}

/// A port that others find by its name.
#[derive(Debug)]
pub(crate) struct Named(Port);

impl Named {
    /// Makes one. None if macOS does not let it be.
    pub(crate) fn new(name: &str) -> Option<Self> {
        let name = CString::new(name).ok()?;
        let mut port = 0;
        // SAFETY: set as the process starts.
        let bootstrap = unsafe { bootstrap_port };
        // SAFETY: a C string, and a place for a port.
        let status = unsafe { bootstrap_check_in(bootstrap, name.as_ptr(), &raw mut port) };
        let named = (status == 0).then_some(Self(port))?;
        let limit = WAITING;
        // It does with fewer, if it has to.
        // SAFETY: this process's own task, a right that this has, and as many
        // words as are said.
        unsafe { mach_port_set_attributes(mach_task_self_, port, LIMITS, &raw const limit, 1) };
        Some(named)
    }

    /// The next right sent to it, waiting a while for one.
    pub(crate) fn receive(&self) -> Option<Right> {
        let mut message = [0; WORDS + TRAILER];
        let room = u32::try_from(size_of_val(&message)).expect("a few words");
        let option = RECEIVE | RECEIVE_TIMEOUT;
        let at = message.as_mut_ptr();
        // SAFETY: `message` has room for what is said to be received.
        let status = unsafe { mach_msg(at, option, 0, room, self.0, PATIENCE, 0) };
        if status != 0 {
            return None;
        }
        let is_one = message[BITS] & COMPLEX != 0
            && message[LENGTH] == SIZE
            && message[ID] == PICTURE
            && message[RIGHTS] == 1
            // Of a port, as a right to send.
            && message[KIND] >> 16 == MOVE;
        if !is_one {
            // SAFETY: as it was received.
            unsafe { mach_msg_destroy(at) };
            return None;
        }
        Right::from_port(message[RIGHT])
    }
}

impl Drop for Named {
    fn drop(&mut self) {
        // SAFETY: this process's own task, and a right that this has.
        unsafe { mach_port_mod_refs(mach_task_self_, self.0, RECEIVES, -1) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_right_is_sent_to_a_port_by_its_name() {
        let name = |what| {
            format!(
                "io.github.gonokie.budwood.test.{}.{what}",
                std::process::id()
            )
        };
        assert!(Right::named(&name("none")).is_none());
        let (first, second) = (name("first"), name("second"));
        let port = Named::new(&first).expect("a port");
        assert!(Named::new(&first).is_none(), "there is one");
        let _other = Named::new(&second).expect("another");
        let right = Right::named(&second).expect("a right to it");
        let sent = right.port();
        assert!(Right::named(&first).expect("a right").send(right));
        // The same process has the same name for it.
        assert_eq!(port.receive().expect("sent").port(), sent);
        // As many as may wait do, and nobody waits to send them.
        let to = Right::named(&first).expect("a right");
        let start = std::time::Instant::now();
        for _ in 0..WAITING {
            assert!(to.send(Right::named(&second).expect("a right to it")));
        }
        assert!(start.elapsed().as_secs() < 5, "none waited");
        for _ in 0..WAITING {
            assert_eq!(port.receive().expect("sent").port(), sent);
        }
        drop(port);
        assert!(Right::named(&first).is_none(), "it is gone");
    }
}
