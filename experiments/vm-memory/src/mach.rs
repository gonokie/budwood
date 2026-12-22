//! The Mach calls the copy-on-write hand-off needs: memory entries, ports
//! children inherit, a message carrying a port, and objects whose memory is
//! counted as this task's.

use std::io;
use std::ptr::NonNull;
use std::time::Duration;

use crate::memory::Mapping;

/// A Mach port name in this task.
pub(crate) type Port = u32;

type KernReturn = i32;

const KERN_SUCCESS: KernReturn = 0;
const MACH_PORT_RIGHT_RECEIVE: u32 = 1;
const MACH_MSG_TYPE_MOVE_SEND: u8 = 17;
const MACH_MSG_TYPE_COPY_SEND: u32 = 19;
const MACH_MSG_TYPE_MAKE_SEND: u32 = 20;
const MACH_MSGH_BITS_COMPLEX: u32 = 0x8000_0000;
const MACH_MSG_PORT_DESCRIPTOR: u8 = 0;
const MACH_SEND_MSG: i32 = 1;
const MACH_RCV_MSG: i32 = 2;
const MACH_RCV_TIMEOUT: i32 = 0x100;
const VM_PROT_READ_WRITE: i32 = 0b011;
const MAP_MEM_VM_COPY: i32 = 0x20_0000;
const MAP_MEM_NAMED_CREATE: i32 = 0x2_0000;
const MAP_MEM_LEDGER_TAGGED: i32 = 0x2000;
const VM_LEDGER_TAG_GRAPHICS: i32 = 4;
const TASK_VM_INFO: u32 = 22;
/// The size of `task_vm_info`, in words, and where it has
/// `ledger_tag_graphics_footprint`, which the compressed part follows.
const TASK_VM_INFO_COUNT: usize = 93;
const GRAPHICS_FOOTPRINT: usize = 272 / 4;
const VM_FLAGS_ANYWHERE: i32 = 1;
const VM_INHERIT_NONE: u32 = 2;

#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
struct Header {
    bits: u32,
    size: u32,
    remote_port: Port,
    local_port: Port,
    voucher_port: Port,
    id: i32,
}

/// A message carrying one port right.
#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
struct PortMessage {
    header: Header,
    descriptor_count: u32,
    name: Port,
    pad1: u32,
    pad2: u16,
    disposition: u8,
    kind: u8,
}

/// Room for a received [`PortMessage`] and the trailer the kernel adds.
#[repr(C)]
#[derive(Debug, Default)]
struct Received {
    message: PortMessage,
    trailer: [u64; 8],
}

unsafe extern "C" {
    static mach_task_self_: Port;
    fn mach_port_allocate(task: Port, right: u32, name: *mut Port) -> KernReturn;
    fn mach_port_insert_right(task: Port, name: Port, right: Port, kind: u32) -> KernReturn;
    fn mach_port_deallocate(task: Port, name: Port) -> KernReturn;
    fn mach_ports_register(task: Port, ports: *const Port, count: u32) -> KernReturn;
    fn mach_ports_lookup(task: Port, ports: *mut *mut Port, count: *mut u32) -> KernReturn;
    fn mach_make_memory_entry_64(
        task: Port,
        size: *mut u64,
        offset: u64,
        permission: i32,
        entry: *mut Port,
        parent: Port,
    ) -> KernReturn;
    fn mach_memory_entry_ownership(entry: Port, owner: Port, tag: i32, flags: i32) -> KernReturn;
    fn task_info(task: Port, flavor: u32, info: *mut u32, count: *mut u32) -> KernReturn;
    fn mach_vm_map(
        task: Port,
        address: *mut u64,
        size: u64,
        mask: u64,
        flags: i32,
        object: Port,
        offset: u64,
        copy: i32,
        current: i32,
        max: i32,
        inheritance: u32,
    ) -> KernReturn;
    fn mach_vm_deallocate(task: Port, address: u64, size: u64) -> KernReturn;
    fn mach_msg(
        message: *mut Header,
        option: i32,
        send_size: u32,
        receive_size: u32,
        receive_name: Port,
        timeout: u32,
        notify: Port,
    ) -> KernReturn;
}

fn task() -> Port {
    // SAFETY: the kernel sets the task's own port before `main`; it is
    // never written after.
    unsafe { mach_task_self_ }
}

fn check(call: &str, code: KernReturn) -> io::Result<()> {
    if code == KERN_SUCCESS {
        Ok(())
    } else {
        Err(io::Error::other(format!("{call}: kern_return_t {code:#x}")))
    }
}

fn size_u32<T>() -> u32 {
    u32::try_from(size_of::<T>()).unwrap_or(u32::MAX)
}

/// A port this task receives on, with a send right to it.
pub(crate) fn new_port() -> io::Result<Port> {
    let mut name = 0;
    // SAFETY: `name` is a valid out-pointer.
    let code = unsafe { mach_port_allocate(task(), MACH_PORT_RIGHT_RECEIVE, &raw mut name) };
    check("mach_port_allocate", code)?;
    // SAFETY: `name` is a receive right this task holds.
    let code = unsafe { mach_port_insert_right(task(), name, name, MACH_MSG_TYPE_MAKE_SEND) };
    check("mach_port_insert_right", code)?;
    Ok(name)
}

/// Drops this task's send right `port`.
pub(crate) fn release(port: Port) {
    // SAFETY: drops one reference to a right this task holds; a wrong
    // name only fails.
    unsafe { mach_port_deallocate(task(), port) };
}

/// Makes the processes this task starts from now on inherit send rights
/// to `ports` (at most 3), which they find with [`inherited`].
pub(crate) fn pass_to_children(ports: &[Port]) -> io::Result<()> {
    let count = u32::try_from(ports.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
    // SAFETY: `ports` is a valid array of `count` names.
    check("mach_ports_register", unsafe {
        mach_ports_register(task(), ports.as_ptr(), count)
    })
}

/// The port the parent passed at `index` with [`pass_to_children`].
pub(crate) fn inherited(index: usize) -> io::Result<Port> {
    let mut ports = core::ptr::null_mut();
    let mut count = 0;
    // SAFETY: both are valid out-pointers.
    let code = unsafe { mach_ports_lookup(task(), &raw mut ports, &raw mut count) };
    check("mach_ports_lookup", code)?;
    let port = if index < count as usize {
        // SAFETY: the kernel returned an array of `count` names, so slot
        // `index` is in it.
        let slot = unsafe { ports.add(index) };
        // SAFETY: as above.
        unsafe { *slot }
    } else {
        0
    };
    let bytes = u64::from(count) * size_of::<Port>() as u64;
    // SAFETY: frees the array the kernel allocated for the result.
    unsafe { mach_vm_deallocate(task(), ports as u64, bytes) };
    if port == 0 {
        return Err(io::Error::other(format!("no inherited port {index}")));
    }
    Ok(port)
}

/// A copy-on-write snapshot of `memory`, as a memory entry: later writes
/// to `memory` do not reach it, nor its writes `memory`.
pub(crate) fn snapshot(memory: &Mapping) -> io::Result<Port> {
    let mut size = memory.len() as u64;
    let mut entry = 0;
    // SAFETY: the range is this task's live mapping, and the out-pointers
    // are valid.
    let code = unsafe {
        mach_make_memory_entry_64(
            task(),
            &raw mut size,
            memory.start().as_ptr() as u64,
            VM_PROT_READ_WRITE | MAP_MEM_VM_COPY,
            &raw mut entry,
            0,
        )
    };
    check("mach_make_memory_entry_64", code)?;
    Ok(entry)
}

/// A new memory object of `len` bytes, as a memory entry, which this task
/// owns: its pages count in [`owned_bytes`] as long as the object lives,
/// even while only other tasks map it.
pub(crate) fn owned_object(len: usize) -> io::Result<Port> {
    let mut size = len as u64;
    let mut entry = 0;
    // SAFETY: makes a new object; the out-pointers are valid.
    let code = unsafe {
        mach_make_memory_entry_64(
            task(),
            &raw mut size,
            0,
            VM_PROT_READ_WRITE | MAP_MEM_NAMED_CREATE | MAP_MEM_LEDGER_TAGGED,
            &raw mut entry,
            0,
        )
    };
    check("mach_make_memory_entry_64", code)?;
    // Counted apart from this task's own memory, under a tag it has no
    // other use for.
    // SAFETY: `entry` is a memory entry this task holds.
    let code = unsafe { mach_memory_entry_ownership(entry, task(), VM_LEDGER_TAG_GRAPHICS, 0) };
    check("mach_memory_entry_ownership", code)?;
    Ok(entry)
}

/// Maps the memory entry `entry` of `len` bytes into this task.
pub(crate) fn map_entry(entry: Port, len: usize) -> io::Result<Mapping> {
    let mut address = 0;
    // SAFETY: maps anywhere, replacing nothing; the out-pointer is valid.
    let code = unsafe {
        mach_vm_map(
            task(),
            &raw mut address,
            len as u64,
            0,
            VM_FLAGS_ANYWHERE,
            entry,
            0,
            0,
            VM_PROT_READ_WRITE,
            VM_PROT_READ_WRITE,
            VM_INHERIT_NONE,
        )
    };
    check("mach_vm_map", code)?;
    let start = NonNull::new(address as *mut u8).ok_or(io::ErrorKind::InvalidData)?;
    // SAFETY: the kernel just mapped `len` bytes at `start` for this call.
    Ok(unsafe { Mapping::from_raw(start, len) })
}

/// Sends `right`, a send right this task holds, to `destination`, giving
/// it away.
pub(crate) fn send_port(destination: Port, right: Port) -> io::Result<()> {
    let mut message = PortMessage {
        header: Header {
            bits: MACH_MSGH_BITS_COMPLEX | MACH_MSG_TYPE_COPY_SEND,
            size: size_u32::<PortMessage>(),
            remote_port: destination,
            ..Header::default()
        },
        descriptor_count: 1,
        name: right,
        disposition: MACH_MSG_TYPE_MOVE_SEND,
        kind: MACH_MSG_PORT_DESCRIPTOR,
        ..PortMessage::default()
    };
    // SAFETY: the message is valid and `size` bytes long.
    let code = unsafe {
        mach_msg(
            &raw mut message.header,
            MACH_SEND_MSG,
            message.header.size,
            0,
            0,
            0,
            0,
        )
    };
    check("mach_msg (send)", code)
}

/// Receives a port right sent to `port` with [`send_port`].
pub(crate) fn receive_port(port: Port, timeout: Duration) -> io::Result<Port> {
    let mut received = Received::default();
    let millis = u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX);
    // SAFETY: the buffer is valid and as large as it says.
    let code = unsafe {
        mach_msg(
            &raw mut received.message.header,
            MACH_RCV_MSG | MACH_RCV_TIMEOUT,
            0,
            size_u32::<Received>(),
            port,
            millis,
            0,
        )
    };
    check("mach_msg (receive)", code)?;
    let message = received.message;
    if message.header.bits & MACH_MSGH_BITS_COMPLEX == 0 || message.descriptor_count != 1 {
        return Err(io::Error::other("the message carries no port"));
    }
    Ok(message.name)
}

/// The memory of the objects this task owns ([`owned_object`]), in bytes,
/// whoever maps them. No other task's memory is in it.
pub(crate) fn owned_bytes() -> io::Result<u64> {
    let mut info = [0u32; TASK_VM_INFO_COUNT];
    let mut count = u32::try_from(info.len()).unwrap_or(0);
    // SAFETY: `info` is a valid out-buffer of `count` words.
    let code = unsafe { task_info(task(), TASK_VM_INFO, info.as_mut_ptr(), &raw mut count) };
    check("task_info", code)?;
    let long = |at: usize| u64::from(info[at]) | u64::from(info[at + 1]) << 32;
    // In memory, and compressed.
    Ok(long(GRAPHICS_FOOTPRINT) + long(GRAPHICS_FOOTPRINT + 2))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;

    use super::*;

    #[test]
    fn message_layout() {
        // `mach_msg_header_t`, then the body and one port descriptor.
        assert_eq!(size_of::<Header>(), 24);
        assert_eq!(size_of::<PortMessage>(), 40);
    }

    #[test]
    fn a_port_crosses_a_message() {
        let inbox = new_port().unwrap();
        let other = new_port().unwrap();
        // A second send right to give away.
        // SAFETY: `other` is a receive right this task holds.
        let code = unsafe { mach_port_insert_right(task(), other, other, MACH_MSG_TYPE_MAKE_SEND) };
        check("insert", code).unwrap();
        send_port(inbox, other).unwrap();
        // Within one task the right comes back under the same name.
        assert_eq!(receive_port(inbox, Duration::from_secs(1)).unwrap(), other);
        let err = receive_port(inbox, Duration::from_millis(1)).unwrap_err();
        assert!(err.to_string().contains("receive"), "{err}");
    }

    #[test]
    fn a_snapshot_keeps_its_contents() {
        let memory = Mapping::anonymous(0x8000).unwrap();
        memory.write(0, &[0xaa; 0x8000]);
        let entry = snapshot(&memory).unwrap();
        memory.write(0, &[0x11; 0x8000]);
        let copy = map_entry(entry, 0x8000).unwrap();
        assert_eq!(
            copy.word(0x7ff8).load(Ordering::Relaxed),
            u64::from_ne_bytes([0xaa; 8])
        );
        copy.write(0, &[0x55; 8]);
        assert_eq!(
            memory.word(0).load(Ordering::Relaxed),
            u64::from_ne_bytes([0x11; 8])
        );
        release(entry);
    }

    #[test]
    fn owned_memory_is_counted_while_it_is_mapped() {
        let size = 16 << 20;
        let entry = owned_object(size).unwrap();
        let memory = map_entry(entry, size).unwrap();
        release(entry);
        assert_eq!(owned_bytes().unwrap(), 0, "nothing touched");
        memory.write(0, &vec![1; size / 2]);
        // Memory it does not own is not in it.
        let _other = vec![1; size];
        assert_eq!(owned_bytes().unwrap(), size as u64 / 2);
        drop(memory);
        assert_eq!(owned_bytes().unwrap(), 0);
    }
}
