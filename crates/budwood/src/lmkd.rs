//! Android's low-memory daemon, answered by budwood.
//!
//! On a device, system_server tells `lmkd` at `/dev/socket/lmkd` how
//! important each app is, and `lmkd` watches the kernel's memory pressure
//! and kills the least important when memory runs short. macOS manages a
//! Mac's memory, and there is no guest kernel to report pressure, without
//! which the image's own `lmkd` exits. So budwood takes what it is told,
//! never kills, and says so when asked.
//!
//! Each message is big-endian 32-bit words: a command, then its arguments,
//! as `lmkd.h` lays them out. Only a few have an answer, which starts with
//! the command again.

use lx::fs::{SocketType, StreamConnection, StreamService, Ucred};

/// Where system_server connects.
pub const SOCKET_PATH: &[u8] = b"/dev/socket/lmkd";

/// `LMK_GETKILLCNT`: how many processes were killed, of a range of
/// importances.
const GET_KILL_COUNT: u32 = 4;
/// `LMK_UPDATE_PROPS`: read the settings again.
const UPDATE_PROPERTIES: u32 = 7;
/// `LMK_BOOT_COMPLETED`: do what waits for the boot to end.
const BOOT_COMPLETED: u32 = 10;

/// The service at [`SOCKET_PATH`].
#[derive(Debug, Clone, Copy)]
pub struct Lmkd;

impl StreamService for Lmkd {
    fn kind(&self) -> SocketType {
        SocketType::SeqPacket
    }

    fn connect(&self, _client: Ucred) -> Box<dyn StreamConnection> {
        Box::new(Self)
    }
}

impl StreamConnection for Lmkd {
    fn receive(&mut self, data: &[u8]) -> Vec<u8> {
        let Some(command) = data.first_chunk().map(|word| u32::from_be_bytes(*word)) else {
            return Vec::new();
        };
        let arguments = data.len() / 4 - 1;
        match (command, arguments) {
            // None killed; done; done.
            (GET_KILL_COUNT, 2) | (UPDATE_PROPERTIES | BOOT_COMPLETED, 0) => {
                [command, 0].map(u32::to_be_bytes).concat()
            }
            _ => Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ask(words: &[u32]) -> Vec<u8> {
        let message: Vec<u8> = words.iter().flat_map(|word| word.to_be_bytes()).collect();
        Lmkd.connect(Ucred::default()).receive(&message)
    }

    #[test]
    fn questions_get_answers_and_the_rest_silence() {
        assert_eq!(Lmkd.kind(), SocketType::SeqPacket);
        assert_eq!(ask(&[4, 0, 1000]), [0, 0, 0, 4, 0, 0, 0, 0]);
        assert_eq!(ask(&[7]), [0, 0, 0, 7, 0, 0, 0, 0]);
        assert_eq!(ask(&[10]), [0, 0, 0, 10, 0, 0, 0, 0]);
        // Of the wrong length.
        assert_eq!(ask(&[4]), []);
        assert_eq!(ask(&[7, 1]), []);
        // LMK_PROCPRIO, LMK_PROCPURGE and LMK_SUBSCRIBE.
        assert_eq!(ask(&[1, 1234, 10001, 0, 0]), []);
        assert_eq!(ask(&[3]), []);
        assert_eq!(ask(&[5, 0]), []);
        assert_eq!(Lmkd.connect(Ucred::default()).receive(&[0, 0]), []);
    }
}
