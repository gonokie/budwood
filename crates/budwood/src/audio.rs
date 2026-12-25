//! Android's audio services, answered by budwood where audioserver does not
//! run.
//!
//! On a device audioserver is AudioFlinger, which mixes and plays sound
//! through the vendor's audio HAL, and the audio policy service, which
//! picks the device each sound goes to. libaudioclient waits for both, a
//! second at a time, and system_server's AudioService asks them about
//! volumes, devices and the microphone as it starts.
//!
//! With all of Android, audioserver itself runs, on budwood's HAL
//! ([`crate::audio_hal`]). For a program run alone, and an image with no
//! audioserver, budwood answers both as an audioserver with no devices
//! would:
//!
//! - Settings, such as a stream's volume, a forced use or the master
//!   balance, are accepted: with no device, nothing they change is heard.
//! - Questions with an answer get it: no device plays any sound, nothing is
//!   capturing, the microphone is not muted and call screening is not
//!   supported.
//! - Anything else, which needs a device or the policy's engine, such as
//!   opening a track or a volume's range, is refused.
//!
//! Codes are the order of each interface's methods, as the image's own
//! `audioflinger-aidl-cpp.so` and `audiopolicy-aidl-cpp.so` send them.

use std::sync::Arc;

use lx::binder::Sender;
use lx::binder::host::HostService;
use lx::binder::parcel::Parcel;

/// The service that is both, as init names it.
pub const SERVER: &str = "audioserver";

/// AudioFlinger's name in servicemanager.
pub const FLINGER: &str = "media.audio_flinger";
/// The audio policy service's.
pub const POLICY: &str = "media.audio_policy";

const REFUSAL: &str = "budwood's Mac has no audio devices";

/// `IAudioFlingerService`'s calls.
mod flinger {
    pub(super) const DESCRIPTOR: &str = "android.media.IAudioFlingerService";
    pub(super) const SET_MASTER_VOLUME: u32 = 7;
    pub(super) const SET_MASTER_MUTE: u32 = 8;
    pub(super) const SET_MASTER_BALANCE: u32 = 11;
    pub(super) const SET_MODE: u32 = 16;
    pub(super) const SET_MIC_MUTE: u32 = 17;
    pub(super) const GET_MIC_MUTE: u32 = 18;
    pub(super) const SET_RECORD_SILENCED: u32 = 19;
    pub(super) const SET_PARAMETERS: u32 = 20;
    pub(super) const REGISTER_CLIENT: u32 = 22;
    pub(super) const SET_VOICE_VOLUME: u32 = 31;
    pub(super) const SET_LOW_RAM_DEVICE: u32 = 46;
}

/// `IAudioPolicyService`'s calls.
mod policy {
    pub(super) const DESCRIPTOR: &str = "android.media.IAudioPolicyService";
    pub(super) const SET_PHONE_STATE: u32 = 5;
    pub(super) const SET_FORCE_USE: u32 = 6;
    pub(super) const SET_DEVICE_ABSOLUTE_VOLUME_ENABLED: u32 = 17;
    pub(super) const INIT_STREAM_VOLUME: u32 = 18;
    pub(super) const SET_STREAM_VOLUME_INDEX: u32 = 19;
    pub(super) const SET_VOLUME_INDEX_FOR_ATTRIBUTES: u32 = 21;
    pub(super) const GET_DEVICES_FOR_ATTRIBUTES: u32 = 26;
    pub(super) const REGISTER_CLIENT: u32 = 51;
    pub(super) const SET_AUDIO_PORT_CALLBACKS_ENABLED: u32 = 52;
    pub(super) const SET_AUDIO_VOLUME_GROUP_CALLBACKS_ENABLED: u32 = 53;
    pub(super) const SET_MASTER_MONO: u32 = 66;
    pub(super) const SET_ACTIVE_ASSISTANT_SERVICES_UIDS: u32 = 74;
    pub(super) const SET_RTT_ENABLED: u32 = 84;
    pub(super) const IS_CALL_SCREEN_MODE_SUPPORTED: u32 = 85;
    pub(super) const REGISTER_SOUND_TRIGGER_CAPTURE_STATE_LISTENER: u32 = 95;
    pub(super) const SET_ENABLE_HARDENING: u32 = 107;
}

/// What a call to a service with no devices is.
enum Answer {
    /// A setting, accepted.
    Accepted,
    /// A question answered no, or with no devices: false, or an empty
    /// array.
    None,
    /// Refused: it needs a device or the policy's engine.
    Refused,
}

impl Answer {
    fn reply(self) -> Result<Parcel, i32> {
        match self {
            Self::Accepted => Parcel::ok(|_| {}),
            Self::None => Parcel::ok(|r| {
                r.i32(0);
            }),
            Self::Refused => Parcel::unsupported(REFUSAL),
        }
    }
}

/// `IAudioFlingerService`, with nothing to play through.
#[derive(Debug, Default)]
pub struct AudioFlinger;

impl HostService for AudioFlinger {
    fn descriptor(&self) -> &str {
        flinger::DESCRIPTOR
    }

    fn call(&self, code: u32, _data: &[u8], _sender: Sender) -> Result<Parcel, i32> {
        use flinger::*;
        match code {
            SET_MASTER_VOLUME | SET_MASTER_MUTE | SET_MASTER_BALANCE | SET_MODE | SET_MIC_MUTE
            | SET_RECORD_SILENCED | SET_PARAMETERS | REGISTER_CLIENT | SET_VOICE_VOLUME
            | SET_LOW_RAM_DEVICE => Answer::Accepted,
            // Nothing mutes a microphone there is not.
            GET_MIC_MUTE => Answer::None,
            _ => Answer::Refused,
        }
        .reply()
    }
}

/// `IAudioPolicyService`, with no device to route to.
#[derive(Debug, Default)]
pub struct AudioPolicy;

impl HostService for AudioPolicy {
    fn descriptor(&self) -> &str {
        policy::DESCRIPTOR
    }

    fn call(&self, code: u32, _data: &[u8], _sender: Sender) -> Result<Parcel, i32> {
        use policy::*;
        match code {
            SET_PHONE_STATE
            | SET_FORCE_USE
            | SET_DEVICE_ABSOLUTE_VOLUME_ENABLED
            | INIT_STREAM_VOLUME
            | SET_STREAM_VOLUME_INDEX
            | SET_VOLUME_INDEX_FOR_ATTRIBUTES
            | REGISTER_CLIENT
            | SET_AUDIO_PORT_CALLBACKS_ENABLED
            | SET_AUDIO_VOLUME_GROUP_CALLBACKS_ENABLED
            | SET_MASTER_MONO
            | SET_ACTIVE_ASSISTANT_SERVICES_UIDS
            | SET_RTT_ENABLED
            | SET_ENABLE_HARDENING => Answer::Accepted,
            // The capture listener is kept by no one: nothing will
            // capture. A refusal would say the service died, and the
            // caller would ask again at once.
            GET_DEVICES_FOR_ATTRIBUTES
            | IS_CALL_SCREEN_MODE_SUPPORTED
            | REGISTER_SOUND_TRIGGER_CAPTURE_STATE_LISTENER => Answer::None,
            _ => Answer::Refused,
        }
        .reply()
    }
}

/// Both, by their names in servicemanager.
pub fn services() -> Vec<(String, Arc<dyn HostService>)> {
    vec![
        (FLINGER.to_owned(), Arc::new(AudioFlinger)),
        (POLICY.to_owned(), Arc::new(AudioPolicy)),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{reply, words};

    /// No exception, and nothing else.
    fn accepted() -> Result<Vec<u8>, i32> {
        Ok(words(&[0]))
    }

    /// No exception, then false, or an empty array.
    fn none() -> Result<Vec<u8>, i32> {
        Ok(words(&[0, 0]))
    }

    fn flinger(code: u32) -> Result<Vec<u8>, i32> {
        reply(&AudioFlinger, code)
    }

    fn policy(code: u32) -> Result<Vec<u8>, i32> {
        reply(&AudioPolicy, code)
    }

    /// Whether `reply` is an `UnsupportedOperationException`.
    fn refused(reply: &Result<Vec<u8>, i32>) -> bool {
        reply
            .as_ref()
            .is_ok_and(|data| data.starts_with(&words(&[-7])))
    }

    #[test]
    fn audioflinger_accepts_settings_and_has_no_muted_microphone() {
        for code in [
            flinger::SET_MASTER_VOLUME,
            flinger::SET_MASTER_MUTE,
            flinger::SET_MASTER_BALANCE,
            flinger::SET_MODE,
            flinger::SET_MIC_MUTE,
            flinger::SET_RECORD_SILENCED,
            flinger::SET_PARAMETERS,
            flinger::REGISTER_CLIENT,
            flinger::SET_VOICE_VOLUME,
            flinger::SET_LOW_RAM_DEVICE,
        ] {
            assert_eq!(flinger(code), accepted(), "{code}");
        }
        assert_eq!(flinger(flinger::GET_MIC_MUTE), none());
    }

    #[test]
    fn audioflinger_refuses_what_needs_a_device() {
        // createTrack, createRecord, sampleRate and the rest past the last.
        for code in [1, 2, 3, 70, 75, 76] {
            assert!(refused(&flinger(code)), "{code}");
        }
    }

    #[test]
    fn the_policy_accepts_settings() {
        for code in [
            policy::SET_PHONE_STATE,
            policy::SET_FORCE_USE,
            policy::SET_DEVICE_ABSOLUTE_VOLUME_ENABLED,
            policy::INIT_STREAM_VOLUME,
            policy::SET_STREAM_VOLUME_INDEX,
            policy::SET_VOLUME_INDEX_FOR_ATTRIBUTES,
            policy::REGISTER_CLIENT,
            policy::SET_AUDIO_PORT_CALLBACKS_ENABLED,
            policy::SET_AUDIO_VOLUME_GROUP_CALLBACKS_ENABLED,
            policy::SET_MASTER_MONO,
            policy::SET_ACTIVE_ASSISTANT_SERVICES_UIDS,
            policy::SET_RTT_ENABLED,
            policy::SET_ENABLE_HARDENING,
        ] {
            assert_eq!(policy(code), accepted(), "{code}");
        }
    }

    #[test]
    fn the_policy_routes_to_no_device_and_nothing_captures() {
        for code in [
            policy::GET_DEVICES_FOR_ATTRIBUTES,
            policy::IS_CALL_SCREEN_MODE_SUPPORTED,
            policy::REGISTER_SOUND_TRIGGER_CAPTURE_STATE_LISTENER,
        ] {
            assert_eq!(policy(code), none(), "{code}");
        }
    }

    #[test]
    fn the_policy_refuses_what_needs_its_engine() {
        // getOutput, getMaxVolumeIndexForAttributes, listAudioProductStrategies.
        for code in [8, 23, 80] {
            assert!(refused(&policy(code)), "{code}");
        }
    }

    #[test]
    fn both_are_named_as_audioserver_names_them() {
        let services = services();
        let names: Vec<(&str, &str)> = services
            .iter()
            .map(|(name, s)| (name.as_str(), s.descriptor()))
            .collect();
        assert_eq!(
            names,
            [
                (FLINGER, "android.media.IAudioFlingerService"),
                (POLICY, "android.media.IAudioPolicyService"),
            ]
        );
    }
}
