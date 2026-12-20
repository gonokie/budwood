//! Android's health HAL, answered by budwood, for a Mac on AC power.
//!
//! On a device a vendor daemon answers `android.hardware.health.IHealth`,
//! reading the charger and battery from `/sys/class/power_supply`, and
//! calls back the framework's `IHealthInfoCallback`s as they change.
//! BatteryService waits for the first of those calls before it starts.
//! budwood answers the HAL itself, with a [`PowerSource`]: to begin with
//! [`AC_POWER`], a charger always online and a battery full.
//!
//! Codes are the order of the interface's methods, version 4, as the
//! image's `services.jar` calls them; `HealthInfo`'s layout is its
//! `writeToParcel`'s, and its fields after the charging policy are left
//! at their defaults.

use std::sync::{Arc, Mutex, PoisonError};

use lx::binder::Sender;
use lx::binder::host::{HostService, UNKNOWN_TRANSACTION};
use lx::binder::parcel::{EX_UNSUPPORTED_OPERATION, Parcel};

/// The HAL's name in servicemanager.
pub const NAME: &str = "android.hardware.health.IHealth/default";
/// Its package, as a VINTF manifest declares it.
pub const PACKAGE: &str = "android.hardware.health";
/// Its instance there.
pub const INSTANCE: &str = "IHealth/default";
/// Its interface version.
pub const VERSION: i32 = 4;

/// `IHealth`'s calls.
const REGISTER_CALLBACK: u32 = 1;
const UNREGISTER_CALLBACK: u32 = 2;
const UPDATE: u32 = 3;
const GET_CHARGE_COUNTER_UAH: u32 = 4;
const GET_CURRENT_NOW_MICROAMPS: u32 = 5;
const GET_CURRENT_AVERAGE_MICROAMPS: u32 = 6;
const GET_CAPACITY: u32 = 7;
const GET_ENERGY_COUNTER_NWH: u32 = 8;
const GET_CHARGE_STATUS: u32 = 9;
const GET_HEALTH_INFO: u32 = 12;
/// Its last call: `getBatteryHealthData`.
const LAST_CALL: u32 = 15;
/// `getInterfaceVersion()`, which every stable interface has.
const GET_INTERFACE_VERSION: u32 = 0x00ff_fffe;

/// `IHealthInfoCallback.healthInfoChanged(info)`, one-way.
const HEALTH_INFO_CHANGED: u32 = 1;
/// Its interface.
const CALLBACK: &str = "android.hardware.health.IHealthInfoCallback";

/// `BatteryStatus.FULL`.
const STATUS_FULL: i32 = 5;
/// `BatteryHealth.GOOD`.
const HEALTH_GOOD: i32 = 2;
/// `BatteryCapacityLevel.FULL`.
const CAPACITY_LEVEL_FULL: i32 = 5;
/// `BatteryChargingState.NORMAL`.
const CHARGING_NORMAL: i32 = 1;
/// `BatteryChargingPolicy.DEFAULT`.
const POLICY_DEFAULT: i32 = 1;

/// What powers the machine, as the HAL reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PowerSource {
    /// Whether a charger (AC) is online.
    pub ac_online: bool,
    /// The battery's level, in percent.
    pub level: i32,
    /// `BatteryStatus`.
    pub status: i32,
    /// The battery's temperature, in tenths of a degree Celsius.
    pub temperature: i32,
    /// The battery's voltage, in millivolts.
    pub millivolts: i32,
}

/// A Mac on AC power, its battery full at room temperature.
pub const AC_POWER: PowerSource = PowerSource {
    ac_online: true,
    level: 100,
    status: STATUS_FULL,
    temperature: 250,
    millivolts: 4_350,
};

impl PowerSource {
    /// Its `HealthInfo`.
    fn write_info(self, p: &mut Parcel) {
        // The chargers: AC, USB, wireless, dock; then the most they give.
        p.bool(self.ac_online).bool(false).bool(false).bool(false);
        p.i32(0).i32(0);
        p.i32(self.status)
            .i32(HEALTH_GOOD)
            // Present.
            .bool(true)
            .i32(self.level)
            .i32(self.millivolts)
            .i32(self.temperature)
            // No current, cycles, capacity or charge counted.
            .i32(0)
            .i32(0)
            .i32(0)
            .i32(0)
            .string(Some("Li-ion"))
            .i32(0)
            // No disk stats or storage infos.
            .i32(-1)
            .i32(-1)
            .i32(CAPACITY_LEVEL_FULL)
            // Nothing left to charge, and no design capacity.
            .i64(0)
            .i32(0)
            .i32(CHARGING_NORMAL)
            .i32(POLICY_DEFAULT);
    }

    /// `healthInfoChanged(info)`'s parcel.
    fn info_changed(self) -> Parcel {
        let mut call = Parcel::new();
        call.interface_token(CALLBACK)
            .i32(1)
            .parcelable(|p| self.write_info(p));
        call
    }
}

/// `IHealth`.
#[derive(Debug)]
pub struct Health {
    source: PowerSource,
    /// The callbacks registered, as the runtime's handles.
    callbacks: Mutex<Vec<u32>>,
}

impl Health {
    /// The HAL, reporting `source`.
    pub fn new(source: PowerSource) -> Self {
        Self {
            source,
            callbacks: Mutex::new(Vec::new()),
        }
    }

    fn callbacks(&self) -> std::sync::MutexGuard<'_, Vec<u32>> {
        // Every update leaves the list whole.
        self.callbacks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// A reply that succeeded, calling every callback back.
    fn tell_all(&self) -> Result<Parcel, i32> {
        let mut reply = Parcel::new();
        reply.no_exception();
        for &callback in self.callbacks().iter() {
            reply.then_call(callback, HEALTH_INFO_CHANGED, self.source.info_changed());
        }
        Ok(reply)
    }
}

impl HostService for Health {
    fn descriptor(&self) -> &str {
        "android.hardware.health.IHealth"
    }

    fn call(&self, code: u32, data: &[u8], sender: Sender) -> Result<Parcel, i32> {
        self.call_with_binders(code, data, &[], sender)
    }

    fn call_with_binders(
        &self,
        code: u32,
        _data: &[u8],
        binders: &[u32],
        _sender: Sender,
    ) -> Result<Parcel, i32> {
        let source = self.source;
        match (code, binders) {
            // As a device's HAL does, the new callback hears at once.
            (REGISTER_CALLBACK, &[callback]) => {
                self.callbacks().push(callback);
                let mut reply = Parcel::new();
                reply.no_exception().keep(callback).then_call(
                    callback,
                    HEALTH_INFO_CHANGED,
                    source.info_changed(),
                );
                Ok(reply)
            }
            (UNREGISTER_CALLBACK, &[callback]) => {
                self.callbacks().retain(|&c| c != callback);
                Parcel::ok(|_| {})
            }
            (UPDATE, _) => self.tell_all(),
            (
                GET_CHARGE_COUNTER_UAH | GET_CURRENT_NOW_MICROAMPS | GET_CURRENT_AVERAGE_MICROAMPS,
                _,
            ) => Parcel::ok(|r| {
                r.i32(0);
            }),
            (GET_CAPACITY, _) => Parcel::ok(|r| {
                r.i32(source.level);
            }),
            (GET_ENERGY_COUNTER_NWH, _) => Parcel::ok(|r| {
                r.i64(0);
            }),
            (GET_CHARGE_STATUS, _) => Parcel::ok(|r| {
                r.i32(source.status);
            }),
            (GET_HEALTH_INFO, _) => Parcel::ok(|r| {
                r.i32(1).parcelable(|p| source.write_info(p));
            }),
            (GET_INTERFACE_VERSION, _) => Parcel::ok(|r| {
                r.i32(VERSION);
            }),
            (1..=LAST_CALL, _) => {
                let mut reply = Parcel::new();
                reply.exception(
                    EX_UNSUPPORTED_OPERATION,
                    "budwood reports no more of its power",
                );
                Ok(reply)
            }
            _ => Err(UNKNOWN_TRANSACTION),
        }
    }
}

/// The HAL, by its name in servicemanager.
pub fn service() -> (String, Arc<dyn HostService>) {
    (NAME.to_owned(), Arc::new(Health::new(AC_POWER)))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SENDER: Sender = Sender {
        tid: 1,
        pid: 1,
        euid: 1000,
    };

    fn call(health: &Health, code: u32, binders: &[u32]) -> Result<Vec<u8>, i32> {
        health
            .call_with_binders(code, &[], binders, SENDER)
            .map(Parcel::into_data)
    }

    fn words(words: &[i32]) -> Vec<u8> {
        words.iter().flat_map(|w| w.to_le_bytes()).collect()
    }

    /// `HealthInfo` for [`AC_POWER`], present, after no exception.
    fn info() -> Vec<u8> {
        let mut technology = Parcel::new();
        technology.string(Some("Li-ion"));
        let fields = [
            words(&[1, 0, 0, 0, 0, 0, 5, 2, 1, 100, 4_350, 250, 0, 0, 0, 0]),
            technology.into_data(),
            // Then no disk stats or storage infos, a full capacity level,
            // a long of no time to full, and normal charging by default.
            words(&[0, -1, -1, 5, 0, 0, 0, 1, 1]),
        ]
        .concat();
        let size = i32::try_from(4 + fields.len()).unwrap();
        [words(&[0, 1, size]), fields].concat()
    }

    #[test]
    fn the_health_info_is_a_mac_on_ac_power() {
        let health = Health::new(AC_POWER);
        assert_eq!(call(&health, GET_HEALTH_INFO, &[]), Ok(info()));
        assert_eq!(call(&health, GET_CAPACITY, &[]), Ok(words(&[0, 100])));
        assert_eq!(call(&health, GET_CHARGE_STATUS, &[]), Ok(words(&[0, 5])));
        for code in [4, 5, 6] {
            assert_eq!(call(&health, code, &[]), Ok(words(&[0, 0])), "{code}");
        }
        assert_eq!(
            call(&health, GET_ENERGY_COUNTER_NWH, &[]),
            Ok(words(&[0, 0, 0]))
        );
        assert_eq!(
            call(&health, GET_INTERFACE_VERSION, &[]),
            Ok(words(&[0, 4]))
        );
        let mut refused = Parcel::new();
        refused.exception(
            EX_UNSUPPORTED_OPERATION,
            "budwood reports no more of its power",
        );
        for code in [10, 11, 13, 14, 15] {
            assert_eq!(
                call(&health, code, &[]),
                Ok(refused.clone().into_data()),
                "{code}"
            );
        }
        assert_eq!(call(&health, 16, &[]), Err(UNKNOWN_TRANSACTION));
        assert_eq!(health.descriptor(), "android.hardware.health.IHealth");
        assert_eq!(service().0, NAME);
    }

    #[test]
    fn callbacks_hear_at_once_and_on_every_update() {
        let health = Health::new(AC_POWER);
        let mut token = Parcel::new();
        token.interface_token(CALLBACK);
        // The callback's parcel: its token, then the info, present.
        let news = [token.into_data(), info()[4..].to_vec()].concat();
        let calls = |reply: &Parcel| -> Vec<(u32, u32, Vec<u8>)> {
            reply
                .calls()
                .iter()
                .map(|(to, code, p)| (*to, *code, p.data().to_vec()))
                .collect()
        };
        let registered = health.call_with_binders(1, &[], &[7], SENDER).unwrap();
        assert_eq!(registered.data(), words(&[0]));
        assert_eq!(registered.kept(), [7], "kept to call later");
        assert_eq!(calls(&registered), [(7, 1, news.clone())], "told at once");
        let other = health.call_with_binders(1, &[], &[9], SENDER).unwrap();
        assert_eq!(calls(&other), [(9, 1, news.clone())]);
        let update = health.call_with_binders(3, &[], &[], SENDER).unwrap();
        assert_eq!(update.data(), words(&[0]));
        assert!(update.kept().is_empty());
        assert_eq!(calls(&update), [(7, 1, news.clone()), (9, 1, news.clone())]);
        // An unregistered callback hears no more.
        assert_eq!(call(&health, 2, &[7]), Ok(words(&[0])));
        let update = health.call(3, &[], SENDER).unwrap();
        assert_eq!(calls(&update), [(9, 1, news)]);
        // Registering sends a callback, or it is not a registration.
        assert!(
            call(&health, 1, &[]).is_ok_and(|r| r[..4] == words(&[EX_UNSUPPORTED_OPERATION])[..])
        );
    }
}
