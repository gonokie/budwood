//! Android's low-memory daemon, answered by budwood.
//!
//! On a device, system_server tells `lmkd` at `/dev/socket/lmkd` how
//! important each app is, and `lmkd` watches the kernel's memory pressure
//! and kills the least important when memory runs short. Here the memory is
//! the Mac's, and there is no guest kernel to report pressure, without which
//! the image's own `lmkd` exits. So budwood keeps what it is told, and while
//! macOS says that the Mac runs short, ends apps kept only to start faster
//! next time.
//!
//! Programs may also use up the memory budwood lets them have. For that,
//! system_server says how much must stay free, and what may end when less is.
//!
//! Each message is big-endian 32-bit words: a command, then its arguments,
//! as `lmkd.h` lays them out. Only a few have an answer, which starts with
//! the command again.

use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use lx::fs::{Answers, SocketType, StreamConnection, StreamService, Ucred};
use lx::layout::PAGE_SIZE;

/// Where system_server connects.
pub const SOCKET_PATH: &[u8] = b"/dev/socket/lmkd";

/// `LMK_TARGET`: pairs of how many pages must stay free, and the least score
/// of the processes that may end when fewer are, the most urgent first.
const LEVELS: u32 = 0;
/// `LMK_PROCPRIO`: how important a process is now.
const RANK: u32 = 1;
/// `LMK_PROCREMOVE`: a process is gone.
const REMOVE: u32 = 2;
/// `LMK_PROCPURGE`: forget every process.
const PURGE: u32 = 3;
/// `LMK_GETKILLCNT`: how many processes were killed, of a range of
/// importances.
const GET_KILL_COUNT: u32 = 4;
/// `LMK_UPDATE_PROPS`: read the settings again.
const UPDATE_PROPERTIES: u32 = 7;
/// `LMK_BOOT_COMPLETED`: do what waits for the boot to end.
const BOOT_COMPLETED: u32 = 10;
/// `LMK_PROCS_PRIO`: how important several processes are now, each with its
/// ID, its user, its score and its kind.
const RANK_SEVERAL: u32 = 11;

/// `CACHED_APP_MIN_ADJ`: from this score on, an app does nothing, and is
/// kept only in case it is opened again.
const CACHED: i32 = 900;
/// `PREVIOUS_APP_ADJ`: from this score on, an app is neither seen, heard nor
/// the home screen, as the one used last and old services are.
const UNSEEN: i32 = 700;

/// How short the Mac is of memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Pressure {
    /// It has enough.
    Normal,
    /// It compresses or swaps a lot.
    Warning,
    /// It is about to end programs itself.
    Critical,
}

impl Pressure {
    /// What macOS says it is now.
    pub fn now() -> Self {
        Self::from_level(lx::system_number(c"kern.memorystatus_vm_pressure_level"))
    }

    fn from_level(level: Option<u64>) -> Self {
        match level {
            Some(2) => Self::Warning,
            Some(4) => Self::Critical,
            _ => Self::Normal,
        }
    }

    /// The least score of the processes that may end for it.
    pub fn expendable(self) -> Option<i32> {
        match self {
            Self::Normal => None,
            Self::Warning => Some(CACHED),
            Self::Critical => Some(UNSEEN),
        }
    }
}

/// A process to end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Victim {
    /// Its ID.
    pub pid: u32,
    /// Its user, who a new process with that ID may not be.
    pub uid: u32,
}

#[derive(Debug, Clone, Copy)]
struct App {
    uid: u32,
    /// Its `oom_score_adj`: the higher, the less important.
    score: i32,
    /// When it got that score, counting messages.
    since: u64,
}

#[derive(Debug, Default)]
struct Ranking {
    apps: BTreeMap<u32, App>,
    /// How many bytes must stay free, each with the least score of those that
    /// may end when fewer are.
    levels: Vec<(u64, i32)>,
    messages: u64,
    /// The scores of those chosen to end.
    ended: Vec<i32>,
}

/// How important system_server says each process is.
#[derive(Debug, Default)]
pub struct Apps(Mutex<Ranking>);

impl Apps {
    fn lock(&self) -> MutexGuard<'_, Ranking> {
        // Every message leaves it consistent.
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The least score of the processes that may end when programs can take
    /// only `free` more bytes.
    pub fn expendable(&self, free: u64) -> Option<i32> {
        let ranking = self.lock();
        let level = ranking.levels.iter().find(|(needed, _)| free < *needed);
        level.map(|(_, score)| *score)
    }

    /// The least important process with a score of `least` or more, if any:
    /// of several, the one longest as unimportant. It is chosen only once.
    pub fn choose(&self, least: i32) -> Option<Victim> {
        let mut ranking = self.lock();
        let apps = ranking.apps.iter().filter(|(_, app)| app.score >= least);
        let (&pid, &app) = apps.max_by_key(|(_, app)| (app.score, Reverse(app.since)))?;
        ranking.apps.remove(&pid);
        ranking.ended.push(app.score);
        Some(Victim { pid, uid: app.uid })
    }
}

impl Ranking {
    fn rank(&mut self, pid: u32, uid: u32, score: i32) {
        self.messages += 1;
        let since = self.messages;
        let app = self.apps.entry(pid).or_insert(App { uid, score, since });
        if (app.uid, app.score) != (uid, score) {
            *app = App { uid, score, since };
        }
    }
}

/// The service at [`SOCKET_PATH`].
#[derive(Debug, Clone, Default)]
pub struct Lmkd {
    /// What it is told.
    pub apps: Arc<Apps>,
}

impl StreamService for Lmkd {
    fn kind(&self) -> SocketType {
        SocketType::SeqPacket
    }

    fn connect(&self, _client: Ucred, _answers: Answers) -> Box<dyn StreamConnection> {
        Box::new(self.clone())
    }
}

impl StreamConnection for Lmkd {
    fn receive(&mut self, data: &[u8]) -> Vec<u8> {
        let words: Vec<u32> = data
            .as_chunks()
            .0
            .iter()
            .map(|word| u32::from_be_bytes(*word))
            .collect();
        let mut ranking = self.apps.lock();
        let answer = match words[..] {
            [LEVELS, ref all @ ..] => {
                let level = |&[pages, score]: &[u32; 2]| {
                    (u64::from(pages) * PAGE_SIZE, score.cast_signed())
                };
                ranking.levels = all.as_chunks().0.iter().map(level).collect();
                None
            }
            [RANK, pid, uid, score] | [RANK, pid, uid, score, _] => {
                ranking.rank(pid, uid, score.cast_signed());
                None
            }
            [RANK_SEVERAL, ref all @ ..] => {
                for &[pid, uid, score, _] in all.as_chunks().0 {
                    ranking.rank(pid, uid, score.cast_signed());
                }
                None
            }
            [REMOVE, pid] => {
                ranking.apps.remove(&pid);
                None
            }
            [PURGE] => {
                ranking.apps.clear();
                None
            }
            [GET_KILL_COUNT, from, to] => {
                let range = from.cast_signed()..=to.cast_signed();
                let count = ranking.ended.iter().filter(|score| range.contains(score));
                Some(u32::try_from(count.count()).unwrap_or(u32::MAX))
            }
            // Done.
            [UPDATE_PROPERTIES | BOOT_COMPLETED] => Some(0),
            _ => None,
        };
        answer.map_or_else(Vec::new, |answer| {
            [words[0], answer].map(u32::to_be_bytes).concat()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tell(lmkd: &Lmkd, words: &[i32]) -> Vec<u8> {
        let message: Vec<u8> = words.iter().flat_map(|word| word.to_be_bytes()).collect();
        lmkd.connect(Ucred::default(), Answers::default())
            .receive(&message)
    }

    #[test]
    fn questions_get_answers_and_the_rest_silence() {
        let lmkd = Lmkd::default();
        assert_eq!(lmkd.kind(), SocketType::SeqPacket);
        assert_eq!(tell(&lmkd, &[4, 0, 1000]), [0, 0, 0, 4, 0, 0, 0, 0]);
        assert_eq!(tell(&lmkd, &[7]), [0, 0, 0, 7, 0, 0, 0, 0]);
        assert_eq!(tell(&lmkd, &[10]), [0, 0, 0, 10, 0, 0, 0, 0]);
        // Of the wrong length, or with no answer.
        for silent in [
            &[4][..],
            &[7, 1],
            &[1, 1234, 10001, 0, 0],
            &[3],
            &[5, 0],
            &[],
        ] {
            assert_eq!(tell(&lmkd, silent), [], "{silent:?}");
        }
        assert_eq!(
            lmkd.connect(Ucred::default(), Answers::default())
                .receive(&[0, 0]),
            []
        );
    }

    /// Everything chosen for `pressure`, in order.
    fn chosen(lmkd: &Lmkd, pressure: Pressure) -> Vec<u32> {
        std::iter::from_fn(|| lmkd.apps.choose(pressure.expendable()?))
            .map(|victim| victim.pid)
            .collect()
    }

    #[test]
    fn the_least_important_end_first_and_only_when_memory_is_short() {
        let lmkd = Lmkd::default();
        // What is seen, the home screen, the last app, and three cached.
        let all = [
            11, 10, 10010, 0, 0, 11, 10011, 600, 0, 12, 10012, 700, 0, 13, 10013, 905, 0, 14,
            10014, 915, 0, 15, 10015, 905, 0,
        ];
        tell(&lmkd, &all);
        // System processes have scores below 0.
        tell(&lmkd, &[1, 9, 1000, -900, 0]);
        tell(&lmkd, &[1, 16, 10016, 899]);
        assert_eq!(chosen(&lmkd, Pressure::Normal), []);
        let first = lmkd.apps.choose(Pressure::Warning.expendable().unwrap());
        assert_eq!(
            first,
            Some(Victim {
                pid: 14,
                uid: 10014
            })
        );
        // The same score told again does not make 13 newer than 15.
        tell(&lmkd, &[1, 13, 10013, 905, 0]);
        assert_eq!(chosen(&lmkd, Pressure::Warning), [13, 15]);
        assert_eq!(tell(&lmkd, &[4, 900, 910]), [0, 0, 0, 4, 0, 0, 0, 2]);
        assert_eq!(tell(&lmkd, &[4, 915, 915]), [0, 0, 0, 4, 0, 0, 0, 1]);
        assert_eq!(chosen(&lmkd, Pressure::Critical), [16, 12]);
    }

    #[test]
    fn importance_follows_what_is_told() {
        let lmkd = Lmkd::default();
        tell(
            &lmkd,
            &[11, 1, 10001, 905, 0, 2, 10002, 905, 0, 3, 10003, 905, 0],
        );
        // Opened again, then left, it is the newest; and one that is gone.
        tell(&lmkd, &[1, 1, 10001, 0, 0]);
        tell(&lmkd, &[1, 1, 10001, 905, 0]);
        tell(&lmkd, &[2, 2]);
        assert_eq!(chosen(&lmkd, Pressure::Warning), [3, 1]);
        // Another user's process with the ID of one that was.
        tell(&lmkd, &[1, 4, 10004, 905, 0]);
        tell(&lmkd, &[1, 4, 10005, 905, 0]);
        let victim = lmkd.apps.choose(Pressure::Warning.expendable().unwrap());
        assert_eq!(victim, Some(Victim { pid: 4, uid: 10005 }));
        tell(&lmkd, &[1, 5, 10005, 905, 0]);
        tell(&lmkd, &[3]);
        assert_eq!(chosen(&lmkd, Pressure::Critical), []);
    }

    #[test]
    fn the_less_is_free_the_more_may_end() {
        let lmkd = Lmkd::default();
        assert_eq!(lmkd.apps.expendable(0), None, "before it is told");
        // As system_server says it.
        let levels = [0, 18432, 0, 27648, 200, 55296, 900, 80640, 950];
        assert_eq!(tell(&lmkd, &levels), []);
        for (pages, least) in [
            (80640, None),
            (80639, Some(950)),
            (55296, Some(950)),
            (55295, Some(900)),
            (18432, Some(200)),
            (18431, Some(0)),
            (0, Some(0)),
        ] {
            assert_eq!(lmkd.apps.expendable(pages * 4096), least, "{pages}");
        }
        // The new ones take the place of the old.
        tell(&lmkd, &[0, 10, 900]);
        assert_eq!(lmkd.apps.expendable(11 * 4096), None);
    }

    #[test]
    fn macos_says_how_short_memory_is() {
        for (level, pressure) in [
            (Some(1), Pressure::Normal),
            (Some(2), Pressure::Warning),
            (Some(4), Pressure::Critical),
            (None, Pressure::Normal),
        ] {
            assert_eq!(Pressure::from_level(level), pressure);
        }
        let level = lx::system_number(c"kern.memorystatus_vm_pressure_level");
        assert!(matches!(level, Some(1 | 2 | 4)), "{level:?}");
    }
}
