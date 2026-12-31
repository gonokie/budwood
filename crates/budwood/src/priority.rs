//! What macOS runs first when the Mac is busy.
//!
//! macOS gives each thread a quality of service, by who waits for its work.
//! The one a program's threads start with is for work nobody said anything
//! of, and shares a busy Mac's cores evenly with every such program. Someone
//! waits for what is in a window, so the threads behind it say so. A thread
//! does not take the class of the one that starts it: [`kept`] has it do so.

/// `QOS_CLASS_USER_INTERACTIVE`: what is late is noticed.
const IN_TIME: u32 = 0x21;
/// `QOS_CLASS_USER_INITIATED`: the user asked for it, and waits.
const USER_WAITS: u32 = 0x19;

unsafe extern "C" {
    fn qos_class_self() -> u32;
    fn pthread_set_qos_class_self_np(class: u32, relative: i32) -> i32;
}

/// This thread's class.
fn class() -> u32 {
    // SAFETY: it takes nothing, and only reads the thread's own class.
    unsafe { qos_class_self() }
}

/// Gives this thread `class`. A thread that cannot have it runs as before,
/// only later.
fn set(class: u32) {
    // SAFETY: it takes numbers, and refuses those that are no class.
    unsafe { pthread_set_qos_class_self_np(class, 0) };
}

/// The user waits for what this thread does.
pub(crate) fn user_waits() {
    set(USER_WAITS);
}

/// What this thread does is little, and noticed if it is late, as sound is.
pub(crate) fn in_time() {
    set(IN_TIME);
}

/// Has this thread run in time while it does what is `urgent`, and as it did
/// at first otherwise.
#[derive(Debug)]
pub(crate) struct Urgency {
    usual: u32,
    urgent: bool,
}

impl Urgency {
    pub(crate) fn new() -> Self {
        Self {
            usual: class(),
            urgent: false,
        }
    }

    pub(crate) fn set(&mut self, urgent: bool) {
        // It asks macOS each time, so not if nothing changes.
        if urgent != self.urgent {
            set(if urgent { IN_TIME } else { self.usual });
            self.urgent = urgent;
        }
    }
}

/// `work`, for another thread, which does it with this thread's class.
pub(crate) fn kept<T>(work: impl FnOnce() -> T + Send) -> impl FnOnce() -> T + Send {
    let class = class();
    move || {
        set(class);
        work()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_thread_keeps_the_class_of_the_one_that_starts_it() {
        std::thread::spawn(|| {
            let before = class();
            assert_ne!(before, USER_WAITS);
            std::thread::scope(|scope| {
                assert_eq!(scope.spawn(kept(class)).join().unwrap(), before);
            });
            user_waits();
            assert_eq!(class(), USER_WAITS);
            let mut urgency = Urgency::new();
            for (urgent, wanted) in [(false, USER_WAITS), (true, IN_TIME), (false, USER_WAITS)] {
                urgency.set(urgent);
                assert_eq!(class(), wanted);
            }
            std::thread::scope(|scope| {
                assert_eq!(scope.spawn(kept(class)).join().unwrap(), USER_WAITS);
                assert_eq!(scope.spawn(class).join().unwrap(), before, "macOS's way");
            });
        })
        .join()
        .unwrap();
    }
}
