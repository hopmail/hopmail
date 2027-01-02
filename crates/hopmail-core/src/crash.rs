//! Named points where a test can SIGKILL the process, to check that what's durable survives, and a
//! wall clock that a test can step.
//!
//! With the `crash-points` feature, [`point`] kills the process with SIGKILL when the
//! `HOPMAIL_CRASH_AT` environment variable names that point, perhaps beside others: `one,other`. If `HOPMAIL_CRASH_ONCE_THERE` names a
//! file as well, that's only once the file exists: a test makes it when whatever comes first is
//! over. Without the feature it compiles to
//! nothing. Only `hopmail-e2e`'s tests turn the feature on, as a dev-dependency, so no binary
//! that's built to be deployed has it.

/// Which points to die at.
#[cfg(feature = "crash-points")]
const AT: &str = "HOPMAIL_CRASH_AT";
/// The file that has to be there first.
#[cfg(feature = "crash-points")]
const ONCE_THERE: &str = "HOPMAIL_CRASH_ONCE_THERE";

/// What a process with points of its own needs in its environment to die at them, if this one was
/// given it.
#[cfg(feature = "crash-points")]
pub fn environment() -> Vec<(&'static str, std::ffi::OsString)> {
    let given = |name| Some((name, std::env::var_os(name)?));
    [AT, ONCE_THERE].into_iter().filter_map(given).collect()
}

/// Nothing: built without `crash-points`.
#[cfg(not(feature = "crash-points"))]
pub fn environment() -> Vec<(&'static str, std::ffi::OsString)> {
    Vec::new()
}

/// SIGKILLs this process if `HOPMAIL_CRASH_AT` has `name` and the file it waits for, if any, exists.
#[cfg(feature = "crash-points")]
pub fn point(name: &str) {
    let armed = || std::env::var_os(ONCE_THERE).is_none_or(|f| std::path::Path::new(&f).exists());
    if std::env::var(AT).is_ok_and(|all| all.split(',').any(|at| at == name)) && armed() {
        let me = rustix::process::getpid();
        if rustix::process::kill_process(me, rustix::process::Signal::KILL).is_err() {
            // A sandbox may allow no signal but this. It ends the process just as suddenly.
            std::process::abort();
        }
        // The signal isn't delivered instantly; nothing after this point may run.
        loop {
            std::thread::park();
        }
    }
}

/// Does nothing: built without `crash-points`.
#[cfg(not(feature = "crash-points"))]
#[inline(always)]
pub fn point(_name: &str) {}

#[cfg(feature = "crash-points")]
static CLOCK_STEP_MS: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);

/// Steps the wall clock this process reads to `ms` off the real one.
#[cfg(feature = "crash-points")]
pub fn step_clock(ms: i64) {
    CLOCK_STEP_MS.store(ms, std::sync::atomic::Ordering::Relaxed);
}

/// How far a test has stepped the wall clock, in milliseconds.
#[cfg(feature = "crash-points")]
pub fn clock_step_ms() -> i64 {
    CLOCK_STEP_MS.load(std::sync::atomic::Ordering::Relaxed)
}

/// Always 0: built without `crash-points`.
#[cfg(not(feature = "crash-points"))]
#[inline(always)]
pub fn clock_step_ms() -> i64 {
    0
}
