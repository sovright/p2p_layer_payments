//! Regression tests for the lock race seen in the flow tests.
//!
//! A child process that another thread starts gets a copy of every open descriptor, the state
//! lock's included, and keeps it until its exec closes the close-on-exec ones. Until then the
//! copy holds the flock on the lock file, even after the store that took it is gone, so
//! reopening the state could fail with `Locked`. The store now unlocks explicitly when it is
//! dropped, including when it fails to load the state file.
//!
//! The failure without the fix was measured on macOS only. Linux's posix_spawn also copies the
//! descriptor table until exec, but how often these tests reach that window there has not been
//! measured, so on Linux they may pass without exercising the race.
//!
//! The children only run /usr/bin/true. Everything is written under CARGO_TARGET_TMPDIR, and
//! nothing is deleted.

use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use paid_services_sidecar::state::{StateError, StateStore};

/// A state file path in a new directory.
fn fresh_state(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join("state-lock")
        .join(format!("{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("state.json")
}

/// Runs `body` repeatedly for two seconds while four other threads start child processes.
/// Returns how many children were started.
fn while_children_start(mut body: impl FnMut()) -> u64 {
    let stop = Arc::new(AtomicBool::new(false));
    let started = Arc::new(AtomicU64::new(0));
    let spawners: Vec<_> = (0..4)
        .map(|_| {
            let (stop, started) = (stop.clone(), started.clone());
            std::thread::spawn(move || {
                while !stop.load(Ordering::Relaxed) {
                    Command::new("/usr/bin/true").output().unwrap();
                    started.fetch_add(1, Ordering::Relaxed);
                }
            })
        })
        .collect();
    let begin = Instant::now();
    while begin.elapsed() < Duration::from_secs(2) {
        body();
    }
    stop.store(true, Ordering::Relaxed);
    for s in spawners {
        s.join().unwrap();
    }
    started.load(Ordering::Relaxed)
}

#[test]
fn dropping_the_store_releases_the_lock_while_other_threads_start_processes() {
    let path = fresh_state("drop");
    let (mut rounds, mut locked) = (0u64, 0u64);
    let started = while_children_start(|| {
        match StateStore::open(&path) {
            Ok((store, _)) => drop(store),
            Err(StateError::Locked(_)) => locked += 1,
            Err(e) => panic!("{e}"),
        }
        rounds += 1;
    });
    assert!(started > 0, "no child process was started");
    assert_eq!(
        locked, 0,
        "{locked} of {rounds} reopens hit Locked while {started} children were started"
    );
}

#[test]
fn a_store_that_fails_to_load_releases_the_lock_while_other_threads_start_processes() {
    let path = fresh_state("corrupt");
    std::fs::write(&path, "{not json").unwrap();
    let (mut rounds, mut locked) = (0u64, 0u64);
    let started = while_children_start(|| {
        match StateStore::open(&path) {
            Err(StateError::Corrupt { .. }) => {}
            Err(StateError::Locked(_)) => locked += 1,
            Ok(_) => panic!("a corrupt state file was opened"),
            Err(e) => panic!("{e}"),
        }
        rounds += 1;
    });
    assert!(started > 0, "no child process was started");
    assert_eq!(
        locked, 0,
        "{locked} of {rounds} opens hit Locked while {started} children were started"
    );
}
