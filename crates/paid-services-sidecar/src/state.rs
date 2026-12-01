//! The bridge's durable state: one JSON file, written atomically, guarded by a lock file.
//!
//! A request_id is written before the invoice request goes out, so a lost answer or a crash
//! is always retried with the same request_id. Nothing here deletes files: a write replaces
//! the state file by renaming a fully written and synced temporary file over it. The rename is
//! the commit point; see [`StateStore::save`] for what an error before or after it means.

use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use paid_services_types::{hex_array, hex_bytes};

/// The state file format version.
pub const STATE_FORMAT: u32 = 2;

/// Where a purchase stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    /// request_id recorded; no verified invoice yet.
    Requested,
    /// A verified invoice is stored.
    Invoiced,
    /// The invoice or the provider's answer failed a check. Never shown as a payment request.
    Rejected,
    /// A verified grant is stored but not yet redeemed.
    Granted,
    /// The grant was redeemed the way its service says. For the relay stream that is a mock
    /// install on the node, and the purchase stays open until it expires. For a service
    /// redeemed with the provider it is a stored output, and the purchase is finished.
    Redeemed,
    /// The provider reported the purchase as expired.
    Expired,
    /// The provider refused the grant (`paidsvc_redeemgrant` code 4), and the sidecar treated
    /// the refusal as final after two checks: the grant still matched the node and the
    /// configuration, and the provider still reported the same grant as issued. Under the
    /// proposed contract nothing was redeemed. The issuer had granted the purchase, so its ids,
    /// invoice and grant stay. Sidecars from before this stage refuse a state file that holds
    /// it.
    GrantRefused,
}

impl Stage {
    /// Whether the stage alone leaves work. A redeemed purchase is also finished when its
    /// service is redeemed with the provider; the sidecar checks that with the adapter.
    pub fn is_open(self) -> bool {
        matches!(
            self,
            Stage::Requested | Stage::Invoiced | Stage::Granted | Stage::Redeemed
        )
    }

    /// The stage's name as written in the state file.
    pub fn as_str(self) -> &'static str {
        match self {
            Stage::Requested => "requested",
            Stage::Invoiced => "invoiced",
            Stage::Rejected => "rejected",
            Stage::Granted => "granted",
            Stage::Redeemed => "redeemed",
            Stage::Expired => "expired",
            Stage::GrantRefused => "grant_refused",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
/// One purchase in the state file.
pub struct Purchase {
    /// The request_id (hex), written before the invoice request goes out.
    pub request_id: String,
    /// The versioned service kind.
    pub service_kind: String,
    /// The offer bought.
    pub offer_id: String,
    /// Where the purchase stands.
    pub stage: Stage,
    /// The provider's purchase id (hex).
    #[serde(default)]
    pub purchase_id: Option<String>,
    /// Signed invoice bytes, hex, exactly as received.
    #[serde(default)]
    pub invoice: Option<String>,
    /// The provider's last reported status.
    #[serde(default)]
    pub last_status: Option<String>,
    /// Signed grant bytes, hex, exactly as received.
    #[serde(default)]
    pub grant: Option<String>,
    /// The checked output of a grant redeemed with the provider, hex. Absent for services
    /// redeemed on the node, so their state files keep their earlier shape.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<String>,
    /// A note about the last step.
    #[serde(default)]
    pub note: Option<String>,
    /// The user released this purchase after the provider answered NotFound. It keeps its
    /// ids, invoice and stage and is still followed, but while it is invoiced it no longer
    /// holds its offer, and its payment request is never shown again. Written only when set,
    /// so a file without a released purchase stays readable by older sidecars.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub released: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
/// The whole state file.
pub struct StateFile {
    /// Format version.
    pub format: u32,
    /// Every purchase, oldest first.
    pub purchases: Vec<Purchase>,
}

impl Default for StateFile {
    fn default() -> Self {
        StateFile {
            format: STATE_FORMAT,
            purchases: Vec::new(),
        }
    }
}

/// Why the state could not be opened or saved.
#[derive(Debug, thiserror::Error)]
pub enum StateError {
    /// Another process holds the lock.
    #[error("another sidecar process holds the lock {}; nothing was changed", .0.display())]
    Locked(PathBuf),
    /// The state file is unreadable or inconsistent; it is left untouched.
    #[error("state file {} is unreadable ({reason}); it was left untouched and nothing was changed", path.display())]
    Corrupt {
        /// The state file.
        path: PathBuf,
        /// What is wrong with it.
        reason: String,
    },
    /// An I/O error outside a save, for example while taking the lock or reading the file.
    #[error("state file error: {0}")]
    Io(String),
    /// A save failed before it tried the rename: the state file was not replaced. It holds
    /// what it held before this save, or does not exist yet.
    #[error("state file {} was not replaced ({reason}); it holds what it held before this save", path.display())]
    NotSaved {
        /// The state file.
        path: PathBuf,
        /// What failed.
        reason: String,
    },
    /// The rename itself returned an error, so whether the state file now holds the new state
    /// is not known. rename(2) is expected to replace a file atomically or not at all on a
    /// local file system, but this code does not verify that, so nothing is assumed.
    #[error("state file {}: the rename failed ({reason}), so whether the file now holds the new state is not known. Nothing was undone; open the state again to see what the file holds", path.display())]
    RenameFailed {
        /// The state file.
        path: PathBuf,
        /// What failed.
        reason: String,
    },
    /// The rename succeeded, so the state file holds the new state, but syncing its directory
    /// failed. Whether the new state survives a crash or power loss is unknown.
    #[error("state file {} holds the new state, but syncing its directory failed ({reason}); whether it survives a crash is unknown", path.display())]
    NotDurable {
        /// The state file.
        path: PathBuf,
        /// What failed.
        reason: String,
    },
    /// An earlier save ended in [`StateError::RenameFailed`], so nothing more is saved until
    /// the state is opened again.
    #[error("an earlier save to {} ended with an unknown outcome; nothing more is saved until the state is opened again", .0.display())]
    Unsettled(PathBuf),
}

/// A test hook: where [`StateStore::save_with`] fails on purpose. The faults at and after the
/// rename replace the result of the real call; the one before it skips the rename.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SaveFault {
    /// Before the rename, after the temporary file was written and synced.
    BeforeRename,
    /// The rename reports an error and does not run.
    RenameFails,
    /// The rename runs and replaces the file, then reports an error anyway.
    RenameFailsAfterReplacing,
    /// The rename succeeds; the directory sync runs and then reports an error.
    AfterRename,
}

/// The lock file next to a state file.
pub fn lock_path(state: &Path) -> PathBuf {
    sibling(state, ".lock")
}

fn sibling(state: &Path, suffix: &str) -> PathBuf {
    let mut name = state
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_default();
    name.push(suffix);
    state.with_file_name(name)
}

/// The open state file. The lock is held for as long as this value lives.
pub struct StateStore {
    path: PathBuf,
    _lock: File,
}

impl StateStore {
    /// Takes the lock and loads the state. Fails if another process holds the lock or the
    /// file is unreadable.
    pub fn open(path: &Path) -> Result<(Self, StateFile), StateError> {
        let lock_file_path = lock_path(path);
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&lock_file_path)
            .map_err(|e| StateError::Io(format!("{}: {e}", lock_file_path.display())))?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Err(StateError::Locked(lock_file_path)),
            Err(TryLockError::Error(e)) => {
                return Err(StateError::Io(format!("{}: {e}", lock_file_path.display())))
            }
        }
        // The store owns the lock before the state is read, so a failed load unlocks too.
        let store = StateStore {
            path: path.to_path_buf(),
            _lock: lock,
        };
        let state = load(path)?;
        Ok((store, state))
    }

    /// The state file path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Writes the whole state: temporary file, fsync, rename over the state file, fsync dir.
    ///
    /// The rename is the commit point, and an error says which side of it the save stopped on:
    /// - [`StateError::NotSaved`]: before the rename was tried. The state file was not
    ///   replaced. A partly or fully written temporary file may be left behind; this code never
    ///   reads it, and the next save that can open it truncates it.
    /// - [`StateError::RenameFailed`]: the rename itself failed. Whether the file was replaced
    ///   is not known.
    /// - [`StateError::NotDurable`]: after the rename. The file holds the new state, but it may
    ///   not survive a crash.
    ///
    /// A state path without a directory part, such as a bare `state.json`, skips the directory
    /// sync, as before. This was reasoned for a local file system; network file systems were
    /// not assessed.
    pub fn save(&self, state: &StateFile) -> Result<(), StateError> {
        self.save_with(state, None)
    }

    /// [`save`](Self::save), failing on purpose at `fault`. A test hook.
    pub fn save_with(&self, state: &StateFile, fault: Option<SaveFault>) -> Result<(), StateError> {
        let not_saved = |reason: String| StateError::NotSaved {
            path: self.path.clone(),
            reason,
        };
        let tmp = sibling(&self.path, ".tmp");
        let tmp_err = |e: std::io::Error| not_saved(format!("{}: {e}", tmp.display()));
        let mut bytes = serde_json::to_vec_pretty(state).map_err(|e| not_saved(e.to_string()))?;
        bytes.push(b'\n');
        let mut f = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&tmp)
            .map_err(tmp_err)?;
        f.write_all(&bytes).map_err(tmp_err)?;
        f.sync_all().map_err(tmp_err)?;
        drop(f);
        if fault == Some(SaveFault::BeforeRename) {
            return Err(not_saved("injected failure before the rename".into()));
        }
        let renamed = match fault {
            Some(SaveFault::RenameFails) => Err(std::io::Error::other(
                "injected rename failure; nothing was renamed",
            )),
            _ => fs::rename(&tmp, &self.path),
        };
        let renamed = match (renamed, fault) {
            (Ok(()), Some(SaveFault::RenameFailsAfterReplacing)) => Err(std::io::Error::other(
                "injected rename failure after the file was replaced",
            )),
            (r, _) => r,
        };
        renamed.map_err(|e| StateError::RenameFailed {
            path: self.path.clone(),
            reason: e.to_string(),
        })?;
        // Commit point: from here on the state file holds the new state.
        let synced = match self.path.parent().filter(|d| !d.as_os_str().is_empty()) {
            Some(dir) => File::open(dir).and_then(|d| d.sync_all()),
            None => Ok(()),
        };
        let synced = match (synced, fault) {
            (Ok(()), Some(SaveFault::AfterRename)) => Err(std::io::Error::other(
                "injected failure of the directory sync",
            )),
            (r, _) => r,
        };
        synced.map_err(|e| StateError::NotDurable {
            path: self.path.clone(),
            reason: e.to_string(),
        })
    }
}

impl Drop for StateStore {
    /// Releases the lock explicitly. Closing the file is not enough: a child process that
    /// another thread is starting holds a copy of the descriptor until its exec closes it, and
    /// while it does, the copy keeps the lock (tests/state_lock.rs).
    fn drop(&mut self) {
        let _ = self._lock.unlock();
    }
}

fn load(path: &Path) -> Result<StateFile, StateError> {
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(StateFile::default()),
        Err(e) => return Err(StateError::Io(format!("{}: {e}", path.display()))),
    };
    let corrupt = |reason: String| StateError::Corrupt {
        path: path.to_path_buf(),
        reason,
    };
    let state: StateFile = serde_json::from_slice(&bytes)
        .map_err(|e| corrupt(format!("not valid state JSON: {e}")))?;
    if state.format != STATE_FORMAT {
        return Err(corrupt(format!("unknown format {}", state.format)));
    }
    for (i, p) in state.purchases.iter().enumerate() {
        validate(p).map_err(|e| corrupt(format!("purchase {i}: {e}")))?;
    }
    Ok(state)
}

fn validate(p: &Purchase) -> Result<(), String> {
    hex_array::<16>(&p.request_id).map_err(|e| format!("request_id: {e}"))?;
    if p.service_kind.is_empty() || p.offer_id.is_empty() {
        return Err("service kind or offer id is empty".into());
    }
    if let Some(pid) = &p.purchase_id {
        hex_array::<16>(pid).map_err(|e| format!("purchase_id: {e}"))?;
    }
    for (name, field) in [
        ("invoice", &p.invoice),
        ("grant", &p.grant),
        ("output", &p.output),
    ] {
        if let Some(h) = field {
            hex_bytes(h).map_err(|e| format!("{name}: {e}"))?;
        }
    }
    if p.released {
        if matches!(p.stage, Stage::Requested | Stage::Rejected) {
            return Err(format!(
                "a released purchase at stage {}, which was never invoiced",
                p.stage.as_str()
            ));
        }
        if p.invoice.is_none() || p.purchase_id.is_none() {
            return Err("a released purchase without its invoice or purchase_id".into());
        }
    }
    let needs = |cond: bool, what: &str| {
        if cond {
            Ok(())
        } else {
            Err(format!("stage {} without {what}", p.stage.as_str()))
        }
    };
    match p.stage {
        Stage::Requested | Stage::Rejected => Ok(()),
        Stage::Invoiced => needs(p.invoice.is_some() && p.purchase_id.is_some(), "an invoice"),
        Stage::Granted => needs(p.invoice.is_some() && p.grant.is_some(), "a grant"),
        Stage::Redeemed => needs(p.invoice.is_some() && p.grant.is_some(), "a redeemed grant"),
        Stage::Expired => needs(p.purchase_id.is_some(), "a purchase_id"),
        Stage::GrantRefused => needs(
            p.purchase_id.is_some() && p.invoice.is_some() && p.grant.is_some(),
            "its purchase_id, invoice and grant",
        ),
    }
}
