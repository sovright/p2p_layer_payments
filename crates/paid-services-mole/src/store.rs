//! A directory of durable records, one JSON file per purchase.
//!
//! Layout: `DIR/store.json` (the marker), `DIR/lock`, `DIR/records/NAME.json`.
//!
//! - **A missing store is an error.** [`RecordDir::open`] refuses a directory without its
//!   lock file or marker ([`StoreError::Missing`]); it never starts an empty store in its
//!   place. Only [`RecordDir::create`] makes one, and it refuses an existing directory.
//! - **Opening writes nothing.** [`RecordDir::open`] creates no file, not even the lock file:
//!   that is made by [`RecordDir::create`] only. A directory that is not a store is left as it
//!   was.
//! - **A missing record is "no record" only while the records directory exists.** If the
//!   directory itself has gone, [`RecordDir::load`] reports [`StoreError::Missing`].
//! - **Private to the user (Unix).** Directories are created 0700 and files 0600, whatever
//!   the umask; every temporary file is set to 0600 before it is written, so a stale one left
//!   with wider bits cannot pass them on through the rename. [`RecordDir::open`] and
//!   [`RecordDir::load`] refuse a directory or file that group or other users can access
//!   ([`StoreError::Permissions`]). This keeps other local users out; it is not encryption:
//!   records are plain JSON, and secrets in them are only hex-encoded. Owner and ACLs are not
//!   checked. On other platforms none of this is enforced.
//! - **One writer.** The store holds an exclusive lock on `DIR/lock` for as long as it lives
//!   ([`StoreError::Locked`] for a second opener, in this or another process).
//!
//! # Commit point
//!
//! [`RecordDir::save`] writes `NAME.json.tmp`, syncs it, renames it over `NAME.json` and syncs
//! the directory. **The rename is the commit point**, and the error says which side of it the
//! save stopped on, as the sidecar's state file does:
//! - [`StoreError::NotSaved`]: before the rename was tried. The record was not replaced.
//! - [`StoreError::RenameFailed`]: the rename returned an error, so whether the record was
//!   replaced is **not known**. Nothing is undone, and the store refuses every later save
//!   ([`StoreError::Unsettled`]) until it is opened again and the file is read back.
//! - [`StoreError::NotDurable`]: after the rename. The file holds the new record, but the
//!   directory sync failed, so a crash may still lose it. [`RecordDir::ensure_durable`]
//!   repeats the sync; callers run it before they act on a record.

use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{de::DeserializeOwned, Serialize};

/// Why a store operation failed.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum StoreError {
    /// The store directory, its lock file, its marker or its records directory does not
    /// exist.
    #[error("store {}: missing (never created, or removed); not starting an empty store", .0.display())]
    Missing(PathBuf),
    /// [`RecordDir::create`] found the directory already there.
    #[error("store {}: already exists", .0.display())]
    AlreadyExists(PathBuf),
    /// A store directory or file can be accessed by group or other users (Unix).
    #[error("{}: mode {mode:o} lets group or other users in; a store needs 0700 directories and 0600 files", path.display())]
    Permissions {
        /// The directory or file.
        path: PathBuf,
        /// Its permission bits.
        mode: u32,
    },
    /// Another opener holds the lock.
    #[error("store {}: locked by another opener", .0.display())]
    Locked(PathBuf),
    /// A read or open failed.
    #[error("{}: {reason}", path.display())]
    Io {
        /// The file.
        path: PathBuf,
        /// The error.
        reason: String,
    },
    /// A file does not hold what this crate writes.
    #[error("{}: unreadable record ({reason})", path.display())]
    Corrupt {
        /// The file.
        path: PathBuf,
        /// The error.
        reason: String,
    },
    /// The save stopped before the rename; the record was not replaced.
    #[error("{}: not saved ({reason}); the record was not replaced", path.display())]
    NotSaved {
        /// The record.
        path: PathBuf,
        /// The error.
        reason: String,
    },
    /// The rename failed; whether the record was replaced is not known.
    #[error("{}: the rename failed ({reason}); whether the record now holds the new value is not known. Nothing was undone; open the store again", path.display())]
    RenameFailed {
        /// The record.
        path: PathBuf,
        /// The error.
        reason: String,
    },
    /// The rename succeeded but the directory sync failed; a crash may lose the new record.
    #[error("{}: replaced, but not known to be durable ({reason})", path.display())]
    NotDurable {
        /// The record.
        path: PathBuf,
        /// The error.
        reason: String,
    },
    /// An earlier rename failed; nothing more is saved until the store is opened again.
    #[error("an earlier save's rename failed; open the store again before saving")]
    Unsettled,
}

/// Where [`RecordDir::save_with`] fails on purpose. A test hook; the last two let the real
/// call run first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SaveFault {
    /// After the temporary file was written and synced, before the rename.
    BeforeRename,
    /// The rename reports an error and does not run.
    RenameFails,
    /// The rename runs and replaces the record, then reports an error anyway.
    RenameFailsAfterReplacing,
    /// The rename succeeds; the directory sync runs and then reports an error.
    AfterRename,
}

/// An open record directory. The lock is held for as long as this value lives.
pub struct RecordDir {
    root: PathBuf,
    records: PathBuf,
    lock: File,
    unsettled: AtomicBool,
}

const MARKER: &str = "store.json";

impl RecordDir {
    /// Creates a new store holding `marker`. Refuses an existing directory.
    pub fn create<M: Serialize>(root: &Path, marker: &M) -> Result<(), StoreError> {
        match create_private_dir(root) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                return Err(StoreError::AlreadyExists(root.to_path_buf()))
            }
            Err(e) => return Err(io_err(root, e)),
        }
        let records = root.join("records");
        create_private_dir(&records).map_err(|e| io_err(&records, e))?;
        let dir = Self::lock(root, true)?;
        write_synced(&root.join(MARKER), marker, None)?;
        sync_dir(root).map_err(|e| io_err(root, e))?;
        if let Some(parent) = root.parent().filter(|p| !p.as_os_str().is_empty()) {
            sync_dir(parent).map_err(|e| io_err(parent, e))?;
        }
        drop(dir);
        Ok(())
    }

    /// Takes the lock, then reads the marker. Creates nothing: a missing lock file is
    /// [`StoreError::Missing`].
    pub fn open<M: DeserializeOwned>(root: &Path) -> Result<(Self, M), StoreError> {
        if !root.is_dir() {
            return Err(StoreError::Missing(root.to_path_buf()));
        }
        check_private(root, &fs::metadata(root).map_err(|e| io_err(root, e))?)?;
        let dir = Self::lock(root, false)?;
        // The store owns the lock before anything is read, so a failed read unlocks too.
        let marker = match read_json(&root.join(MARKER))? {
            Some(m) => m,
            None => return Err(StoreError::Missing(root.to_path_buf())),
        };
        if !dir.records.is_dir() {
            return Err(StoreError::Missing(dir.records.clone()));
        }
        let records_meta = fs::metadata(&dir.records).map_err(|e| io_err(&dir.records, e))?;
        check_private(&dir.records, &records_meta)?;
        Ok((dir, marker))
    }

    /// Opens and locks `root/lock`. Only `create` makes the file; without it a missing lock
    /// file is [`StoreError::Missing`].
    fn lock(root: &Path, create: bool) -> Result<Self, StoreError> {
        let path = root.join("lock");
        let mut options = OpenOptions::new();
        options.create(create).truncate(false).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let lock = match options.open(&path) {
            Ok(lock) => lock,
            Err(e) if !create && e.kind() == std::io::ErrorKind::NotFound => {
                return Err(StoreError::Missing(path))
            }
            Err(e) => return Err(io_err(&path, e)),
        };
        check_private(&path, &lock.metadata().map_err(|e| io_err(&path, e))?)?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Err(StoreError::Locked(root.to_path_buf())),
            Err(TryLockError::Error(e)) => return Err(io_err(&path, e)),
        }
        Ok(Self {
            root: root.to_path_buf(),
            records: root.join("records"),
            lock,
            unsettled: AtomicBool::new(false),
        })
    }

    /// The store directory.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The path of record `name`.
    pub fn record_path(&self, name: &str) -> PathBuf {
        self.records.join(format!("{name}.json"))
    }

    /// Reads record `name`; `None` if it does not exist and the records directory does.
    pub fn load<T: DeserializeOwned>(&self, name: &str) -> Result<Option<T>, StoreError> {
        let record = read_json(&self.record_path(name))?;
        if record.is_none() && !self.records.is_dir() {
            return Err(StoreError::Missing(self.records.clone()));
        }
        Ok(record)
    }

    /// Writes record `name`; see the module docs for the commit point.
    pub fn save<T: Serialize>(&self, name: &str, value: &T) -> Result<(), StoreError> {
        self.save_with(name, value, None)
    }

    /// [`save`](Self::save), failing on purpose at `fault`. A test hook.
    pub fn save_with<T: Serialize>(
        &self,
        name: &str,
        value: &T,
        fault: Option<SaveFault>,
    ) -> Result<(), StoreError> {
        if self.unsettled.load(Ordering::SeqCst) {
            return Err(StoreError::Unsettled);
        }
        let result = write_synced(&self.record_path(name), value, fault);
        if matches!(result, Err(StoreError::RenameFailed { .. })) {
            self.unsettled.store(true, Ordering::SeqCst);
        }
        result
    }

    /// Syncs record `name` and the records directory, so that a record the caller is about to
    /// act on is durable even if the save that wrote it ended in [`StoreError::NotDurable`].
    pub fn ensure_durable(&self, name: &str) -> Result<(), StoreError> {
        let path = self.record_path(name);
        let not_durable = |e: std::io::Error| StoreError::NotDurable {
            path: path.clone(),
            reason: e.to_string(),
        };
        File::open(&path)
            .and_then(|f| f.sync_all())
            .map_err(not_durable)?;
        sync_dir(&self.records).map_err(not_durable)
    }
}

impl Drop for RecordDir {
    /// Releases the lock explicitly, as the sidecar's state store does: a descriptor copy in a
    /// child that another thread is starting can keep a lock alive past close.
    fn drop(&mut self) {
        let _ = self.lock.unlock();
    }
}

fn io_err(path: &Path, e: std::io::Error) -> StoreError {
    StoreError::Io {
        path: path.to_path_buf(),
        reason: e.to_string(),
    }
}

fn create_private_dir(path: &Path) -> std::io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)
}

/// Refuses a directory or file that group or other users can access (Unix only).
pub(crate) fn check_private(path: &Path, meta: &fs::Metadata) -> Result<(), StoreError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(StoreError::Permissions {
                path: path.to_path_buf(),
                mode,
            });
        }
    }
    #[cfg(not(unix))]
    let _ = (path, meta);
    Ok(())
}

fn sync_dir(dir: &Path) -> std::io::Result<()> {
    File::open(dir).and_then(|d| d.sync_all())
}

fn read_json<T: DeserializeOwned>(path: &Path) -> Result<Option<T>, StoreError> {
    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(io_err(path, e)),
    };
    check_private(path, &file.metadata().map_err(|e| io_err(path, e))?)?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(|e| io_err(path, e))?;
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|e| StoreError::Corrupt {
            path: path.to_path_buf(),
            reason: e.to_string(),
        })
}

fn write_synced<T: Serialize>(
    path: &Path,
    value: &T,
    fault: Option<SaveFault>,
) -> Result<(), StoreError> {
    let not_saved = |reason: String| StoreError::NotSaved {
        path: path.to_path_buf(),
        reason,
    };
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    let tmp_err = |e: std::io::Error| not_saved(format!("{}: {e}", tmp.display()));
    let mut bytes = serde_json::to_vec_pretty(value).map_err(|e| not_saved(e.to_string()))?;
    bytes.push(b'\n');
    let mut options = OpenOptions::new();
    options.create(true).truncate(true).write(true);
    #[cfg(unix)]
    {
        // Client records hold secret credential state.
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut f = options.open(&tmp).map_err(tmp_err)?;
    // `mode` applies only when the file is created; a stale temporary file keeps its bits.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        f.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(tmp_err)?;
    }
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
        _ => fs::rename(&tmp, path),
    };
    let renamed = match (renamed, fault) {
        (Ok(()), Some(SaveFault::RenameFailsAfterReplacing)) => Err(std::io::Error::other(
            "injected rename failure after the record was replaced",
        )),
        (r, _) => r,
    };
    renamed.map_err(|e| StoreError::RenameFailed {
        path: path.to_path_buf(),
        reason: e.to_string(),
    })?;
    // Commit point: from here on the file holds the new record.
    let synced = match path.parent().filter(|d| !d.as_os_str().is_empty()) {
        Some(dir) => sync_dir(dir),
        None => Ok(()),
    };
    let synced = match (synced, fault) {
        (Ok(()), Some(SaveFault::AfterRename)) => Err(std::io::Error::other(
            "injected failure of the directory sync",
        )),
        (r, _) => r,
    };
    synced.map_err(|e| StoreError::NotDurable {
        path: path.to_path_buf(),
        reason: e.to_string(),
    })
}
