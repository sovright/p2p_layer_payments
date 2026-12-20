//! The provider side: a mock-confirmed payment authorises one top-up of a credential by the
//! invoiced credits.
//!
//! The Moderator issues every credential with balance 0 (its configured `initial_balance`);
//! the credits arrive as one top-up. Per purchase:
//!
//! 1. **Issue** ([`CreditIssuer::issue`]): the invoice must verify, name this Moderator
//!    ([`crate::mapping`]) and name the caller's NodeId as its client ([`CallerContext`]); the
//!    purchase must not be topped up yet; the payment source must report
//!    [`PaymentStatus::Confirmed`] for the invoiced amount. The answer is a zero-balance credential. Nothing is
//!    recorded: a zero-balance credential carries no value, so issuing another one for the
//!    same purchase gives nothing away.
//! 2. **Challenge** ([`CreditIssuer::challenge`]): spend 0, `max_top_up` = the invoiced
//!    credits, binding = [`mapping::top_up_binding`]. guac makes the binding part of an
//!    authenticated spend context that changes every 30 seconds; a presentation is accepted
//!    in the window it was made for and the next one.
//! 3. **Top up** ([`CreditIssuer::top_up`]): the client presents its zero-balance credential.
//!    The provider cannot see the balance: any valid credential of this Moderator verifies
//!    under the spend-0 challenge and gets the invoiced credits added. With no record yet, the
//!    payment is checked again
//!    and the presentation is verified against that challenge, so a presentation made for
//!    another purchase, amount or Moderator never takes the purchase. Its nullifier must not
//!    be recorded for another purchase. The nullifier marker is saved, then the answer is
//!    saved in the purchase's [`TopUpRecord`], and only then released.
//!
//! On a later top-up call for the same purchase:
//! - the same presentation gets the stored answer, byte for byte;
//! - any other presentation, or another signed invoice for the purchase, is refused;
//! - a record made under another Moderator key is refused ([`IssueError::ModeratorKeyChanged`]).
//!
//! A presentation that reaches the provider after its window is refused by guac **before**
//! anything is recorded. The client then holds a spent zero-balance credential and starts
//! again from step 1 ([`crate::client::CreditClient::restart`]); no credits are lost.
//!
//! The payment source is asked only while the purchase has no record; after that the record
//! is the authorisation. What a reorg should do to a recorded purchase is not decided here.
//!
//! Every record is synced ([`RecordDir::ensure_durable`]) before an answer is released from it
//! or a top-up goes on from it, so a record left by a save that ended in
//! [`StoreError::NotDurable`] is made durable first. Refusals (`AlreadyToppedUp`,
//! `NullifierUsed`, a record that does not match) may read a record without syncing it; they
//! release nothing.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use guac::protocol::{
    CredentialChallenge, CredentialNullifier, CredentialPresentation, CredentialRequest,
    CredentialResponse, CredentialUpdate,
};
use guac::url::Url;
use guac::vole_mole::act::ISSUE_KEY_BYTES;
use guac::{EndorsementPolicy, Moderator, ModeratorConfig};
use paid_services_types::codec::Network;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::mapping::{self, CreditOffer, Expected, MappingError};
use crate::payment::{PaymentSource, PaymentStatus};
use crate::store::{RecordDir, SaveFault, StoreError};

/// Format number of provider records and of the provider store marker. Version 2: top-up
/// records on upstream guac (version 1 held issuance records on the older guac).
pub const FORMAT: u32 = 2;
const ROLE: &str = "provider";
const PRESENTATION_DOMAIN: &[u8] = b"paid-services-mole/v2/presentation";
const NULLIFIER_PREFIX: &str = "nullifier-";

/// The result retention guac requires of a Moderator configuration (it refuses 0). In guac it
/// only sets the expiry of verified-presentation results, which this crate does not use; it is
/// not part of the key id or the credential context.
pub const RESULT_RETENTION_SECONDS: u64 = 3_600;

/// The durable record of one purchase's top-up. Written once, when the answer is made.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TopUpRecord {
    /// [`FORMAT`].
    pub format: u32,
    /// Hex purchase id.
    pub purchase_id: String,
    /// Hex SHA-256 of the signed invoice.
    pub invoice_digest: String,
    /// Credits topped up for the purchase.
    pub credits: u64,
    /// Hex `key_id` of the Moderator that made the answer.
    pub moderator_key_id: String,
    /// Hex [`presentation_digest`] of the presentation the answer is for.
    pub presentation_digest: String,
    /// Hex nullifier of the presented zero-balance credential.
    pub nullifier: String,
    /// Hex answer bytes (a guac credential update).
    pub update: String,
}

/// The durable claim of one presented nullifier by one purchase.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NullifierRecord {
    /// [`FORMAT`].
    pub format: u32,
    /// Hex nullifier.
    pub nullifier: String,
    /// Hex purchase id that presented it.
    pub purchase_id: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Marker {
    format: u32,
    role: String,
    moderator_key_id: String,
}

/// SHA-256 over a domain and the presentation bytes, length-prefixed.
pub fn presentation_digest(presentation: &CredentialPresentation) -> [u8; 32] {
    let bytes = presentation.to_bytes();
    let mut h = Sha256::new();
    h.update(PRESENTATION_DOMAIN);
    h.update((bytes.len() as u64).to_be_bytes());
    h.update(&bytes);
    h.finalize().into()
}

/// A simulated crash point. [`CreditIssuer::top_up_with`] returns
/// [`IssueError::SimulatedCrash`] there; the test then drops the issuer and opens the store
/// again, as a restarted process would. It does not kill a process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CrashPoint {
    /// After the nullifier marker was saved, before the top-up record was saved.
    AfterNullifier,
    /// After the top-up record was saved, before the answer was returned (a lost answer).
    AfterRecord,
}

/// Faults for [`CreditIssuer::top_up_with`]. A test hook.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Fault {
    /// Fault in the save of the nullifier marker.
    pub nullifier_save: Option<SaveFault>,
    /// Fault in the save of the top-up record.
    pub record_save: Option<SaveFault>,
    /// Simulated crash.
    pub crash: Option<CrashPoint>,
}

/// Why the provider did not answer.
#[derive(Debug, thiserror::Error)]
pub enum IssueError {
    /// The invoice does not authorise credits from this Moderator.
    #[error(transparent)]
    Invoice(#[from] MappingError),
    /// The invoice names another client than the caller's NodeId.
    #[error("the invoice is for another client NodeId than the caller's")]
    CallerMismatch,
    /// The payment source does not confirm the purchase.
    #[error("purchase not paid: the payment source reports {0:?}")]
    NotPaid(PaymentStatus),
    /// The confirmed amount is not the invoiced amount.
    #[error("the payment source confirms {paid} zat, the invoice asks {invoiced} zat")]
    AmountMismatch {
        /// Confirmed.
        paid: u64,
        /// Invoiced.
        invoiced: u64,
    },
    /// The purchase is already topped up; no new zero-balance credential is issued for it.
    #[error("this purchase is already topped up")]
    AlreadyToppedUp,
    /// The purchase is topped up for another presentation.
    #[error("this purchase is topped up for another presentation")]
    PresentationMismatch,
    /// The presented credential's nullifier is recorded for another purchase.
    #[error("this credential was already presented for another purchase")]
    NullifierUsed,
    /// The purchase's record was made for another signed invoice.
    #[error("this purchase's record was made for another signed invoice")]
    InvoiceMismatch,
    /// The store or record was made under another Moderator key. Nothing is answered under the
    /// current key in its place.
    #[error("made under Moderator key {recorded}, but the Moderator now has key {current}; not answering under the new key")]
    ModeratorKeyChanged {
        /// Hex key id in the store or record.
        recorded: String,
        /// Hex key id of the Moderator now.
        current: String,
    },
    /// guac refused the request or presentation, or failed to make the top-up. A presentation
    /// refused at verification (for example one past its window) records nothing and does not
    /// take the purchase. A top-up that fails after the nullifier claim leaves that claim, for
    /// this purchase; a retry goes on from it.
    #[error("Moderator: {0}")]
    Moderator(guac::Error),
    /// The store failed; see [`StoreError`] for which side of the commit point.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// A record does not hold what this crate writes.
    #[error("record {path}: {reason}")]
    Record {
        /// The record file.
        path: PathBuf,
        /// What is wrong.
        reason: String,
    },
    /// A simulated crash ([`Fault::crash`]).
    #[error("simulated crash at {0:?}")]
    SimulatedCrash(CrashPoint),
    /// The Moderator is configured in a way this prototype does not handle.
    #[error("configuration: {0}")]
    Configuration(&'static str),
}

/// Why a Moderator key file could not be made or read.
#[derive(Debug, thiserror::Error)]
pub enum KeyFileError {
    /// No key file. A new key is never made in its place: every credential and record made
    /// under the old key would stop working.
    #[error("Moderator key file {}: missing; not making a new key in its place", .0.display())]
    Missing(PathBuf),
    /// [`create_moderator_key`] found a file there. That file is left as it is.
    #[error("Moderator key file {}: already exists", .0.display())]
    AlreadyExists(PathBuf),
    /// [`create_moderator_key`] stopped before the key was linked into place: nothing was
    /// published at `path`. Its temporary file was removed, unless `reason` says otherwise.
    #[error("Moderator key file {}: not made ({reason}); nothing was published there", path.display())]
    NotPublished {
        /// The key file.
        path: PathBuf,
        /// What failed.
        reason: String,
    },
    /// Linking the key into place failed with an error other than "exists": whether `path`
    /// now holds the new key is not known. Nothing at `path` was removed.
    #[error("Moderator key file {}: linking the key into place failed ({reason}); whether it now holds the new key is not known. Nothing there was removed; load it to check", path.display())]
    PublishUnknown {
        /// The key file.
        path: PathBuf,
        /// What failed.
        reason: String,
    },
    /// The whole key is at `path` (the link succeeded), but removing the temporary name or
    /// syncing the directory failed afterwards, so a crash may still lose it.
    #[error("Moderator key file {}: in place, but not known to be durable ({reason})", path.display())]
    NotDurable {
        /// The key file.
        path: PathBuf,
        /// What failed.
        reason: String,
    },
    /// The file is not an [`ISSUE_KEY_BYTES`]-byte key (for example one cut short by an
    /// earlier version, or written by something else).
    #[error("Moderator key file {}: not a {ISSUE_KEY_BYTES}-byte key", .0.display())]
    Malformed(PathBuf),
    /// Group or other users can access the key file (Unix).
    #[error("Moderator key file {}: mode {:o} lets group or other users in; expected 0600", .0.display(), .1)]
    Permissions(PathBuf, u32),
    /// Another I/O error.
    #[error("Moderator key file {}: {}", .0.display(), .1)]
    Io(PathBuf, String),
    /// guac refused the configuration.
    #[error("Moderator: {0}")]
    Moderator(guac::Error),
}

/// Where [`create_moderator_key_with`] fails on purpose. A test hook.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyFault {
    /// Half the key is written to the temporary file, then the write reports an error.
    PartialWrite,
    /// The temporary file is written and synced, then an error is reported before the link.
    BeforeLink,
    /// The key is linked into place and the directory synced, then an error is reported.
    AfterLink,
}

static KEY_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Makes a new Moderator key (balance-0 issuance, no endorsements required) and publishes its
/// secret at `path`, which must not exist. Mode 0600 on Unix.
///
/// The key is written in full to a new temporary file next to `path` and synced, then hard
/// linked to `path`. **The link is the commit point**: it is atomic and fails if `path`
/// exists, so a key made by someone else is never replaced and a reader finds either no file
/// or the whole key. Then the temporary name is removed and the directory synced.
/// - Stopped before the link: [`KeyFileError::NotPublished`]; nothing is at `path`.
/// - `path` exists: [`KeyFileError::AlreadyExists`]; that file is left as it is.
/// - The link fails otherwise: [`KeyFileError::PublishUnknown`].
/// - After the link: [`KeyFileError::NotDurable`]; the whole key is at `path`.
///
/// Only this call's own temporary file (`NAME.tmp.PID.N`) is ever removed. A crash can leave
/// one behind; it is never read as the key. The filesystem must support hard links.
pub fn create_moderator_key(
    path: &Path,
    endpoint: Url,
    context: Vec<u8>,
) -> Result<Moderator, KeyFileError> {
    create_moderator_key_with(path, endpoint, context, None)
}

/// [`create_moderator_key`], failing on purpose at `fault`. A test hook.
pub fn create_moderator_key_with(
    path: &Path,
    endpoint: Url,
    context: Vec<u8>,
    fault: Option<KeyFault>,
) -> Result<Moderator, KeyFileError> {
    let moderator = Moderator::generate(
        endpoint.as_str(),
        context,
        0,
        EndorsementPolicy::NotRequired,
        RESULT_RETENTION_SECONDS,
    )
    .map_err(KeyFileError::Moderator)?;
    let secret = moderator.to_secret_bytes();
    let (tmp, mut file) = new_key_tmp(path)?;
    let written = match fault {
        Some(KeyFault::PartialWrite) => {
            file.write_all(&secret[..ISSUE_KEY_BYTES / 2])
                .and_then(|()| {
                    Err(std::io::Error::other(
                        "injected failure halfway through the write",
                    ))
                })
        }
        _ => file
            .write_all(&secret[..])
            .and_then(|()| file.sync_all())
            .and_then(|()| match fault {
                Some(KeyFault::BeforeLink) => {
                    Err(std::io::Error::other("injected failure before the link"))
                }
                _ => Ok(()),
            }),
    };
    drop(file);
    if let Err(e) = written {
        return Err(KeyFileError::NotPublished {
            path: path.to_path_buf(),
            reason: discard_tmp(&tmp, format!("{}: {e}", tmp.display())),
        });
    }
    if let Err(e) = std::fs::hard_link(&tmp, path) {
        let exists = e.kind() == std::io::ErrorKind::AlreadyExists;
        // Removing the temporary name never touches `path`: a link made there keeps the data.
        return Err(match (exists, std::fs::remove_file(&tmp)) {
            (true, Ok(())) => KeyFileError::AlreadyExists(path.to_path_buf()),
            (true, Err(r)) => KeyFileError::NotPublished {
                path: path.to_path_buf(),
                reason: format!(
                    "{e}; removing the temporary file {} also failed ({r}); it is left behind",
                    tmp.display()
                ),
            },
            (false, removed) => KeyFileError::PublishUnknown {
                path: path.to_path_buf(),
                reason: tmp_outcome(&tmp, e.to_string(), removed),
            },
        });
    }
    // Commit point: `path` holds the whole key.
    let mut problems = Vec::new();
    if let Err(e) = std::fs::remove_file(&tmp) {
        problems.push(format!(
            "removing the temporary file {}: {e}",
            tmp.display()
        ));
    }
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        if let Err(e) = File::open(dir).and_then(|d| d.sync_all()) {
            problems.push(format!("syncing {}: {e}", dir.display()));
        }
    }
    if fault == Some(KeyFault::AfterLink) {
        problems.push("injected failure after the link".into());
    }
    if !problems.is_empty() {
        return Err(KeyFileError::NotDurable {
            path: path.to_path_buf(),
            reason: problems.join("; "),
        });
    }
    Ok(moderator)
}

/// A temporary file next to `path` that this call created (never an existing one), mode 0600.
fn new_key_tmp(path: &Path) -> Result<(PathBuf, File), KeyFileError> {
    let not_published = |reason: String| KeyFileError::NotPublished {
        path: path.to_path_buf(),
        reason,
    };
    let name = path
        .file_name()
        .ok_or_else(|| not_published("the path has no file name".into()))?;
    // A name taken by a file left from an earlier process with the same id is skipped.
    for _ in 0..16 {
        let mut tmp_name = name.to_owned();
        tmp_name.push(format!(
            ".tmp.{}.{}",
            std::process::id(),
            KEY_TMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let tmp = path.with_file_name(tmp_name);
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&tmp) {
            Ok(file) => return Ok((tmp, file)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(not_published(format!("{}: {e}", tmp.display()))),
        }
    }
    Err(not_published("no unused temporary file name".into()))
}

/// Removes this call's temporary file; `reason`, plus a note if that failed.
fn discard_tmp(tmp: &Path, reason: String) -> String {
    tmp_outcome(tmp, reason, std::fs::remove_file(tmp))
}

fn tmp_outcome(tmp: &Path, reason: String, removed: std::io::Result<()>) -> String {
    match removed {
        Ok(()) => reason,
        Err(e) => format!(
            "{reason}; removing the temporary file {} also failed ({e}); it is left behind",
            tmp.display()
        ),
    }
}

/// Reads the Moderator key at `path`. A missing file is [`KeyFileError::Missing`].
pub fn load_moderator(
    path: &Path,
    endpoint: Url,
    context: Vec<u8>,
) -> Result<Moderator, KeyFileError> {
    use std::io::Read;
    let io = |e: std::io::Error| KeyFileError::Io(path.to_path_buf(), e.to_string());
    let mut file = std::fs::File::open(path).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => KeyFileError::Missing(path.to_path_buf()),
        _ => io(e),
    })?;
    match crate::store::check_private(path, &file.metadata().map_err(io)?) {
        Err(StoreError::Permissions { mode, .. }) => {
            return Err(KeyFileError::Permissions(path.to_path_buf(), mode))
        }
        other => other.map_err(|e| KeyFileError::Io(path.to_path_buf(), e.to_string()))?,
    }
    let mut bytes = guac::zeroize::Zeroizing::new(Vec::new());
    file.read_to_end(&mut bytes).map_err(io)?;
    let secret: &[u8; ISSUE_KEY_BYTES] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| KeyFileError::Malformed(path.to_path_buf()))?;
    moderator_from_secret(secret, &endpoint, context).map_err(KeyFileError::Moderator)
}

/// The Moderator this crate runs for a key seed: balance-0 issuance, no endorsements,
/// [`RESULT_RETENTION_SECONDS`].
pub fn moderator_from_secret(
    secret: &[u8; ISSUE_KEY_BYTES],
    endpoint: &Url,
    context: Vec<u8>,
) -> Result<Moderator, guac::Error> {
    Moderator::from_secret(
        secret,
        endpoint.as_str(),
        context,
        0,
        EndorsementPolicy::NotRequired,
        RESULT_RETENTION_SECONDS,
    )
}

/// The peer the transport has authenticated, as the caller of the provider states it.
///
/// **This is not authentication.** Nothing here proves the NodeId: the caller vouches that its
/// transport (in Zakura, the TLS-authenticated P2P session) established it, as the mock node's
/// configured NodeId stands in for a TLS-proven one in the sidecar prototype. Without such a
/// transport, anyone who can call the provider can claim any NodeId, so using this crate
/// without a trusted caller context is only a controlled local experiment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CallerContext {
    node_id: [u8; 32],
}

impl CallerContext {
    /// A context for `node_id`, which the caller states its transport authenticated.
    pub fn from_authenticated_transport(node_id: [u8; 32]) -> Self {
        Self { node_id }
    }

    /// The caller's NodeId.
    pub fn node_id(&self) -> [u8; 32] {
        self.node_id
    }
}

/// What the provider expects of every invoice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProviderSettings {
    /// Network.
    pub network: Network,
    /// The pinned invoice issuer key.
    pub issuer_key: [u8; 32],
    /// This provider's NodeId.
    pub provider_node_id: [u8; 32],
}

/// The provider: Moderator, payment source and durable top-up records.
pub struct CreditIssuer<P> {
    moderator: Moderator,
    expected: Expected,
    payments: P,
    store: RecordDir,
    serial: Mutex<()>,
}

impl<P: PaymentSource> CreditIssuer<P> {
    /// Creates a provider store for `moderator`. Refuses an existing directory.
    pub fn create_store(dir: &Path, moderator: &ModeratorConfig) -> Result<(), IssueError> {
        RecordDir::create(
            dir,
            &Marker {
                format: FORMAT,
                role: ROLE.into(),
                moderator_key_id: hex::encode(moderator.key_id()),
            },
        )?;
        Ok(())
    }

    /// Opens the provider store at `dir`. Refuses a store made for another Moderator key, and
    /// a Moderator that requires endorsements or issues a non-zero balance.
    pub fn open(
        dir: &Path,
        moderator: Moderator,
        settings: ProviderSettings,
        payments: P,
    ) -> Result<Self, IssueError> {
        check_moderator(moderator.configuration())?;
        let (store, marker): (RecordDir, Marker) = RecordDir::open(dir)?;
        let marker_path = dir.join("store.json");
        if marker.format != FORMAT || marker.role != ROLE {
            return Err(IssueError::Record {
                path: marker_path,
                reason: format!("format {} role {:?}", marker.format, marker.role),
            });
        }
        let current = hex::encode(moderator.configuration().key_id());
        if marker.moderator_key_id != current {
            return Err(IssueError::ModeratorKeyChanged {
                recorded: marker.moderator_key_id,
                current,
            });
        }
        Ok(Self {
            moderator,
            expected: Expected {
                network: settings.network,
                issuer_key: settings.issuer_key,
                provider_node_id: settings.provider_node_id,
                client_node_id: None,
            },
            payments,
            store,
            serial: Mutex::new(()),
        })
    }

    /// The Moderator's public configuration, which the client needs.
    pub fn configuration(&self) -> &ModeratorConfig {
        self.moderator.configuration()
    }

    /// The record of `purchase_id`, if any.
    pub fn record(&self, purchase_id: &[u8; 16]) -> Result<Option<TopUpRecord>, IssueError> {
        Ok(self.store.load(&hex::encode(purchase_id))?)
    }

    /// The claim of `nullifier`, if any.
    pub fn nullifier_record(
        &self,
        nullifier: &CredentialNullifier,
    ) -> Result<Option<NullifierRecord>, IssueError> {
        Ok(self.store.load(&nullifier_name(&hex::encode(nullifier)))?)
    }

    /// Step 1: answers `request` with a zero-balance credential for the paid purchase that
    /// `signed_invoice` names. Records nothing.
    pub fn issue(
        &self,
        caller: &CallerContext,
        signed_invoice: &[u8],
        request: &CredentialRequest,
        now: u64,
    ) -> Result<CredentialResponse, IssueError> {
        let _serial = self.serial.lock().unwrap_or_else(|e| e.into_inner());
        let offer = self.check_caller_invoice(caller, signed_invoice)?;
        if self
            .store
            .load::<TopUpRecord>(&hex::encode(offer.purchase_id))?
            .is_some()
        {
            return Err(IssueError::AlreadyToppedUp);
        }
        self.check_payment(&offer)?;
        let issuance = self
            .moderator
            .prepare_issuance(request, now)
            .map_err(IssueError::Moderator)?;
        if issuance.replay_id().is_some() {
            return Err(IssueError::Configuration(
                "the Moderator returned an endorsement replay id",
            ));
        }
        Ok(issuance.into_response())
    }

    /// Step 2: the top-up challenge for the purchase `signed_invoice` names.
    pub fn challenge(
        &self,
        caller: &CallerContext,
        signed_invoice: &[u8],
        now: u64,
    ) -> Result<CredentialChallenge, IssueError> {
        let offer = self.check_caller_invoice(caller, signed_invoice)?;
        self.moderator
            .challenge(0, offer.credits, &mapping::top_up_binding(&offer), now)
            .map_err(IssueError::Moderator)
    }

    /// Step 3: tops up the presented credential by the invoiced credits.
    ///
    /// The provider cannot see a presented credential's balance. The client presents the
    /// zero-balance credential of step 1, but any valid credential of this Moderator verifies
    /// under a spend-0 challenge, and then gets the invoiced credits added to what it holds.
    pub fn top_up(
        &self,
        caller: &CallerContext,
        signed_invoice: &[u8],
        presentation: &CredentialPresentation,
        now: u64,
    ) -> Result<CredentialUpdate, IssueError> {
        self.top_up_with(caller, signed_invoice, presentation, now, Fault::default())
    }

    /// [`top_up`](Self::top_up) with injected faults. A test hook.
    pub fn top_up_with(
        &self,
        caller: &CallerContext,
        signed_invoice: &[u8],
        presentation: &CredentialPresentation,
        now: u64,
        fault: Fault,
    ) -> Result<CredentialUpdate, IssueError> {
        // One purchase decision at a time in this process; the store lock keeps other
        // processes out, so a load followed by a save is not raced by another writer.
        let _serial = self.serial.lock().unwrap_or_else(|e| e.into_inner());
        let offer = self.check_caller_invoice(caller, signed_invoice)?;
        let digest = hex::encode(presentation_digest(presentation));
        let name = hex::encode(offer.purchase_id);
        if let Some(record) = self.store.load::<TopUpRecord>(&name)? {
            self.check_record(&name, &record, &offer, &digest)?;
            self.store.ensure_durable(&name)?;
            return self.stored_update(&name, &record);
        }
        self.check_payment(&offer)?;
        // Verified before anything is saved: a presentation for another purchase, amount or
        // window cannot take the purchase or a nullifier.
        let verified = self
            .moderator
            .verify(
                presentation,
                0,
                offer.credits,
                &mapping::top_up_binding(&offer),
                now,
            )
            .map_err(IssueError::Moderator)?;
        let nullifier = hex::encode(verified.nullifier());
        let claim_name = nullifier_name(&nullifier);
        match self.store.load::<NullifierRecord>(&claim_name)? {
            Some(claim) => {
                if claim.format != FORMAT || claim.nullifier != nullifier {
                    return Err(IssueError::Record {
                        path: self.store.record_path(&claim_name),
                        reason: format!("format {} nullifier {}", claim.format, claim.nullifier),
                    });
                }
                if claim.purchase_id != name {
                    return Err(IssueError::NullifierUsed);
                }
                // Left by an earlier call for this purchase that stopped before its record.
                self.store.ensure_durable(&claim_name)?;
            }
            None => {
                let claim = NullifierRecord {
                    format: FORMAT,
                    nullifier: nullifier.clone(),
                    purchase_id: name.clone(),
                };
                self.store
                    .save_with(&claim_name, &claim, fault.nullifier_save)?;
                if fault.crash == Some(CrashPoint::AfterNullifier) {
                    return Err(IssueError::SimulatedCrash(CrashPoint::AfterNullifier));
                }
            }
        }
        let acceptance = self
            .moderator
            .refund(verified, offer.credits)
            .map_err(IssueError::Moderator)?;
        let update = acceptance
            .record()
            .update()
            .cloned()
            .ok_or(IssueError::Configuration(
                "guac made a refund without an update",
            ))?;
        let record = TopUpRecord {
            format: FORMAT,
            purchase_id: name.clone(),
            invoice_digest: hex::encode(offer.invoice_digest),
            credits: offer.credits,
            moderator_key_id: hex::encode(self.configuration().key_id()),
            presentation_digest: digest,
            nullifier,
            update: hex::encode(update.to_bytes()),
        };
        self.store.save_with(&name, &record, fault.record_save)?;
        if fault.crash == Some(CrashPoint::AfterRecord) {
            return Err(IssueError::SimulatedCrash(CrashPoint::AfterRecord));
        }
        Ok(update)
    }

    fn check_caller_invoice(
        &self,
        caller: &CallerContext,
        signed_invoice: &[u8],
    ) -> Result<CreditOffer, IssueError> {
        let expected = Expected {
            client_node_id: Some(caller.node_id()),
            ..self.expected
        };
        match mapping::check_invoice(signed_invoice, &expected, self.configuration()) {
            Err(MappingError::Field {
                field: "client_node_id",
            }) => Err(IssueError::CallerMismatch),
            result => Ok(result?),
        }
    }

    fn check_payment(&self, offer: &CreditOffer) -> Result<(), IssueError> {
        match self.payments.status(&offer.purchase_id) {
            PaymentStatus::Confirmed { amount_zat } if amount_zat == offer.amount_zat => Ok(()),
            PaymentStatus::Confirmed { amount_zat } => Err(IssueError::AmountMismatch {
                paid: amount_zat,
                invoiced: offer.amount_zat,
            }),
            status => Err(IssueError::NotPaid(status)),
        }
    }

    fn check_record(
        &self,
        name: &str,
        record: &TopUpRecord,
        offer: &CreditOffer,
        digest: &str,
    ) -> Result<(), IssueError> {
        let bad = |reason: String| IssueError::Record {
            path: self.store.record_path(name),
            reason,
        };
        if record.format != FORMAT || record.purchase_id != name {
            return Err(bad(format!(
                "format {} purchase {}",
                record.format, record.purchase_id
            )));
        }
        if record.invoice_digest != hex::encode(offer.invoice_digest) {
            return Err(IssueError::InvoiceMismatch);
        }
        let current = hex::encode(self.configuration().key_id());
        if record.moderator_key_id != current {
            return Err(IssueError::ModeratorKeyChanged {
                recorded: record.moderator_key_id.clone(),
                current,
            });
        }
        if record.credits != offer.credits {
            return Err(bad(format!(
                "{} credits recorded, invoice says {}",
                record.credits, offer.credits
            )));
        }
        if record.presentation_digest != digest {
            return Err(IssueError::PresentationMismatch);
        }
        Ok(())
    }

    fn stored_update(
        &self,
        name: &str,
        record: &TopUpRecord,
    ) -> Result<CredentialUpdate, IssueError> {
        let bad = |reason: String| IssueError::Record {
            path: self.store.record_path(name),
            reason,
        };
        let bytes = hex::decode(&record.update).map_err(|e| bad(e.to_string()))?;
        CredentialUpdate::from_bytes(&bytes).map_err(|e| bad(e.to_string()))
    }
}

fn nullifier_name(nullifier_hex: &str) -> String {
    format!("{NULLIFIER_PREFIX}{nullifier_hex}")
}

/// Refuses a Moderator this prototype does not handle.
pub(crate) fn check_moderator(config: &ModeratorConfig) -> Result<(), IssueError> {
    if !matches!(config.endorsements(), EndorsementPolicy::NotRequired) {
        return Err(IssueError::Configuration(
            "only a Moderator that requires no endorsements is supported",
        ));
    }
    if config.initial_balance() != 0 {
        return Err(IssueError::Configuration(
            "only a Moderator that issues a zero balance is supported",
        ));
    }
    Ok(())
}
