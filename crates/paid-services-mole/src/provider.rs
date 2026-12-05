//! The provider side: a mock-confirmed payment authorises one credential issuance.
//!
//! Per purchase, a durable [`IssuanceRecord`] moves `bound(request) → issued(response)`:
//!
//! 1. The invoice must verify, name this Moderator ([`crate::mapping`]) and name the caller's
//!    NodeId as its client ([`CallerContext`]). A caller the invoice does not name is refused
//!    before any record is read or written, also for a purchase already issued.
//! 2. With no record yet, the payment source must report [`PaymentStatus::Confirmed`] for the
//!    invoiced amount. The request is then verified by
//!    [`PqModerator::prepare_issuance`] (so a malformed or invalid request never binds the
//!    purchase), and the record is saved as `bound` to that request's digest.
//! 3. The answer is saved as `issued`, and only then released.
//!
//! On a later call for the same purchase:
//! - the same request on an `issued` record gets the stored answer, byte for byte;
//! - the same request on a `bound` record (the answer was never released) is verified and
//!   answered again, then stored as `issued`. No answer was released before, so this does not
//!   depend on the VOLE-ACT answer being deterministic;
//! - any other request, or another signed invoice for the purchase, is refused;
//! - a record made under another Moderator key is refused ([`IssueError::ModeratorKeyChanged`]).
//!   No answer is made under the new key in its place.
//!
//! The payment source is asked only before the purchase is bound; after that the record is
//! the authorisation. What a reorg should do to a bound purchase is not decided here.
//!
//! Every record is synced ([`RecordDir::ensure_durable`]) before it is acted on, so a record
//! left by a save that ended in [`StoreError::NotDurable`] is made durable first.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use guac::pq::{
    PqCredentialRequest, PqEndorsementPolicy, PqModerator, PqModeratorChallenge, PqModeratorConfig,
};
use guac::protocol::CredentialResponse;
use guac::url::Url;
use guac::vole_in_rust::uov::SECRET_KEY_BYTES;
use paid_services_types::codec::Network;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::mapping::{self, CreditOffer, Expected, MappingError};
use crate::payment::{PaymentSource, PaymentStatus};
use crate::store::{RecordDir, SaveFault, StoreError};

/// Format number of provider records and of the provider store marker.
pub const FORMAT: u32 = 1;
const ROLE: &str = "provider";
const REQUEST_DOMAIN: &[u8] = b"paid-services-mole/v1/credential-request";

/// Where an issuance stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    /// The purchase is bound to one request; no answer has been released.
    Bound,
    /// The answer is stored and may be released.
    Issued,
}

/// The durable record of one purchase's issuance.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IssuanceRecord {
    /// [`FORMAT`].
    pub format: u32,
    /// Hex purchase id.
    pub purchase_id: String,
    /// Hex SHA-256 of the signed invoice.
    pub invoice_digest: String,
    /// Credits issued for the purchase.
    pub credits: u64,
    /// Hex `key_id` of the Moderator that bound the purchase.
    pub moderator_key_id: String,
    /// Hex [`request_digest`] of the bound request.
    pub request_digest: String,
    /// Where it stands.
    pub stage: Stage,
    /// Hex answer bytes; set when `stage` is `issued`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Marker {
    format: u32,
    role: String,
    moderator_key_id: String,
}

/// SHA-256 over a domain and the request's endorsement type, redemption and issuance bytes.
pub fn request_digest(request: &PqCredentialRequest) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(REQUEST_DOMAIN);
    h.update(request.endorsement_type().to_be_bytes());
    for part in [request.redemption(), request.issuance()] {
        h.update((part.len() as u64).to_be_bytes());
        h.update(part);
    }
    h.finalize().into()
}

/// A simulated crash point. [`CreditIssuer::handle_with`] returns
/// [`IssueError::SimulatedCrash`] there; the test then drops the issuer and opens the store
/// again, as a restarted process would. It does not kill a process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CrashPoint {
    /// After `bound` was saved, before `issued` was saved.
    AfterBind,
    /// After `issued` was saved, before the answer was returned (a lost answer).
    AfterIssued,
}

/// Faults for [`CreditIssuer::handle_with`]. A test hook.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Fault {
    /// Fault in the save of the `bound` record.
    pub bind_save: Option<SaveFault>,
    /// Fault in the save of the `issued` record.
    pub issued_save: Option<SaveFault>,
    /// Simulated crash.
    pub crash: Option<CrashPoint>,
}

/// Why the provider did not answer.
#[derive(Debug, thiserror::Error)]
pub enum IssueError {
    /// The invoice does not authorise a credential from this Moderator.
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
    /// The purchase is bound to another request.
    #[error("this purchase is bound to another credential request")]
    RequestMismatch,
    /// The purchase's record was made for another signed invoice.
    #[error("this purchase's record was made for another signed invoice")]
    InvoiceMismatch,
    /// The store or record was made under another Moderator key. Nothing is issued under the
    /// current key in its place.
    #[error("made under Moderator key {recorded}, but the Moderator now has key {current}; not issuing under the new key")]
    ModeratorKeyChanged {
        /// Hex key id in the store or record.
        recorded: String,
        /// Hex key id of the Moderator now.
        current: String,
    },
    /// The request carries an endorsement type other than "none".
    #[error("the request is not an issuance without endorsement")]
    EndorsementType,
    /// guac refused the request.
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
    /// The file is not a 32-byte key (for example one cut short by an earlier version, or
    /// written by something else).
    #[error("Moderator key file {}: not a {SECRET_KEY_BYTES}-byte key", .0.display())]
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

/// Makes a new Moderator key (no endorsements required) and publishes its secret at `path`,
/// which must not exist. Mode 0600 on Unix.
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
) -> Result<PqModerator, KeyFileError> {
    create_moderator_key_with(path, endpoint, context, None)
}

/// [`create_moderator_key`], failing on purpose at `fault`. A test hook.
pub fn create_moderator_key_with(
    path: &Path,
    endpoint: Url,
    context: Vec<u8>,
    fault: Option<KeyFault>,
) -> Result<PqModerator, KeyFileError> {
    let moderator = PqModerator::generate(endpoint, context, PqEndorsementPolicy::NotRequired)
        .map_err(KeyFileError::Moderator)?;
    let secret = moderator.to_secret_bytes();
    let (tmp, mut file) = new_key_tmp(path)?;
    let written = match fault {
        Some(KeyFault::PartialWrite) => {
            file.write_all(&secret[..SECRET_KEY_BYTES / 2])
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
) -> Result<PqModerator, KeyFileError> {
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
    let secret: &[u8; SECRET_KEY_BYTES] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| KeyFileError::Malformed(path.to_path_buf()))?;
    PqModerator::from_secret_bytes(secret, endpoint, context, PqEndorsementPolicy::NotRequired)
        .map_err(KeyFileError::Moderator)
}

/// The peer the transport has authenticated, as the caller of [`CreditIssuer::handle`] states
/// it.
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

/// The provider: Moderator, payment source and durable issuance records.
pub struct CreditIssuer<P> {
    moderator: PqModerator,
    expected: Expected,
    payments: P,
    store: RecordDir,
    serial: Mutex<()>,
}

impl<P: PaymentSource> CreditIssuer<P> {
    /// Creates a provider store for `moderator`. Refuses an existing directory.
    pub fn create_store(dir: &Path, moderator: &PqModeratorConfig) -> Result<(), IssueError> {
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

    /// Opens the provider store at `dir`. Refuses a store made for another Moderator key.
    pub fn open(
        dir: &Path,
        moderator: PqModerator,
        settings: ProviderSettings,
        payments: P,
    ) -> Result<Self, IssueError> {
        if !matches!(
            moderator.configuration().endorsements(),
            PqEndorsementPolicy::NotRequired
        ) {
            return Err(IssueError::Configuration(
                "only a Moderator that requires no endorsements is supported",
            ));
        }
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
    pub fn configuration(&self) -> &PqModeratorConfig {
        self.moderator.configuration()
    }

    /// The redemption challenge the client builds its request against.
    pub fn challenge(&self, now: u64) -> Result<PqModeratorChallenge, IssueError> {
        self.moderator
            .redemption_challenge(now)
            .map_err(IssueError::Moderator)
    }

    /// The record of `purchase_id`, if any.
    pub fn record(&self, purchase_id: &[u8; 16]) -> Result<Option<IssuanceRecord>, IssueError> {
        Ok(self.store.load(&hex::encode(purchase_id))?)
    }

    /// Answers `request` for the purchase `signed_invoice` names.
    pub fn handle(
        &self,
        caller: &CallerContext,
        signed_invoice: &[u8],
        request: &PqCredentialRequest,
        now: u64,
    ) -> Result<CredentialResponse, IssueError> {
        self.handle_with(caller, signed_invoice, request, now, Fault::default())
    }

    /// [`handle`](Self::handle) with injected faults. A test hook.
    pub fn handle_with(
        &self,
        caller: &CallerContext,
        signed_invoice: &[u8],
        request: &PqCredentialRequest,
        now: u64,
        fault: Fault,
    ) -> Result<CredentialResponse, IssueError> {
        // One purchase decision at a time in this process; the store lock keeps other
        // processes out.
        let _serial = self.serial.lock().unwrap_or_else(|e| e.into_inner());
        let expected = Expected {
            client_node_id: Some(caller.node_id()),
            ..self.expected
        };
        let offer = match mapping::check_invoice(signed_invoice, &expected, self.configuration()) {
            Err(MappingError::Field {
                field: "client_node_id",
            }) => return Err(IssueError::CallerMismatch),
            result => result?,
        };
        if request.endorsement_type() != PqEndorsementPolicy::NotRequired.protocol_type() {
            return Err(IssueError::EndorsementType);
        }
        let digest = hex::encode(request_digest(request));
        let name = hex::encode(offer.purchase_id);
        match self.store.load::<IssuanceRecord>(&name)? {
            Some(record) => {
                self.check_record(&name, &record, &offer, &digest)?;
                self.store.ensure_durable(&name)?;
                match record.stage {
                    Stage::Issued => self.stored_response(&name, &record),
                    Stage::Bound => {
                        let response = self.prepare(request, offer.credits, now)?;
                        self.save_issued(&name, record, response, fault)
                    }
                }
            }
            None => {
                self.check_payment(&offer)?;
                // Verified before binding: a bad request cannot take the purchase.
                let response = self.prepare(request, offer.credits, now)?;
                let record = IssuanceRecord {
                    format: FORMAT,
                    purchase_id: name.clone(),
                    invoice_digest: hex::encode(offer.invoice_digest),
                    credits: offer.credits,
                    moderator_key_id: hex::encode(self.configuration().key_id()),
                    request_digest: digest,
                    stage: Stage::Bound,
                    response: None,
                };
                self.store.save_with(&name, &record, fault.bind_save)?;
                if fault.crash == Some(CrashPoint::AfterBind) {
                    return Err(IssueError::SimulatedCrash(CrashPoint::AfterBind));
                }
                self.save_issued(&name, record, response, fault)
            }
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
        record: &IssuanceRecord,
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
        if record.request_digest != digest {
            return Err(IssueError::RequestMismatch);
        }
        if (record.stage == Stage::Issued) != record.response.is_some() {
            return Err(bad("stage and response disagree".into()));
        }
        Ok(())
    }

    fn prepare(
        &self,
        request: &PqCredentialRequest,
        credits: u64,
        now: u64,
    ) -> Result<CredentialResponse, IssueError> {
        let issuance = self
            .moderator
            .prepare_issuance(request, credits, now)
            .map_err(IssueError::Moderator)?;
        if issuance.replay_id().is_some() {
            return Err(IssueError::Configuration(
                "the Moderator returned an endorsement replay id",
            ));
        }
        Ok(issuance.into_response())
    }

    fn save_issued(
        &self,
        name: &str,
        mut record: IssuanceRecord,
        response: CredentialResponse,
        fault: Fault,
    ) -> Result<CredentialResponse, IssueError> {
        record.stage = Stage::Issued;
        record.response = Some(hex::encode(response.to_bytes()));
        self.store.save_with(name, &record, fault.issued_save)?;
        if fault.crash == Some(CrashPoint::AfterIssued) {
            return Err(IssueError::SimulatedCrash(CrashPoint::AfterIssued));
        }
        Ok(response)
    }

    fn stored_response(
        &self,
        name: &str,
        record: &IssuanceRecord,
    ) -> Result<CredentialResponse, IssueError> {
        let bad = |reason: String| IssueError::Record {
            path: self.store.record_path(name),
            reason,
        };
        let hex_response = record
            .response
            .as_deref()
            .ok_or_else(|| bad("issued without a response".into()))?;
        let bytes = hex::decode(hex_response).map_err(|e| bad(e.to_string()))?;
        CredentialResponse::from_bytes(&bytes).map_err(|e| bad(e.to_string()))
    }
}
