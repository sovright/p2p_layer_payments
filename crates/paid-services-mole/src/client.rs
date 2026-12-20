//! The client side: every secret state is durable before the bytes it belongs to may be sent.
//!
//! A purchase moves `issuing → issued → presenting → complete`:
//! - [`CreditClient::begin`] checks the invoice against the Moderator configuration, builds
//!   the issuance request and saves it with guac's pending issuance state, then hands the
//!   request out. [`CreditClient::pending_issuance`] returns the **same** request after a
//!   restart or a lost answer.
//! - [`CreditClient::finish_issuance`] finishes the zero-balance credential and stores it.
//! - [`CreditClient::present`] checks the provider's challenge (spend 0, top-up = the invoiced
//!   credits, this Moderator's context), presents the zero-balance credential and saves the
//!   pending presentation before the presentation is handed out.
//!   [`CreditClient::pending_presentation`] returns the **same** presentation again.
//! - [`CreditClient::finish`] finishes the topped-up credential from the answer, checks that
//!   it holds exactly the invoiced credits and stores it.
//!
//! If the provider refuses a presentation outright (for example because it arrived after its
//! challenge window), [`CreditClient::restart`] starts a new issuance for the purchase. The
//! refused presentation is kept as a retired attempt, not dropped: if the provider did take
//! it after all, [`CreditClient::retired_presentations`] gives it back to resend, and
//! [`CreditClient::finish`] completes the purchase from its answer.
//!
//! The records hold secret credential state as hex in JSON (mode 0600 on Unix). The copies in
//! memory during serialisation are not zeroised.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use guac::protocol::{
    CredentialChallenge, CredentialPresentation, CredentialRequest, CredentialResponse,
    CredentialUpdate,
};
use guac::zeroize::Zeroizing;
use guac::{
    Credential, CredentialOutcome, EndorsementPolicy, ModeratorConfig, PendingIssuance,
    PendingPresentation,
};
use serde::{Deserialize, Serialize};

use crate::mapping::{self, CreditOffer, Expected, MappingError};
use crate::store::{RecordDir, SaveFault, StoreError};

/// Format number of client records and of the client store marker. Version 2: the top-up
/// flow on upstream guac (version 1 records came from the older guac).
pub const FORMAT: u32 = 2;
const ROLE: &str = "client";

/// Where a client purchase stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientStage {
    /// The issuance request may have been sent; no zero-balance credential yet.
    Issuing,
    /// The zero-balance credential is stored; nothing presented yet.
    Issued,
    /// The presentation may have been sent; no topped-up credential yet.
    Presenting,
    /// The topped-up credential is stored.
    Complete,
}

/// One earlier presentation attempt, kept after [`CreditClient::restart`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetiredAttempt {
    /// Hex guac pending presentation (secret; it holds the presentation bytes).
    pub pending_presentation: String,
}

/// The durable record of one client purchase.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientRecord {
    /// [`FORMAT`].
    pub format: u32,
    /// Hex purchase id.
    pub purchase_id: String,
    /// Hex signed invoice.
    pub signed_invoice: String,
    /// Credits bought.
    pub credits: u64,
    /// Hex `key_id` of the Moderator the purchase is for.
    pub moderator_key_id: String,
    /// Where it stands.
    pub stage: ClientStage,
    /// Hex issuance request bytes; set while `issuing`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub issuance_request: Option<String>,
    /// Hex guac pending issuance (secret); set while `issuing`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_issuance: Option<String>,
    /// Hex guac zero-balance credential (secret); set while `issued`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub zero_credential: Option<String>,
    /// Hex guac pending presentation (secret; it holds the presentation bytes); set while
    /// `presenting`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_presentation: Option<String>,
    /// Earlier presentation attempts, oldest first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub retired: Vec<RetiredAttempt>,
    /// Hex guac credential (secret); set when `complete`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Marker {
    format: u32,
    role: String,
}

/// Why the client could not go on.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// The invoice does not match this client or the Moderator configuration given.
    #[error(transparent)]
    Invoice(#[from] MappingError),
    /// The Moderator configuration is not one this prototype handles (endorsements required,
    /// or a non-zero issuance balance).
    #[error("configuration: {0}")]
    Configuration(&'static str),
    /// [`CreditClient::begin`] for a purchase already started.
    #[error("purchase already started; continue it instead")]
    AlreadyStarted,
    /// No record of the purchase.
    #[error("no record of this purchase")]
    NoPurchase,
    /// The call does not fit where the purchase stands.
    #[error("the purchase is {0:?}")]
    WrongStage(ClientStage),
    /// The Moderator configuration given has another key than the purchase's. The stored
    /// secret state only finishes under the original key.
    #[error(
        "the purchase is for Moderator key {recorded}, the configuration given has key {current}"
    )]
    ModeratorKeyChanged {
        /// Hex key id in the record.
        recorded: String,
        /// Hex key id of the configuration given.
        current: String,
    },
    /// The challenge does not ask for exactly this purchase's top-up.
    #[error("the challenge asks spend {spend} top-up {max_top_up}; this purchase needs spend 0 top-up {credits}")]
    WrongChallenge {
        /// Challenge spend.
        spend: u64,
        /// Challenge top-up.
        max_top_up: u64,
        /// Invoiced credits.
        credits: u64,
    },
    /// guac refused the stored state, the challenge or the answer.
    #[error("guac: {0}")]
    Guac(guac::Error),
    /// The finished credential does not hold the expected balance.
    #[error("the credential holds {got} credits, expected {expected}")]
    WrongBalance {
        /// Expected balance.
        expected: u64,
        /// Credential balance.
        got: u64,
    },
    /// The answer consumed the credential instead of topping it up.
    #[error("the answer consumed the credential instead of topping it up")]
    Consumed,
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
}

/// The client and its durable purchase records.
pub struct CreditClient {
    store: RecordDir,
    expected: Expected,
    serial: Mutex<()>,
}

impl CreditClient {
    /// Creates a client store. Refuses an existing directory.
    pub fn create_store(dir: &Path) -> Result<(), ClientError> {
        RecordDir::create(
            dir,
            &Marker {
                format: FORMAT,
                role: ROLE.into(),
            },
        )?;
        Ok(())
    }

    /// Opens the client store at `dir`.
    pub fn open(dir: &Path, expected: Expected) -> Result<Self, ClientError> {
        let (store, marker): (RecordDir, Marker) = RecordDir::open(dir)?;
        if marker.format != FORMAT || marker.role != ROLE {
            return Err(ClientError::Record {
                path: dir.join("store.json"),
                reason: format!("format {} role {:?}", marker.format, marker.role),
            });
        }
        Ok(Self {
            store,
            expected,
            serial: Mutex::new(()),
        })
    }

    /// Builds the issuance request for a new purchase and saves it with the pending state.
    pub fn begin(
        &self,
        signed_invoice: &[u8],
        config: &ModeratorConfig,
    ) -> Result<CredentialRequest, ClientError> {
        self.begin_with(signed_invoice, config, None)
    }

    /// [`begin`](Self::begin) with an injected save fault. A test hook.
    pub fn begin_with(
        &self,
        signed_invoice: &[u8],
        config: &ModeratorConfig,
        fault: Option<SaveFault>,
    ) -> Result<CredentialRequest, ClientError> {
        let _serial = self.serial.lock().unwrap_or_else(|e| e.into_inner());
        check_config_kind(config)?;
        let offer: CreditOffer = mapping::check_invoice(signed_invoice, &self.expected, config)?;
        let name = hex::encode(offer.purchase_id);
        if self.store.load::<ClientRecord>(&name)?.is_some() {
            return Err(ClientError::AlreadyStarted);
        }
        let mut record = ClientRecord {
            format: FORMAT,
            purchase_id: name.clone(),
            signed_invoice: hex::encode(signed_invoice),
            credits: offer.credits,
            moderator_key_id: hex::encode(config.key_id()),
            stage: ClientStage::Issuing,
            issuance_request: None,
            pending_issuance: None,
            zero_credential: None,
            pending_presentation: None,
            retired: Vec::new(),
            credential: None,
        };
        let request = new_issuance(&mut record, config)?;
        // The request leaves this function only once its pending state is durable.
        self.store.save_with(&name, &record, fault)?;
        Ok(request)
    }

    /// The stored signed invoice and issuance request of an `issuing` purchase, to send again.
    pub fn pending_issuance(
        &self,
        purchase_id: &[u8; 16],
    ) -> Result<(Vec<u8>, CredentialRequest), ClientError> {
        let _serial = self.serial.lock().unwrap_or_else(|e| e.into_inner());
        let name = hex::encode(purchase_id);
        let record = self.load(&name)?;
        if record.stage != ClientStage::Issuing {
            return Err(ClientError::WrongStage(record.stage));
        }
        // It may have been left by a save that ended NotDurable; make it durable before the
        // request goes out.
        self.store.ensure_durable(&name)?;
        let invoice = self.unhex(&name, &record.signed_invoice)?;
        let request_hex = self.field(&name, &record.issuance_request, "issuance request")?;
        let request = CredentialRequest::from_bytes(&self.unhex(&name, request_hex)?)
            .map_err(ClientError::Guac)?;
        Ok((invoice, request))
    }

    /// Finishes the zero-balance credential from `response` and stores it. On a purchase past
    /// `issuing`, `response` is not looked at and nothing changes.
    pub fn finish_issuance(
        &self,
        purchase_id: &[u8; 16],
        response: &CredentialResponse,
        config: &ModeratorConfig,
    ) -> Result<(), ClientError> {
        self.finish_issuance_with(purchase_id, response, config, None)
    }

    /// [`finish_issuance`](Self::finish_issuance) with an injected save fault. A test hook.
    pub fn finish_issuance_with(
        &self,
        purchase_id: &[u8; 16],
        response: &CredentialResponse,
        config: &ModeratorConfig,
        fault: Option<SaveFault>,
    ) -> Result<(), ClientError> {
        let _serial = self.serial.lock().unwrap_or_else(|e| e.into_inner());
        let name = hex::encode(purchase_id);
        let mut record = self.load(&name)?;
        self.check_config(&name, &record, config)?;
        if record.stage != ClientStage::Issuing {
            self.store.ensure_durable(&name)?;
            return Ok(());
        }
        let pending_hex = self.field(&name, &record.pending_issuance, "pending issuance")?;
        let pending_bytes = Zeroizing::new(self.unhex(&name, pending_hex)?);
        let pending = PendingIssuance::from_storage_bytes(&pending_bytes, config)
            .map_err(ClientError::Guac)?;
        let credential = pending.finalize(response).map_err(ClientError::Guac)?;
        if credential.balance() != 0 {
            return Err(ClientError::WrongBalance {
                expected: 0,
                got: credential.balance(),
            });
        }
        record.stage = ClientStage::Issued;
        record.issuance_request = None;
        record.pending_issuance = None;
        record.zero_credential = Some(hex::encode(&*credential.to_storage_bytes()));
        self.store.save_with(&name, &record, fault)?;
        Ok(())
    }

    /// Presents the zero-balance credential against the provider's top-up `challenge` and
    /// saves the pending presentation before the presentation is handed out.
    pub fn present(
        &self,
        purchase_id: &[u8; 16],
        challenge: &CredentialChallenge,
        config: &ModeratorConfig,
    ) -> Result<CredentialPresentation, ClientError> {
        self.present_with(purchase_id, challenge, config, None)
    }

    /// [`present`](Self::present) with an injected save fault. A test hook.
    pub fn present_with(
        &self,
        purchase_id: &[u8; 16],
        challenge: &CredentialChallenge,
        config: &ModeratorConfig,
        fault: Option<SaveFault>,
    ) -> Result<CredentialPresentation, ClientError> {
        let _serial = self.serial.lock().unwrap_or_else(|e| e.into_inner());
        let name = hex::encode(purchase_id);
        let mut record = self.load(&name)?;
        self.check_config(&name, &record, config)?;
        if record.stage != ClientStage::Issued {
            return Err(ClientError::WrongStage(record.stage));
        }
        if challenge.spend() != 0 || challenge.max_top_up() != record.credits {
            return Err(ClientError::WrongChallenge {
                spend: challenge.spend(),
                max_top_up: challenge.max_top_up(),
                credits: record.credits,
            });
        }
        // Durable before it is used, so the spent credential is never one a crash undoes.
        self.store.ensure_durable(&name)?;
        let zero_hex = self.field(&name, &record.zero_credential, "zero-balance credential")?;
        let zero_bytes = Zeroizing::new(self.unhex(&name, zero_hex)?);
        let credential =
            Credential::from_storage_bytes(&zero_bytes, config).map_err(ClientError::Guac)?;
        let pending = credential
            .present(challenge)
            .map_err(|e| ClientError::Guac(e.error))?;
        let presentation = pending.presentation().clone();
        record.stage = ClientStage::Presenting;
        record.zero_credential = None;
        record.pending_presentation = Some(hex::encode(&*pending.to_storage_bytes()));
        // The presentation leaves this function only once its pending state is durable.
        self.store.save_with(&name, &record, fault)?;
        Ok(presentation)
    }

    /// The stored signed invoice and presentation of a `presenting` purchase, to send again.
    pub fn pending_presentation(
        &self,
        purchase_id: &[u8; 16],
        config: &ModeratorConfig,
    ) -> Result<(Vec<u8>, CredentialPresentation), ClientError> {
        let _serial = self.serial.lock().unwrap_or_else(|e| e.into_inner());
        let name = hex::encode(purchase_id);
        let record = self.load(&name)?;
        self.check_config(&name, &record, config)?;
        if record.stage != ClientStage::Presenting {
            return Err(ClientError::WrongStage(record.stage));
        }
        self.store.ensure_durable(&name)?;
        let invoice = self.unhex(&name, &record.signed_invoice)?;
        let pending_hex =
            self.field(&name, &record.pending_presentation, "pending presentation")?;
        let pending = self.pending_from_hex(&name, pending_hex, config)?;
        Ok((invoice, pending.presentation().clone()))
    }

    /// The presentations of earlier attempts, oldest first, to resend if the provider says the
    /// purchase is topped up for another presentation.
    pub fn retired_presentations(
        &self,
        purchase_id: &[u8; 16],
        config: &ModeratorConfig,
    ) -> Result<Vec<CredentialPresentation>, ClientError> {
        let _serial = self.serial.lock().unwrap_or_else(|e| e.into_inner());
        let name = hex::encode(purchase_id);
        let record = self.load(&name)?;
        self.check_config(&name, &record, config)?;
        self.store.ensure_durable(&name)?;
        record
            .retired
            .iter()
            .map(|r| {
                self.pending_from_hex(&name, &r.pending_presentation, config)
                    .map(|p| p.presentation().clone())
            })
            .collect()
    }

    /// Starts a new issuance for a `presenting` purchase whose presentation the provider
    /// refused outright. The current attempt is kept as a retired one. Returns the new
    /// issuance request, saved before it is handed out.
    pub fn restart(
        &self,
        purchase_id: &[u8; 16],
        config: &ModeratorConfig,
    ) -> Result<CredentialRequest, ClientError> {
        self.restart_with(purchase_id, config, None)
    }

    /// [`restart`](Self::restart) with an injected save fault. A test hook.
    pub fn restart_with(
        &self,
        purchase_id: &[u8; 16],
        config: &ModeratorConfig,
        fault: Option<SaveFault>,
    ) -> Result<CredentialRequest, ClientError> {
        let _serial = self.serial.lock().unwrap_or_else(|e| e.into_inner());
        let name = hex::encode(purchase_id);
        let mut record = self.load(&name)?;
        self.check_config(&name, &record, config)?;
        if record.stage != ClientStage::Presenting {
            return Err(ClientError::WrongStage(record.stage));
        }
        let pending_hex = self
            .field(&name, &record.pending_presentation, "pending presentation")?
            .to_owned();
        record.retired.push(RetiredAttempt {
            pending_presentation: pending_hex,
        });
        record.pending_presentation = None;
        record.stage = ClientStage::Issuing;
        let request = new_issuance(&mut record, config)?;
        self.store.save_with(&name, &record, fault)?;
        Ok(request)
    }

    /// Finishes the topped-up credential from `update` and stores it. The current attempt is
    /// tried first, then the retired ones.
    ///
    /// On a purchase already complete, `update` is **not looked at**: the stored credential is
    /// returned (once [`RecordDir::ensure_durable`] succeeds) whatever answer is passed, and
    /// the record is not touched. This is the idempotent path; it does not check that `update`
    /// is the answer that completed the purchase.
    pub fn finish(
        &self,
        purchase_id: &[u8; 16],
        update: &CredentialUpdate,
        config: &ModeratorConfig,
    ) -> Result<Credential, ClientError> {
        self.finish_with(purchase_id, update, config, None)
    }

    /// [`finish`](Self::finish) with an injected save fault. A test hook.
    pub fn finish_with(
        &self,
        purchase_id: &[u8; 16],
        update: &CredentialUpdate,
        config: &ModeratorConfig,
        fault: Option<SaveFault>,
    ) -> Result<Credential, ClientError> {
        let _serial = self.serial.lock().unwrap_or_else(|e| e.into_inner());
        let name = hex::encode(purchase_id);
        let mut record = self.load(&name)?;
        self.check_config(&name, &record, config)?;
        if record.stage == ClientStage::Complete {
            // A finish that ended NotDurable leaves this record behind; make it durable before
            // the credential is handed out.
            self.store.ensure_durable(&name)?;
            return self.stored_credential(&name, &record, config);
        }
        let mut attempts: Vec<&str> = Vec::new();
        if record.stage == ClientStage::Presenting {
            attempts.push(self.field(
                &name,
                &record.pending_presentation,
                "pending presentation",
            )?);
        }
        attempts.extend(
            record
                .retired
                .iter()
                .rev()
                .map(|r| r.pending_presentation.as_str()),
        );
        if attempts.is_empty() {
            return Err(ClientError::WrongStage(record.stage));
        }
        let mut last_error = None;
        let mut credential = None;
        for pending_hex in attempts {
            let pending = self.pending_from_hex(&name, pending_hex, config)?;
            match pending.finalize(update) {
                Ok(CredentialOutcome::Replaced(c)) => {
                    credential = Some(c);
                    break;
                }
                Ok(CredentialOutcome::Consumed) => return Err(ClientError::Consumed),
                Err(e) => last_error = Some(e.error),
            }
        }
        let credential = match (credential, last_error) {
            (Some(c), _) => c,
            (None, Some(e)) => return Err(ClientError::Guac(e)),
            (None, None) => return Err(ClientError::WrongStage(record.stage)),
        };
        if credential.balance() != record.credits {
            return Err(ClientError::WrongBalance {
                expected: record.credits,
                got: credential.balance(),
            });
        }
        record.stage = ClientStage::Complete;
        record.issuance_request = None;
        record.pending_issuance = None;
        record.zero_credential = None;
        record.pending_presentation = None;
        record.retired.clear();
        record.credential = Some(hex::encode(&*credential.to_storage_bytes()));
        self.store.save_with(&name, &record, fault)?;
        Ok(credential)
    }

    /// The stored credential of a complete purchase; `None` before. The record is synced
    /// ([`RecordDir::ensure_durable`]) before the credential is returned.
    pub fn credential(
        &self,
        purchase_id: &[u8; 16],
        config: &ModeratorConfig,
    ) -> Result<Option<Credential>, ClientError> {
        let _serial = self.serial.lock().unwrap_or_else(|e| e.into_inner());
        let name = hex::encode(purchase_id);
        let record = self.load(&name)?;
        self.check_config(&name, &record, config)?;
        match record.stage {
            ClientStage::Complete => {
                // As in finish: durable before it is handed out.
                self.store.ensure_durable(&name)?;
                self.stored_credential(&name, &record, config).map(Some)
            }
            _ => Ok(None),
        }
    }

    /// The record of `purchase_id`, if any.
    pub fn record(&self, purchase_id: &[u8; 16]) -> Result<Option<ClientRecord>, ClientError> {
        Ok(self.store.load(&hex::encode(purchase_id))?)
    }

    fn load(&self, name: &str) -> Result<ClientRecord, ClientError> {
        let record: ClientRecord = self.store.load(name)?.ok_or(ClientError::NoPurchase)?;
        if record.format != FORMAT || record.purchase_id != name {
            return Err(self.bad(name, "unexpected format or purchase id"));
        }
        Ok(record)
    }

    fn check_config(
        &self,
        name: &str,
        record: &ClientRecord,
        config: &ModeratorConfig,
    ) -> Result<(), ClientError> {
        let current = hex::encode(config.key_id());
        if record.moderator_key_id != current {
            return Err(ClientError::ModeratorKeyChanged {
                recorded: record.moderator_key_id.clone(),
                current,
            });
        }
        check_config_kind(config)?;
        // Same key, but the endpoint or context may differ: the invoice still has to match.
        let invoice = self.unhex(name, &record.signed_invoice)?;
        mapping::check_invoice(&invoice, &self.expected, config)?;
        Ok(())
    }

    fn pending_from_hex(
        &self,
        name: &str,
        pending_hex: &str,
        config: &ModeratorConfig,
    ) -> Result<PendingPresentation, ClientError> {
        let bytes = Zeroizing::new(self.unhex(name, pending_hex)?);
        PendingPresentation::from_storage_bytes(&bytes, config).map_err(ClientError::Guac)
    }

    fn stored_credential(
        &self,
        name: &str,
        record: &ClientRecord,
        config: &ModeratorConfig,
    ) -> Result<Credential, ClientError> {
        let hex_credential = self.field(name, &record.credential, "credential")?;
        let bytes = Zeroizing::new(self.unhex(name, hex_credential)?);
        Credential::from_storage_bytes(&bytes, config).map_err(ClientError::Guac)
    }

    fn field<'a>(
        &self,
        name: &str,
        value: &'a Option<String>,
        what: &str,
    ) -> Result<&'a str, ClientError> {
        value
            .as_deref()
            .ok_or_else(|| self.bad(name, &format!("no {what} at this stage")))
    }

    fn unhex(&self, name: &str, s: &str) -> Result<Vec<u8>, ClientError> {
        hex::decode(s).map_err(|e| self.bad(name, &e.to_string()))
    }

    fn bad(&self, name: &str, reason: &str) -> ClientError {
        ClientError::Record {
            path: self.store.record_path(name),
            reason: reason.into(),
        }
    }
}

/// Builds a fresh issuance request into `record` (stage `issuing`).
fn new_issuance(
    record: &mut ClientRecord,
    config: &ModeratorConfig,
) -> Result<CredentialRequest, ClientError> {
    let (request, pending) = config.request_credential().map_err(ClientError::Guac)?;
    record.stage = ClientStage::Issuing;
    record.issuance_request = Some(hex::encode(request.to_bytes()));
    record.pending_issuance = Some(hex::encode(&*pending.to_storage_bytes()));
    Ok(request)
}

fn check_config_kind(config: &ModeratorConfig) -> Result<(), ClientError> {
    if !matches!(config.endorsements(), EndorsementPolicy::NotRequired) {
        return Err(ClientError::Configuration(
            "only a Moderator that requires no endorsements is supported",
        ));
    }
    if config.initial_balance() != 0 {
        return Err(ClientError::Configuration(
            "only a Moderator that issues a zero balance is supported",
        ));
    }
    Ok(())
}
