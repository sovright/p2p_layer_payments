//! The client side: the pending issuance is durable before the request may be sent.
//!
//! - [`CreditClient::begin`] checks the invoice against the Moderator configuration, builds
//!   the request with a real [`PqClient`] and saves the request bytes together with guac's
//!   pending issuance state. It hands out the request only after that save succeeded.
//! - After a restart or a lost answer, [`CreditClient::pending_request`] returns the **same**
//!   stored request to send again. `begin` refuses a purchase it already has, so a lost answer
//!   never leads to a second request for the same purchase.
//! - [`CreditClient::finish`] finishes the credential from the answer, checks its balance
//!   against the invoiced credits and stores it.
//!
//! The records hold secret credential state as hex in JSON (mode 0600 on Unix). The copies in
//! memory during serialisation are not zeroised.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use guac::pq::{
    PqClient, PqCredential, PqCredentialRequest, PqIssuanceInput, PqModeratorChallenge,
    PqModeratorConfig, PqPendingIssuance,
};
use guac::protocol::CredentialResponse;
use serde::{Deserialize, Serialize};

use crate::mapping::{self, CreditOffer, Expected, MappingError};
use crate::store::{RecordDir, SaveFault, StoreError};

/// Format number of client records and of the client store marker.
pub const FORMAT: u32 = 1;
const ROLE: &str = "client";

/// Where a client purchase stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientStage {
    /// The request may have been sent; no credential yet.
    Pending,
    /// The credential is stored.
    Complete,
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
    /// Hex `key_id` of the Moderator the request was built for.
    pub moderator_key_id: String,
    /// The request's endorsement type.
    pub endorsement_type: u16,
    /// Hex redemption bytes (empty without endorsement).
    pub redemption: String,
    /// Hex issuance bytes.
    pub issuance: String,
    /// Hex guac pending issuance state (secret). Empty once complete.
    pub pending: String,
    /// Where it stands.
    pub stage: ClientStage,
    /// Hex guac credential (secret); set when complete.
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
    /// [`CreditClient::begin`] for a purchase already started; use
    /// [`CreditClient::pending_request`].
    #[error("purchase already started; resend its stored request instead")]
    AlreadyStarted,
    /// No record of the purchase.
    #[error("no record of this purchase")]
    NoPurchase,
    /// The Moderator configuration given has another key than the one the request was built
    /// for. The stored pending state only finishes under the original key.
    #[error("the request was built for Moderator key {recorded}, the configuration given has key {current}")]
    ModeratorKeyChanged {
        /// Hex key id in the record.
        recorded: String,
        /// Hex key id of the configuration given.
        current: String,
    },
    /// guac refused to build the request.
    #[error("building the request: {0}")]
    Request(String),
    /// guac refused the stored state or the answer.
    #[error("guac: {0}")]
    Guac(guac::Error),
    /// The finished credential does not hold the invoiced credits.
    #[error("the credential holds {got} credits, the invoice bought {expected}")]
    WrongBalance {
        /// Invoiced credits.
        expected: u64,
        /// Credential balance.
        got: u64,
    },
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

    /// Builds the request for a new purchase and saves it with the pending state.
    pub fn begin(
        &self,
        signed_invoice: &[u8],
        config: &PqModeratorConfig,
        challenge: &PqModeratorChallenge,
    ) -> Result<PqCredentialRequest, ClientError> {
        self.begin_with(signed_invoice, config, challenge, None)
    }

    /// [`begin`](Self::begin) with an injected save fault. A test hook.
    pub fn begin_with(
        &self,
        signed_invoice: &[u8],
        config: &PqModeratorConfig,
        challenge: &PqModeratorChallenge,
        fault: Option<SaveFault>,
    ) -> Result<PqCredentialRequest, ClientError> {
        let _serial = self.serial.lock().unwrap_or_else(|e| e.into_inner());
        let offer: CreditOffer = mapping::check_invoice(signed_invoice, &self.expected, config)?;
        let name = hex::encode(offer.purchase_id);
        if self.store.load::<ClientRecord>(&name)?.is_some() {
            return Err(ClientError::AlreadyStarted);
        }
        let (request, pending) = PqClient
            .request_credential(
                PqIssuanceInput::WithoutEndorsement,
                offer.credits,
                config,
                challenge,
            )
            .map_err(|e| ClientError::Request(e.to_string()))?;
        let record = ClientRecord {
            format: FORMAT,
            purchase_id: name.clone(),
            signed_invoice: hex::encode(signed_invoice),
            credits: offer.credits,
            moderator_key_id: hex::encode(config.key_id()),
            endorsement_type: request.endorsement_type(),
            redemption: hex::encode(request.redemption()),
            issuance: hex::encode(request.issuance()),
            pending: hex::encode(&*pending.to_storage_bytes()),
            stage: ClientStage::Pending,
            credential: None,
        };
        // The request leaves this function only once its pending state is durable.
        self.store.save_with(&name, &record, fault)?;
        Ok(request)
    }

    /// The stored signed invoice and request of a pending purchase, to send again.
    pub fn pending_request(
        &self,
        purchase_id: &[u8; 16],
    ) -> Result<(Vec<u8>, PqCredentialRequest), ClientError> {
        let _serial = self.serial.lock().unwrap_or_else(|e| e.into_inner());
        let name = hex::encode(purchase_id);
        let record = self.load(&name)?;
        if record.stage != ClientStage::Pending {
            return Err(self.bad(&name, "not pending"));
        }
        // It may have been left by a save that ended NotDurable; make it durable before the
        // request goes out.
        self.store.ensure_durable(&name)?;
        let invoice = self.unhex(&name, &record.signed_invoice)?;
        let request = PqCredentialRequest::from_parts(
            record.endorsement_type,
            &self.unhex(&name, &record.redemption)?,
            &self.unhex(&name, &record.issuance)?,
        )
        .map_err(ClientError::Guac)?;
        Ok((invoice, request))
    }

    /// Finishes the credential from `response` and stores it.
    ///
    /// On a purchase already complete, `response` is **not looked at**: the stored credential
    /// is returned (once [`RecordDir::ensure_durable`] succeeds) whatever answer is passed, and
    /// the record is not touched. A retry with the same, a resent or an unrelated answer gets
    /// the same credential. This is the idempotent path; it does not check that `response` is
    /// the answer that completed the purchase.
    pub fn finish(
        &self,
        purchase_id: &[u8; 16],
        response: &CredentialResponse,
        config: &PqModeratorConfig,
    ) -> Result<PqCredential, ClientError> {
        self.finish_with(purchase_id, response, config, None)
    }

    /// [`finish`](Self::finish) with an injected save fault. A test hook.
    pub fn finish_with(
        &self,
        purchase_id: &[u8; 16],
        response: &CredentialResponse,
        config: &PqModeratorConfig,
        fault: Option<SaveFault>,
    ) -> Result<PqCredential, ClientError> {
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
        let pending_bytes = guac::zeroize::Zeroizing::new(self.unhex(&name, &record.pending)?);
        let pending = PqPendingIssuance::from_storage_bytes(&pending_bytes, config)
            .map_err(ClientError::Guac)?;
        let credential = pending.finish(response).map_err(ClientError::Guac)?;
        if credential.balance() != record.credits {
            return Err(ClientError::WrongBalance {
                expected: record.credits,
                got: credential.balance(),
            });
        }
        record.stage = ClientStage::Complete;
        record.pending = String::new();
        record.credential = Some(hex::encode(&*credential.to_storage_bytes()));
        self.store.save_with(&name, &record, fault)?;
        Ok(credential)
    }

    /// The stored credential of a complete purchase; `None` while pending. The record is
    /// synced ([`RecordDir::ensure_durable`]) before the credential is returned.
    pub fn credential(
        &self,
        purchase_id: &[u8; 16],
        config: &PqModeratorConfig,
    ) -> Result<Option<PqCredential>, ClientError> {
        let _serial = self.serial.lock().unwrap_or_else(|e| e.into_inner());
        let name = hex::encode(purchase_id);
        let record = self.load(&name)?;
        self.check_config(&name, &record, config)?;
        match record.stage {
            ClientStage::Pending => Ok(None),
            ClientStage::Complete => {
                // As in finish: durable before it is handed out.
                self.store.ensure_durable(&name)?;
                self.stored_credential(&name, &record, config).map(Some)
            }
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
        config: &PqModeratorConfig,
    ) -> Result<(), ClientError> {
        let current = hex::encode(config.key_id());
        if record.moderator_key_id != current {
            return Err(ClientError::ModeratorKeyChanged {
                recorded: record.moderator_key_id.clone(),
                current,
            });
        }
        // Same key, but the endpoint or context may differ: the invoice still has to match.
        let invoice = self.unhex(name, &record.signed_invoice)?;
        mapping::check_invoice(&invoice, &self.expected, config)?;
        Ok(())
    }

    fn stored_credential(
        &self,
        name: &str,
        record: &ClientRecord,
        config: &PqModeratorConfig,
    ) -> Result<PqCredential, ClientError> {
        let hex_credential = record
            .credential
            .as_deref()
            .ok_or_else(|| self.bad(name, "complete without a credential"))?;
        let bytes = guac::zeroize::Zeroizing::new(self.unhex(name, hex_credential)?);
        PqCredential::from_storage_bytes(&bytes, config).map_err(ClientError::Guac)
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
