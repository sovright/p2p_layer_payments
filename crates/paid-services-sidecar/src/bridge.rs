//! The sidecar's purchase lifecycle: buy, status, resume and show.
//!
//! The sidecar holds no wallet spending keys and builds no transactions. It takes access
//! decisions only from issuer-signed objects that verify against its pinned issuer key. A
//! signed grant is the trusted issuer's access authorization, not on-chain proof of payment;
//! the sidecar never derives a grant or a payment from a local txid, a user statement or the
//! node's chain RPC.
//!
//! The lifecycle is the same for every service. A [`ServiceAdapter`] adds only what is
//! specific to a service kind: which terms it sells, its `service_params`, and how a grant is
//! redeemed.

use std::path::Path;
use std::time::Duration;

use paid_services_relay::RelayAdapter;
use paid_services_testdata::TestDataAdapter;
use paid_services_types::checks::{self, Expectations};
use paid_services_types::codec::{self, Entitlement, Grant, Invoice, VerificationKey};
use paid_services_types::contract;
use paid_services_types::expiry::{self, WalletExpiryProfile};
use paid_services_types::rpc::{
    self, GetGrantParams, GetGrantResult, InstallGrantParams, InstallGrantResult, PurchaseStatus,
    RedeemGrantParams, RedeemGrantResult, RequestInvoiceParams, RequestInvoiceResult,
};
use paid_services_types::service::{Redemption, ServiceAdapter};
use paid_services_types::{hex_array, hex_bytes, uri};
use rand_core::{OsRng, RngCore};
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::{json, Value};

use crate::rpc::{RpcClient, RpcError};
use crate::state::{Purchase, SaveFault, Stage, StateError, StateFile, StateStore};

/// The sidecar configuration (see [`paid_services_types::config::SidecarConfig`]).
pub use paid_services_types::config::SidecarConfig as Config;

/// Printed by every command: what this prototype is not.
pub const SIMULATION_NOTICE: &str = "SIMULATION ONLY: this prototype talks to a mock node and a mock issuer. \
No wallet, no Zakura node and no payment are involved. paidsvc_* are proposed RPC contracts, not existing \
Zakura RPCs, a mock install does not show that a node consumes a stream, and a mock one-shot redemption \
returns fixed test data. Do not open a printed payment request in a wallet: wallet expiry support is not solved.";

/// The service adapters this sidecar knows: the relay stream and the mock one-shot
/// test-data service.
pub fn adapter_for(service_kind: &str) -> Option<&'static dyn ServiceAdapter> {
    static RELAY: RelayAdapter = RelayAdapter;
    static TEST_DATA: TestDataAdapter = TestDataAdapter;
    let adapters: [&'static dyn ServiceAdapter; 2] = [&RELAY, &TEST_DATA];
    adapters
        .into_iter()
        .find(|a| a.service_kind() == service_kind)
}

/// Reads a JSON config. Relative paths are taken relative to the config file.
pub fn load_config(path: &Path) -> Result<Config, BridgeError> {
    let err = |e: String| BridgeError::Config(format!("{}: {e}", path.display()));
    let text = std::fs::read_to_string(path).map_err(|e| err(e.to_string()))?;
    let mut cfg: Config = serde_json::from_str(&text).map_err(|e| err(e.to_string()))?;
    let base = path.parent().unwrap_or(Path::new("."));
    if cfg.cookie_file.is_relative() {
        cfg.cookie_file = base.join(&cfg.cookie_file);
    }
    if cfg.state_file.is_relative() {
        cfg.state_file = base.join(&cfg.state_file);
    }
    Ok(cfg)
}

/// Test hook: stop right after a given state write, as a crash would.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CrashPoint {
    /// After the request_id is written, before the invoice request goes out.
    AfterRequested,
    /// After the verified invoice is written.
    AfterInvoiced,
    /// After the verified grant is written, before it is redeemed.
    AfterGranted,
    /// After the redeemed grant is written.
    AfterRedeemed,
}

/// Why a command did not complete.
#[derive(Debug, thiserror::Error)]
pub enum BridgeError {
    /// A bad command line.
    #[error("usage: {0}")]
    Usage(String),
    /// A bad configuration.
    #[error("config: {0}")]
    Config(String),
    /// The state file is locked or unreadable.
    #[error(transparent)]
    State(#[from] StateError),
    /// No answer from the node: the outcome is unknown, and `resume` retries the same request.
    #[error("{0}")]
    NodeUnreachable(String),
    /// The node answered with an error or something unexpected.
    #[error("{0}")]
    Node(String),
    /// The invoice request did not complete. The purchase and its request_id are kept.
    #[error("not completed: {0}")]
    Retryable(String),
    /// The provider refused the purchase, or an object failed a check.
    #[error("rejected: {0}")]
    Rejected(String),
    /// No purchase matches.
    #[error("not found: {0}")]
    NotFound(String),
    /// The command was refused for this purchase, and nothing was changed.
    #[error("refused: {0}")]
    Refused(String),
    /// The test hook stopped the command.
    #[error("simulated crash after {0:?}")]
    SimulatedCrash(CrashPoint),
}

impl BridgeError {
    /// The process exit code for this error.
    pub fn exit_code(&self) -> i32 {
        match self {
            BridgeError::Usage(_) | BridgeError::Config(_) => 2,
            BridgeError::State(StateError::Locked(_)) => 3,
            BridgeError::State(_) => 4,
            BridgeError::NodeUnreachable(_) | BridgeError::Node(_) | BridgeError::Retryable(_) => 5,
            BridgeError::Rejected(_) => 6,
            BridgeError::NotFound(_) => 7,
            BridgeError::Refused(_) => 8,
            BridgeError::SimulatedCrash(_) => 86,
        }
    }
}

fn node_error(method: &str, e: RpcError) -> BridgeError {
    match e {
        RpcError::Transport(t) => BridgeError::NodeUnreachable(format!(
            "{method} got no answer ({t}); the outcome is unknown"
        )),
        other => BridgeError::Node(format!("{method}: {other}")),
    }
}

/// Whether a payment request is shown, and why not.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PaymentRequest {
    /// The request is shown.
    Offered {
        /// The ZIP 321 URI.
        uri: String,
        /// Price in zatoshis.
        amount_zat: u64,
        /// The invoice deadline height.
        deadline_height: u32,
        /// The `nExpiryHeight` a wallet following the configured profile would set now.
        expected_expiry: u32,
        /// Shown again for an invoice that was already shown once.
        reshown: bool,
    },
    /// The request is withheld, with the reason.
    Withheld(String),
}

/// What a command reports about one purchase.
#[derive(Clone, Debug)]
pub struct PurchaseView {
    /// The request_id (hex).
    pub request_id: String,
    /// The provider's purchase id (hex), once known.
    pub purchase_id: Option<String>,
    /// The versioned service kind.
    pub service_kind: String,
    /// The offer bought.
    pub offer_id: String,
    /// Where the purchase stands.
    pub stage: Stage,
    /// The provider's last reported status.
    pub last_status: Option<String>,
    /// The payment request, when a command decided on one.
    pub payment: Option<PaymentRequest>,
    /// The verified grant's entitlement, once granted.
    pub entitlement: Option<Entitlement>,
    /// The checked output of a grant redeemed with the provider (hex).
    pub output: Option<String>,
    /// A note about the last step.
    pub note: Option<String>,
    /// The user released this purchase after the provider answered NotFound.
    pub released: bool,
    /// A warning to show before the payment request, for example about the earlier released
    /// purchases of the same offer.
    pub warning: Option<String>,
}

/// What `release` asks the user to accept, shown when the flag is missing.
pub const RELEASE_RISK: &str = "release frees the offer of a purchase whose payment is unknown. \
NotFound does not show that the invoice was unpaid: if it was paid, a new purchase of the offer \
is a second payment. Of the provider's statuses, the release looks only at its current answer: \
a status this sidecar recorded earlier, such as Issued, Underpaid or PaymentSeen, is not checked and does not \
stop it. Pass --accept-second-payment-risk to release it; nothing was changed";

const RELEASED_NOTE: &str = "released after the provider answered NotFound for this node. That \
does not show that the invoice was unpaid. Its payment request is never shown again; `status` \
and `resume` still follow it, and a grant that arrives later is still checked and, if it \
passes, installed. If you paid this invoice, keep this record: a new purchase of this offer \
needs its own payment";

/// Random bytes from the operating system's generator.
pub fn random_bytes<const N: usize>() -> Result<[u8; N], rand_core::Error> {
    let mut out = [0u8; N];
    OsRng.try_fill_bytes(&mut out)?;
    Ok(out)
}

fn status_name(status: PurchaseStatus) -> String {
    format!("{status:?}")
}

/// Adds a warning to the view of a new purchase of an offer whose earlier purchase,
/// `earlier`, had its grant refused: the new purchase needs its own payment.
fn with_refusal_warning(mut v: PurchaseView, earlier: Option<&str>) -> PurchaseView {
    if let Some(earlier) = earlier {
        let warning = format!(
            "an earlier purchase of this offer, {earlier}, was granted and its grant refused; \
             this new purchase needs its own payment"
        );
        v.note = Some(match v.note.take() {
            Some(n) => format!("{n}; {warning}"),
            None => warning,
        });
    }
    v
}

/// Checks that the `grant_id` of an install or redeem answer (hex, 16 bytes) names `grant`.
/// The ids are compared as bytes, so the case of the hex does not matter.
fn check_answer_grant_id(answer: &str, grant: &Grant) -> Result<(), String> {
    let id = hex_array::<16>(answer)
        .map_err(|e| format!("the answer's grant_id is not 16 bytes of hex: {e}"))?;
    if id != grant.grant_id {
        return Err("the answer names another grant".into());
    }
    Ok(())
}

/// An open sidecar: configuration, node client and locked state.
pub struct Bridge {
    cfg: Config,
    rpc: RpcClient,
    issuer_key: VerificationKey,
    issuer_key_bytes: [u8; 32],
    provider: [u8; 32],
    store: StateStore,
    state: StateFile,
    node_id: Option<[u8; 32]>,
    crash: Option<CrashPoint>,
    save_fault: Option<SaveFault>,
    /// An earlier save ended with an unknown outcome; nothing more is saved.
    unsettled: bool,
    profile: WalletExpiryProfile,
}

impl Bridge {
    /// Takes the state lock and loads the state. A second process on the same state file fails here.
    pub fn open(cfg: Config) -> Result<Self, BridgeError> {
        let key_bytes: [u8; 32] = hex_array(&cfg.issuer_public_key)
            .map_err(|e| BridgeError::Config(format!("issuer_public_key: {e}")))?;
        let issuer_key = codec::verification_key(key_bytes)
            .map_err(|_| BridgeError::Config("issuer_public_key is not an Ed25519 key".into()))?;
        let provider = hex_array(&cfg.provider_node_id)
            .map_err(|e| BridgeError::Config(format!("provider_node_id: {e}")))?;
        let rpc = RpcClient::from_cookie_file(cfg.node_rpc, &cfg.cookie_file)
            .map_err(BridgeError::Config)?;
        let profile = expiry::profile_by_name(&cfg.wallet_expiry_profile).ok_or_else(|| {
            BridgeError::Config(format!(
                "unknown wallet_expiry_profile {:?}; known: {}",
                cfg.wallet_expiry_profile,
                expiry::PROFILES
                    .iter()
                    .map(|p| p.name)
                    .collect::<Vec<_>>()
                    .join(", ")
            ))
        })?;
        let (store, state) = StateStore::open(&cfg.state_file)?;
        Ok(Bridge {
            cfg,
            rpc,
            issuer_key,
            issuer_key_bytes: key_bytes,
            provider,
            store,
            state,
            node_id: None,
            crash: None,
            save_fault: None,
            unsettled: false,
            profile,
        })
    }

    /// Test hook: make the next state write fail at `fault`. It applies to one write only.
    pub fn set_save_fault(&mut self, fault: Option<SaveFault>) {
        self.save_fault = fault;
    }

    /// Test hook: stop after the given state write.
    pub fn set_crash_point(&mut self, point: Option<CrashPoint>) {
        self.crash = point;
    }

    /// Test hook: another total time limit for each node call.
    pub fn set_rpc_timeout(&mut self, timeout: Duration) {
        self.rpc = self.rpc.clone().with_timeout(timeout);
    }

    /// The loaded state.
    pub fn state(&self) -> &StateFile {
        &self.state
    }

    /// A view of every purchase in the state.
    pub fn views(&self) -> Vec<PurchaseView> {
        (0..self.state.purchases.len())
            .map(|i| self.view(i, None))
            .collect()
    }

    fn view(&self, idx: usize, payment: Option<PaymentRequest>) -> PurchaseView {
        let p = &self.state.purchases[idx];
        let entitlement = p
            .grant
            .as_deref()
            .and_then(|g| hex_bytes(g).ok())
            .and_then(|g| codec::verify_grant(&g, &self.issuer_key).ok())
            .map(|g| g.entitlement);
        PurchaseView {
            request_id: p.request_id.clone(),
            purchase_id: p.purchase_id.clone(),
            service_kind: p.service_kind.clone(),
            offer_id: p.offer_id.clone(),
            stage: p.stage,
            last_status: p.last_status.clone(),
            payment,
            entitlement,
            output: p.output.clone(),
            note: p.note.clone(),
            released: p.released,
            warning: None,
        }
    }

    /// The other purchases of the same service kind and offer.
    fn siblings(&self, idx: usize) -> impl Iterator<Item = (usize, &Purchase)> + '_ {
        let p = &self.state.purchases[idx];
        let (kind, offer) = (p.service_kind.clone(), p.offer_id.clone());
        self.state
            .purchases
            .iter()
            .enumerate()
            .filter(move |(i, s)| *i != idx && s.service_kind == kind && s.offer_id == offer)
    }

    /// Another purchase of this offer that holds it with a grant, for example a released
    /// purchase whose grant arrived later.
    fn granted_sibling(&self, idx: usize) -> Option<String> {
        self.siblings(idx)
            .find(|(i, s)| self.holds_offer(*i) && s.grant.is_some())
            .map(|(_, s)| s.purchase_id.clone().unwrap_or_default())
    }

    /// Every released purchase of this offer that is still waiting at `invoiced`.
    fn released_siblings(&self, idx: usize) -> Vec<String> {
        self.siblings(idx)
            .filter(|(_, s)| s.released && s.stage == Stage::Invoiced)
            .map(|(_, s)| s.purchase_id.clone().unwrap_or_default())
            .collect()
    }

    fn view_note(&self, idx: usize, note: String) -> PurchaseView {
        let mut v = self.view(idx, None);
        v.note = Some(note);
        v
    }

    fn withheld(&self, idx: usize, reason: impl Into<String>) -> PurchaseView {
        self.view(idx, Some(PaymentRequest::Withheld(reason.into())))
    }

    /// Saves the whole state. After a save whose rename failed, the file's content is not
    /// known, so this bridge saves nothing more: it neither undoes nor repeats that save, and
    /// a later open reads what the file holds.
    fn persist(&mut self, point: Option<CrashPoint>) -> Result<(), BridgeError> {
        if self.unsettled {
            return Err(StateError::Unsettled(self.store.path().to_path_buf()).into());
        }
        match self.store.save_with(&self.state, self.save_fault.take()) {
            Ok(()) => {}
            Err(e @ StateError::RenameFailed { .. }) => {
                self.unsettled = true;
                return Err(e.into());
            }
            Err(e) => return Err(e.into()),
        }
        match point {
            Some(p) if self.crash == Some(p) => Err(BridgeError::SimulatedCrash(p)),
            _ => Ok(()),
        }
    }

    fn set_note(&mut self, idx: usize, note: Option<String>) -> Result<(), BridgeError> {
        self.state.purchases[idx].note = note;
        self.persist(None)
    }

    /// Calls a node method with typed parameters and a typed result.
    fn call<P: Serialize, R: DeserializeOwned>(
        &self,
        method: &str,
        params: &P,
    ) -> Result<R, RpcError> {
        let params = serde_json::to_value(params)
            .map_err(|e| RpcError::Protocol(format!("cannot encode {method} parameters: {e}")))?;
        let value = self.rpc.call(method, params)?;
        serde_json::from_value(value)
            .map_err(|e| RpcError::Protocol(format!("malformed {method} answer: {e}")))
    }

    fn node_id(&mut self) -> Result<[u8; 32], BridgeError> {
        if let Some(id) = self.node_id {
            return Ok(id);
        }
        let v = self
            .rpc
            .call("getminermeshinfo", json!([]))
            .map_err(|e| node_error("getminermeshinfo", e))?;
        let hex = v.get("node_id").and_then(Value::as_str).ok_or_else(|| {
            BridgeError::Node(
                "the node reports no v2 node ID (getminermeshinfo.node_id is null)".into(),
            )
        })?;
        let id = hex_array(hex)
            .map_err(|e| BridgeError::Node(format!("getminermeshinfo.node_id: {e}")))?;
        self.node_id = Some(id);
        Ok(id)
    }

    fn expectations(&mut self) -> Result<Expectations, BridgeError> {
        Ok(Expectations {
            network: self.cfg.network,
            issuer_key: self.issuer_key_bytes,
            provider_node_id: self.provider,
            client_node_id: self.node_id()?,
        })
    }

    fn adapter(&self, idx: usize) -> Result<&'static dyn ServiceAdapter, BridgeError> {
        let kind = &self.state.purchases[idx].service_kind;
        adapter_for(kind)
            .ok_or_else(|| BridgeError::Rejected(format!("no adapter for service kind {kind}")))
    }

    /// Whether a purchase still needs work. A redeemed purchase stays open only while its
    /// service says so: the relay stream until the provider reports it expired, a service
    /// redeemed with the provider not at all.
    fn is_open(&self, idx: usize) -> bool {
        let p = &self.state.purchases[idx];
        match p.stage {
            Stage::Redeemed => {
                adapter_for(&p.service_kind).is_none_or(|a| a.redemption().open_after_redemption())
            }
            stage => stage.is_open(),
        }
    }

    /// Whether this purchase keeps `buy` from starting another purchase of its offer: an open
    /// purchase does, except a released one that is still waiting at `invoiced`.
    fn holds_offer(&self, idx: usize) -> bool {
        let p = &self.state.purchases[idx];
        self.is_open(idx) && !(p.released && p.stage == Stage::Invoiced)
    }

    fn find(&self, which: &str) -> Result<usize, BridgeError> {
        let w = which.to_ascii_lowercase();
        if w.len() < 8 {
            return Err(BridgeError::Usage(
                "give at least 8 hex characters of a purchase_id or request_id".into(),
            ));
        }
        let matches: Vec<usize> = self
            .state
            .purchases
            .iter()
            .enumerate()
            .filter(|(_, p)| {
                p.request_id.starts_with(&w)
                    || p.purchase_id
                        .as_deref()
                        .is_some_and(|id| id.starts_with(&w))
            })
            .map(|(i, _)| i)
            .collect();
        match matches.as_slice() {
            [] => Err(BridgeError::NotFound(format!(
                "no purchase matches {which}"
            ))),
            [one] => Ok(*one),
            _ => Err(BridgeError::Usage(format!(
                "{which} matches more than one purchase"
            ))),
        }
    }

    /// Re-verifies the stored invoice's signature. Before a payment request is shown,
    /// `recheck_invoice` also runs the receipt checks again.
    fn stored_invoice(&self, idx: usize) -> Result<Invoice, BridgeError> {
        let hex = self.state.purchases[idx]
            .invoice
            .as_deref()
            .ok_or_else(|| BridgeError::Rejected("purchase has no stored invoice".into()))?;
        let bytes = hex_bytes(hex).map_err(BridgeError::Rejected)?;
        codec::verify_invoice(&bytes, &self.issuer_key)
            .map_err(|e| BridgeError::Rejected(format!("stored invoice no longer verifies: {e}")))
    }

    fn reject(&mut self, idx: usize, reason: String) -> Result<PurchaseView, BridgeError> {
        let p = &mut self.state.purchases[idx];
        p.stage = Stage::Rejected;
        p.note = Some(reason.clone());
        self.persist(None)?;
        Err(BridgeError::Rejected(reason))
    }

    fn keep_for_retry(&mut self, idx: usize, msg: String) -> Result<PurchaseView, BridgeError> {
        self.set_note(idx, Some(msg.clone()))?;
        Err(BridgeError::Retryable(msg))
    }

    /// Starts a purchase of an offer, or continues the open one for the same offer.
    pub fn buy(&mut self, service_kind: &str, offer_id: &str) -> Result<PurchaseView, BridgeError> {
        if !codec::is_service_kind(service_kind) {
            return Err(BridgeError::Usage(format!(
                "{service_kind:?} is not a versioned service kind such as {}",
                paid_services_relay::SERVICE_KIND
            )));
        }
        if !codec::is_offer_id(offer_id) {
            return Err(BridgeError::Usage(format!(
                "{offer_id:?} is not an offer id"
            )));
        }
        if adapter_for(service_kind).is_none() {
            return Err(BridgeError::Usage(format!(
                "this sidecar has no adapter for service kind {service_kind}"
            )));
        }
        // A purchase of this offer whose grant the provider refused: every `buy` that leads to
        // a new payment request for the offer says so.
        let refused_before = self
            .state
            .purchases
            .iter()
            .filter(|p| {
                p.service_kind == service_kind
                    && p.offer_id == offer_id
                    && p.stage == Stage::GrantRefused
            })
            .filter_map(|p| p.purchase_id.clone())
            .next_back();
        if let Some(idx) = (0..self.state.purchases.len()).find(|&i| {
            let p = &self.state.purchases[i];
            p.service_kind == service_kind && p.offer_id == offer_id && self.holds_offer(i)
        }) {
            return match self.state.purchases[idx].stage {
                Stage::Requested => self
                    .request_invoice(idx)
                    .map(|v| with_refusal_warning(v, refused_before.as_deref())),
                Stage::Invoiced => self
                    .present(idx, true)
                    .map(|v| with_refusal_warning(v, refused_before.as_deref())),
                _ => Ok(self.view_note(
                    idx,
                    "this offer already has a granted purchase; no new purchase was started".into(),
                )),
            };
        }
        let request_id = random_bytes::<16>()
            .map_err(|e| BridgeError::Config(format!("the OS random generator failed: {e}")))?;
        self.state.purchases.push(Purchase {
            request_id: hex::encode(request_id),
            service_kind: service_kind.to_string(),
            offer_id: offer_id.to_string(),
            stage: Stage::Requested,
            purchase_id: None,
            invoice: None,
            last_status: None,
            grant: None,
            output: None,
            note: None,
            released: false,
        });
        let idx = self.state.purchases.len() - 1;
        self.persist(Some(CrashPoint::AfterRequested))?;
        self.request_invoice(idx)
            .map(|v| with_refusal_warning(v, refused_before.as_deref()))
    }

    fn request_invoice(&mut self, idx: usize) -> Result<PurchaseView, BridgeError> {
        let exp = self.expectations()?;
        let adapter = self.adapter(idx)?;
        let params = {
            let p = &self.state.purchases[idx];
            RequestInvoiceParams {
                service_kind: p.service_kind.clone(),
                offer_id: p.offer_id.clone(),
                request_id: p.request_id.clone(),
            }
        };
        let answer: RequestInvoiceResult = match self.call(rpc::REQUEST_INVOICE, &params) {
            Ok(v) => v,
            Err(RpcError::Transport(e)) => {
                return Err(BridgeError::NodeUnreachable(format!(
                    "{} got no answer ({e}); the outcome is unknown. \
                     Run `resume` to retry with the same request_id",
                    rpc::REQUEST_INVOICE
                )))
            }
            Err(RpcError::Rpc { code, message }) if contract::is_final_invoice_error(code) => {
                return self.reject(
                    idx,
                    format!("the provider refused the invoice request (code {code}): {message}"),
                )
            }
            Err(RpcError::Rpc { code, message }) => {
                let what = match code {
                    contract::CODE_PROVIDER_UNREACHABLE => "the node could not reach the provider",
                    contract::CODE_DISABLED => "the paid-services module is disabled on the node",
                    _ => "the node answered with an unrecognized error code",
                };
                return self.keep_for_retry(
                    idx,
                    format!(
                        "{what} (code {code}): {message}. The purchase and its request_id are kept; \
                         run `resume` or `buy` again to retry the same request"
                    ),
                );
            }
            // The provider may already hold an invoice for this request_id, so a garbled
            // answer is retried like a lost one rather than ending the purchase.
            Err(RpcError::Protocol(e)) => {
                return self.keep_for_retry(
                    idx,
                    format!(
                        "malformed invoice answer ({e}). The purchase and its request_id are kept; \
                         run `resume` or `buy` again to retry the same request"
                    ),
                )
            }
        };
        let parsed = hex_array::<16>(&answer.purchase_id)
            .and_then(|pid| hex_bytes(&answer.invoice).map(|inv| (pid, inv)));
        let (purchase_id, invoice_bytes) = match parsed {
            Ok(x) => x,
            Err(e) => {
                return self.keep_for_retry(
                    idx,
                    format!(
                        "malformed invoice answer ({e}). The purchase and its request_id are kept; \
                         run `resume` or `buy` again to retry the same request"
                    ),
                )
            }
        };
        let inv = match codec::verify_invoice(&invoice_bytes, &self.issuer_key) {
            Ok(inv) => inv,
            Err(e) => return self.reject(idx, format!("invoice rejected: {e}")),
        };
        if let Err(e) = checks::check_invoice(
            &inv,
            &exp,
            &params.service_kind,
            &params.offer_id,
            &purchase_id,
            self.cfg.purchase_limit_zat,
        ) {
            return self.reject(idx, format!("invoice rejected: {e}"));
        }
        if let Err(e) = adapter.check_invoice(&inv) {
            return self.reject(idx, format!("invoice rejected by the service adapter: {e}"));
        }
        // A provider that lost its records may hand out a purchase_id again. Two open
        // purchases with one id could not be told apart, and a grant for one would pass the
        // checks of the other, so the new invoice is refused. Retrying the same request_id
        // would only return the same invoice.
        let pid_hex = hex::encode(purchase_id);
        if let Some(other) = self.state.purchases.iter().enumerate().find(|(i, p)| {
            *i != idx && self.is_open(*i) && p.purchase_id.as_deref() == Some(pid_hex.as_str())
        }) {
            let other = other.1.request_id.clone();
            return self.reject(
                idx,
                format!(
                    "invoice rejected: the provider gave purchase_id {pid_hex}, which the open \
                     purchase with request {other} already has"
                ),
            );
        }
        {
            let p = &mut self.state.purchases[idx];
            p.purchase_id = Some(hex::encode(purchase_id));
            p.invoice = Some(hex::encode(&invoice_bytes));
            p.stage = Stage::Invoiced;
            p.note = None;
        }
        self.persist(Some(CrashPoint::AfterInvoiced))?;
        self.present(idx, false)
    }

    /// Runs the receipt checks again on a stored invoice before a payment request is shown:
    /// the current network, issuer, provider and client NodeId, the purchase's service kind,
    /// offer and purchase_id, the current purchase limit and the service adapter. A failure
    /// only withholds the request. The purchase is not changed, so a grant for it can still
    /// be fetched and redeemed.
    fn recheck_invoice(&mut self, idx: usize, inv: &Invoice) -> Result<(), String> {
        let (service_kind, offer_id, purchase_id) = {
            let p = &self.state.purchases[idx];
            let pid = p
                .purchase_id
                .as_deref()
                .ok_or_else(|| "the purchase has no purchase_id".to_string())?;
            (
                p.service_kind.clone(),
                p.offer_id.clone(),
                hex_array::<16>(pid)?,
            )
        };
        let exp = self.expectations().map_err(|e| e.to_string())?;
        let adapter = self.adapter(idx).map_err(|e| e.to_string())?;
        checks::check_invoice(
            inv,
            &exp,
            &service_kind,
            &offer_id,
            &purchase_id,
            self.cfg.purchase_limit_zat,
        )
        .map_err(|e| e.to_string())?;
        adapter.check_invoice(inv)
    }

    /// Offers the payment request only while the stored invoice still passes the receipt
    /// checks, the provider still reports the purchase as pending and the offer window is
    /// open. Otherwise it is withheld. An Expired answer without a grant also closes the
    /// purchase, as `status` does, so `buy`, `show` and `resume` can close it too.
    fn present(&mut self, idx: usize, reshown: bool) -> Result<PurchaseView, BridgeError> {
        // A released purchase is never offered again, whatever the provider says now.
        if self.state.purchases[idx].released {
            return Ok(self.withheld(
                idx,
                "this purchase was released after the provider answered NotFound; its payment \
                 request is never shown again. `status` still follows it",
            ));
        }
        // Only after a release can two purchases of one offer be open; once one holds a
        // grant, the other is not offered.
        if let Some(other) = self.granted_sibling(idx) {
            return Ok(self.withheld(
                idx,
                format!(
                    "another purchase of this offer, {other}, already has a grant; no payment \
                     request shown"
                ),
            ));
        }
        let inv = self.stored_invoice(idx)?;
        if let Err(reason) = self.recheck_invoice(idx, &inv) {
            return Ok(self.withheld(
                idx,
                format!(
                    "the stored invoice was not confirmed against the current configuration \
                     ({reason}); no payment request shown"
                ),
            ));
        }
        let pid = self.state.purchases[idx]
            .purchase_id
            .clone()
            .ok_or_else(|| BridgeError::Rejected("invoiced purchase has no purchase_id".into()))?;
        let answer: GetGrantResult = match self.call(
            rpc::GET_GRANT,
            &GetGrantParams { purchase_id: pid },
        ) {
            Ok(v) => v,
            Err(e) => {
                return Ok(self.withheld(
                    idx,
                    format!("could not confirm that the purchase is still pending ({e}); no payment request shown"),
                ))
            }
        };
        let status = status_name(answer.status);
        if self.state.purchases[idx].last_status.as_deref() != Some(status.as_str()) {
            self.state.purchases[idx].last_status = Some(status.clone());
            self.persist(None)?;
        }
        match answer.status {
            PurchaseStatus::Pending => {}
            // The same rule as `status`: Expired without a grant closes the purchase, so the
            // next `buy` of this offer starts a new one.
            PurchaseStatus::Expired if answer.grant.is_none() => {
                self.state.purchases[idx].stage = Stage::Expired;
                self.set_note(idx, None)?;
                return Ok(self.withheld(
                    idx,
                    "purchase status is Expired; no payment request shown",
                ));
            }
            PurchaseStatus::PaymentSeen => {
                return Ok(self.withheld(
                    idx,
                    "the provider has seen a payment that is still short of its confirmations; \
                     no payment request shown. Run `status` to follow it",
                ))
            }
            PurchaseStatus::NotFound => {
                return Ok(self.withheld(
                    idx,
                    "purchase status is NotFound: the provider does not know this purchase for \
                     this node. That does not show that it was unpaid: if you paid this request, \
                     do not pay again. No payment request shown. Run `status` for a diagnosis; \
                     `release PURCHASE --accept-second-payment-risk` frees the offer and keeps \
                     this record",
                ))
            }
            _ => {
                return Ok(self.withheld(
                    idx,
                    format!("purchase status is {status}; no payment request shown. Run `status` to follow it"),
                ))
            }
        }
        let tip = self
            .rpc
            .call("getblockcount", json!([]))
            .ok()
            .and_then(|v| v.as_u64())
            .and_then(|t| u32::try_from(t).ok());
        let payment = match self.offer_window(&inv, tip) {
            Err(reason) => PaymentRequest::Withheld(reason),
            Ok(expected_expiry) => {
                let request = uri::build_payment_uri(&inv);
                uri::verify_payment_uri(&request, &inv, self.cfg.network)
                    .map_err(BridgeError::Rejected)?;
                PaymentRequest::Offered {
                    uri: request,
                    amount_zat: inv.amount_zat,
                    deadline_height: inv.deadline_height,
                    expected_expiry,
                    reshown,
                }
            }
        };
        let offered = matches!(payment, PaymentRequest::Offered { .. });
        let mut view = self.view(idx, Some(payment));
        let released = self.released_siblings(idx);
        if offered && !released.is_empty() {
            view.warning = Some(format!(
                "earlier purchases of this offer were released after NotFound, and whether they \
                 were paid is unknown: {}. If you paid any of them, paying this request is an \
                 additional payment",
                released.join(", ")
            ));
        }
        Ok(view)
    }

    /// The offer window: a request is offered only while a wallet following the configured
    /// profile would set an expiry that, with the margin, stays at or below the deadline.
    /// Returns that expected expiry. This narrows when the request is shown; it does not stop
    /// a user from paying later, so a late payment can still miss the deadline rule.
    fn offer_window(&self, inv: &Invoice, tip: Option<u32>) -> Result<u32, String> {
        let tip = tip.ok_or("could not read the node's chain height; no payment request shown")?;
        let expiry = self
            .profile
            .expiry_for_tip(self.cfg.network, tip)
            .ok_or_else(|| {
                format!(
                    "the expiry profile {} has no upgrade schedule for this network; no payment request shown",
                    self.profile.name
                )
            })?;
        let latest = expiry.saturating_add(self.cfg.offer_margin_blocks);
        if latest > inv.deadline_height {
            return Err(format!(
                "offer window closed: at tip {tip} a wallet following {} would set nExpiryHeight {expiry}, \
                 and with the margin of {} blocks that passes the deadline {}; no payment request shown",
                self.profile.name, self.cfg.offer_margin_blocks, inv.deadline_height
            ));
        }
        Ok(expiry)
    }

    /// Asks the provider (through the node) for the status of open purchases.
    ///
    /// With one named purchase, its error is the command's error. Without one, a failing
    /// purchase gets a note and the others are still followed, as in `resume`; a state error
    /// or a simulated crash still stops the command.
    pub fn status(&mut self, which: Option<&str>) -> Result<Vec<PurchaseView>, BridgeError> {
        if let Some(w) = which {
            let idx = self.find(w)?;
            return Ok(vec![self.refresh(idx)?]);
        }
        let mut out = Vec::new();
        for idx in self.open_indices() {
            match self.refresh(idx) {
                Ok(v) => out.push(v),
                Err(e @ (BridgeError::SimulatedCrash(_) | BridgeError::State(_))) => return Err(e),
                Err(e) => out.push(self.view_note(idx, e.to_string())),
            }
        }
        Ok(out)
    }

    fn open_indices(&self) -> Vec<usize> {
        (0..self.state.purchases.len())
            .filter(|&i| self.is_open(i))
            .collect()
    }

    fn refresh(&mut self, idx: usize) -> Result<PurchaseView, BridgeError> {
        let result = match self.state.purchases[idx].stage {
            Stage::Requested => Ok(self.view_note(
                idx,
                "no verified invoice yet; run `resume` to retry the invoice request with the same request_id".into(),
            )),
            Stage::Rejected | Stage::Expired | Stage::GrantRefused => Ok(self.view(idx, None)),
            Stage::Granted => self.redeem(idx),
            Stage::Invoiced | Stage::Redeemed => self.poll_grant(idx),
        };
        match result {
            Err(BridgeError::NodeUnreachable(e)) | Err(BridgeError::Node(e)) => {
                Ok(self.view_note(idx, format!("{e}; nothing was changed")))
            }
            other => other,
        }
    }

    fn poll_grant(&mut self, idx: usize) -> Result<PurchaseView, BridgeError> {
        let inv = self.stored_invoice(idx)?;
        let exp = self.expectations()?;
        let answer: GetGrantResult = self
            .call(
                rpc::GET_GRANT,
                &GetGrantParams {
                    purchase_id: hex::encode(inv.purchase_id),
                },
            )
            .map_err(|e| node_error(rpc::GET_GRANT, e))?;
        self.state.purchases[idx].last_status = Some(status_name(answer.status));

        match (answer.status, answer.grant) {
            (PurchaseStatus::Issued | PurchaseStatus::Expired, Some(g)) => {
                if let Err(reason) = self.accept_grant(idx, &g, &inv, &exp) {
                    self.set_note(
                        idx,
                        Some(format!("grant rejected: {reason}; nothing was redeemed")),
                    )?;
                    return Ok(self.view(idx, None));
                }
                if answer.status == PurchaseStatus::Expired {
                    self.state.purchases[idx].stage = Stage::Expired;
                    self.set_note(idx, None)?;
                    return Ok(self.view(idx, None));
                }
                if self.state.purchases[idx].stage == Stage::Redeemed {
                    self.persist(None)?;
                    return Ok(self.view(idx, None));
                }
                self.state.purchases[idx].stage = Stage::Granted;
                self.state.purchases[idx].note = None;
                self.persist(Some(CrashPoint::AfterGranted))?;
                self.redeem(idx)
            }
            (PurchaseStatus::Issued, None) => {
                self.set_note(
                    idx,
                    Some("the answer said Issued but carried no grant; ignored. Access is only taken from a verified grant".into()),
                )?;
                Ok(self.view(idx, None))
            }
            (PurchaseStatus::Expired, None) => {
                self.state.purchases[idx].stage = Stage::Expired;
                self.set_note(idx, None)?;
                Ok(self.view(idx, None))
            }
            (PurchaseStatus::Unknown, _) => {
                self.set_note(idx, Some("unknown provider status; ignored".into()))?;
                Ok(self.view(idx, None))
            }
            // NotFound is not final: the purchase and its records stay as they are. The
            // diagnosis is reported, not stored, so a stored note is kept and no diagnosis
            // outlives the answer it describes.
            (PurchaseStatus::NotFound, _) => {
                self.persist(None)?;
                let note = self.not_found_note(idx, &inv, &exp);
                Ok(self.view_note(idx, note))
            }
            _ => {
                self.persist(None)?;
                Ok(self.view(idx, None))
            }
        }
    }

    /// What a NotFound answer can and cannot tell. The invoice names the client NodeId it was
    /// issued to, so a changed node identity is detected here; lost provider records and a
    /// node that reaches another provider look the same.
    fn not_found_note(&self, idx: usize, inv: &Invoice, exp: &Expectations) -> String {
        if inv.client_node_id != exp.client_node_id {
            return format!(
                "the provider does not know this purchase for this node: the invoice is bound to \
                 NodeId {}, and the node now reports {}. A provider answers NotFound to another \
                 NodeId, so this says nothing about the purchase. Restore the node's identity and \
                 the purchase is followed again. Nothing was changed",
                hex::encode(inv.client_node_id),
                hex::encode(exp.client_node_id)
            );
        }
        let p = &self.state.purchases[idx];
        let mut note = "the provider does not know this purchase for this node. The sidecar \
                        cannot tell lost provider records from a node that reaches another \
                        provider, and NotFound does not show that the invoice was unpaid. \
                        Nothing was changed"
            .to_string();
        if p.released {
            note.push_str("; this purchase was released and is still followed");
        } else if p.stage == Stage::Invoiced && p.grant.is_none() {
            note.push_str(
                ". If the stored invoice still matches the configuration, `release PURCHASE \
                 --accept-second-payment-risk` frees its offer for a new purchase; this record \
                 is kept and still followed",
            );
        }
        if let Some(stored) = &p.note {
            note.push_str(&format!(". Stored note: {stored}"));
        }
        note
    }

    fn accept_grant(
        &mut self,
        idx: usize,
        grant_hex: &str,
        inv: &Invoice,
        exp: &Expectations,
    ) -> Result<(), String> {
        let adapter = self.adapter(idx).map_err(|e| e.to_string())?;
        let bytes = hex_bytes(grant_hex)?;
        let grant = codec::verify_grant(&bytes, &self.issuer_key).map_err(|e| e.to_string())?;
        checks::check_grant(&grant, inv, exp).map_err(|e| e.to_string())?;
        adapter.check_grant(&grant)?;
        let encoded = hex::encode(&bytes);
        let p = &mut self.state.purchases[idx];
        if let Some(existing) = &p.grant {
            if existing != &encoded {
                return Err(
                    "the provider returned a different grant for the same purchase; the first one is kept"
                        .into(),
                );
            }
        }
        p.grant = Some(encoded);
        Ok(())
    }

    /// Redeems the stored grant the way its service's adapter says.
    fn redeem(&mut self, idx: usize) -> Result<PurchaseView, BridgeError> {
        let grant_hex = self.state.purchases[idx]
            .grant
            .clone()
            .ok_or_else(|| BridgeError::Rejected("purchase has no stored grant".into()))?;
        let bytes = hex_bytes(&grant_hex).map_err(BridgeError::Rejected)?;
        let grant = codec::verify_grant(&bytes, &self.issuer_key)
            .map_err(|e| BridgeError::Rejected(format!("stored grant no longer verifies: {e}")))?;
        match self.adapter(idx)?.redemption() {
            Redemption::InstallOnNode => self.install(idx, grant_hex, &grant),
            Redemption::RedeemWithProvider => self.redeem_with_provider(idx, grant_hex, &grant),
        }
    }

    /// Installs the grant on the user's own node. Installing the same bytes again changes
    /// nothing, and the purchase stays open until the provider reports it expired.
    fn install(
        &mut self,
        idx: usize,
        grant_hex: String,
        grant: &Grant,
    ) -> Result<PurchaseView, BridgeError> {
        let answer: Result<InstallGrantResult, RpcError> =
            self.call(rpc::INSTALL_GRANT, &InstallGrantParams { grant: grant_hex });
        match answer {
            Ok(r) => {
                let mismatch = if r.installed {
                    check_answer_grant_id(&r.grant_id, grant).err()
                } else {
                    Some("installed is false".to_string())
                };
                if let Some(reason) = mismatch {
                    self.set_note(
                        idx,
                        Some(format!(
                            "the node's install answer does not match the grant ({reason}); not \
                             marked redeemed"
                        )),
                    )?;
                    return Ok(self.view(idx, None));
                }
                let p = &mut self.state.purchases[idx];
                if p.stage != Stage::Expired {
                    p.stage = Stage::Redeemed;
                }
                p.note = None;
                self.persist(Some(CrashPoint::AfterRedeemed))?;
                Ok(self.view(idx, None))
            }
            Err(RpcError::Transport(e)) => {
                self.set_note(
                    idx,
                    Some(format!(
                        "{} got no answer ({e}); run `resume` to install the same grant again",
                        rpc::INSTALL_GRANT
                    )),
                )?;
                Ok(self.view(idx, None))
            }
            Err(e) => {
                self.set_note(idx, Some(format!("the node refused the grant: {e}")))?;
                Ok(self.view(idx, None))
            }
        }
    }

    /// Presents the stored grant to the provider, through the node, and stores the checked
    /// output, which finishes the purchase. Under the proposed contract the grant is the
    /// idempotency key, so a lost or unusable answer is retried with the same grant; the
    /// sidecar never asks for a second grant.
    fn redeem_with_provider(
        &mut self,
        idx: usize,
        grant_hex: String,
        grant: &Grant,
    ) -> Result<PurchaseView, BridgeError> {
        let adapter = self.adapter(idx)?;
        let answer: Result<RedeemGrantResult, RpcError> =
            self.call(rpc::REDEEM_GRANT, &RedeemGrantParams { grant: grant_hex });
        let r = match answer {
            Ok(r) => r,
            Err(e @ (RpcError::Transport(_) | RpcError::Protocol(_))) => {
                self.set_note(
                    idx,
                    Some(format!(
                        "{} did not complete ({e}); the outcome is unknown. Run `resume` to present \
                         the same grant again",
                        rpc::REDEEM_GRANT
                    )),
                )?;
                return Ok(self.view(idx, None));
            }
            Err(RpcError::Rpc { code, message }) if contract::is_redeem_refusal(code) => {
                return self.confirm_refusal(idx, grant, &message);
            }
            Err(e) => {
                self.set_note(
                    idx,
                    Some(format!(
                        "{} failed ({e}); the outcome is unknown. Run `resume` to present the \
                         same grant again",
                        rpc::REDEEM_GRANT
                    )),
                )?;
                return Ok(self.view(idx, None));
            }
        };
        let checked = hex_bytes(&r.output).and_then(|output| {
            check_answer_grant_id(&r.grant_id, grant)?;
            adapter.check_output(grant, &output).map(|()| output)
        });
        let output = match checked {
            Ok(output) => output,
            Err(reason) => {
                self.set_note(
                    idx,
                    Some(format!(
                        "the redemption answer failed a check ({reason}); not marked redeemed. \
                         Run `resume` to present the same grant again"
                    )),
                )?;
                return Ok(self.view(idx, None));
            }
        };
        let p = &mut self.state.purchases[idx];
        p.output = Some(hex::encode(&output));
        p.stage = Stage::Redeemed;
        p.note = None;
        self.persist(Some(CrashPoint::AfterRedeemed))?;
        Ok(self.view(idx, None))
    }

    /// Decides what a code 4 from `paidsvc_redeemgrant` means for the purchase. The sidecar
    /// treats the refusal as final, and closes the purchase, only when nothing it can check
    /// points elsewhere:
    /// - the grant still passes every check against the node's identity, read again here, and
    ///   the configuration (a node that now reports another NodeId is answered code 4 too);
    /// - the provider still reports the same grant as issued (a provider that lost its
    ///   records answers code 4 and no longer knows the purchase).
    ///
    /// Otherwise the purchase stays open with its grant, and `resume` presents the same grant
    /// again.
    fn confirm_refusal(
        &mut self,
        idx: usize,
        grant: &Grant,
        message: &str,
    ) -> Result<PurchaseView, BridgeError> {
        let refused = format!("the provider refused the grant with code 4 ({message})");
        // The NodeId read earlier in this run may be stale; the check needs the current one.
        self.node_id = None;
        let matches_now = match self.expectations() {
            Err(e) => Err(format!(
                "the node's identity could not be read to check the grant ({e})"
            )),
            Ok(exp) => self
                .stored_invoice(idx)
                .map_err(|e| e.to_string())
                .and_then(|inv| {
                    checks::check_grant(grant, &inv, &exp)
                        .map_err(|e| e.to_string())
                        .and_then(|()| self.adapter(idx).map_err(|e| e.to_string()))
                        .and_then(|a| a.check_grant(grant))
                        .map_err(|e| {
                            format!("the grant does not match this node or configuration now ({e})")
                        })
                }),
        };
        if let Err(why) = matches_now {
            return self.keep_granted(idx, format!("{refused}, but {why}"));
        }

        let stored = self.state.purchases[idx]
            .grant
            .as_deref()
            .and_then(|g| hex_bytes(g).ok());
        let answer: Result<GetGrantResult, RpcError> = self.call(
            rpc::GET_GRANT,
            &GetGrantParams {
                purchase_id: hex::encode(grant.purchase_id),
            },
        );
        let reported = match answer {
            Err(e) => Err(format!("{} failed ({e})", rpc::GET_GRANT)),
            Ok(a) => {
                self.state.purchases[idx].last_status = Some(status_name(a.status));
                let reported_grant = a.grant.as_deref().and_then(|g| hex_bytes(g).ok());
                match a.status {
                    PurchaseStatus::Issued
                        if reported_grant.is_some() && reported_grant == stored =>
                    {
                        Ok(())
                    }
                    PurchaseStatus::NotFound => Err(
                        "the provider reports the purchase as NotFound. A provider that lost its \
                         records answers this way, which breaks the proposed contract"
                            .to_string(),
                    ),
                    PurchaseStatus::Issued if reported_grant.is_none() => Err(
                        "the provider reports the purchase as Issued without a usable grant"
                            .to_string(),
                    ),
                    PurchaseStatus::Issued => Err(
                        "the provider reports another grant for this purchase as issued"
                            .to_string(),
                    ),
                    status => Err(format!(
                        "the provider reports the purchase as {}",
                        status_name(status)
                    )),
                }
            }
        };
        if let Err(why) = reported {
            return self.keep_granted(
                idx,
                format!("{refused}, but {why}, so the refusal is not shown to be final"),
            );
        }

        let p = &mut self.state.purchases[idx];
        p.stage = Stage::GrantRefused;
        p.note = Some(format!(
            "{refused}. The grant still matches this node and the provider still reports it as \
             issued, so the refusal is treated as final for this grant. Under the proposed \
             contract a code 4 means nothing was redeemed. The issuer had granted this \
             purchase; its request_id, purchase_id, invoice and grant are kept. Buying the \
             offer again starts a new purchase that needs its own payment"
        ));
        self.persist(None)?;
        Ok(self.view(idx, None))
    }

    /// Keeps a purchase at `granted` with its grant, explaining why.
    fn keep_granted(&mut self, idx: usize, why: String) -> Result<PurchaseView, BridgeError> {
        self.set_note(
            idx,
            Some(format!(
                "{why}; the purchase stays open, and `resume` presents the same grant again"
            )),
        )?;
        Ok(self.view(idx, None))
    }

    /// Finishes whatever a lost answer or a restart left open, always with the stored ids.
    pub fn resume(&mut self) -> Result<Vec<PurchaseView>, BridgeError> {
        let mut out = Vec::new();
        for idx in self.open_indices() {
            let result = match self.state.purchases[idx].stage {
                Stage::Requested => self.request_invoice(idx),
                Stage::Invoiced => match self.refresh(idx) {
                    Ok(_) if self.state.purchases[idx].stage == Stage::Invoiced => {
                        self.present(idx, true)
                    }
                    other => other,
                },
                Stage::Granted => self.redeem(idx),
                Stage::Redeemed => self.redeem(idx).and_then(|_| self.refresh(idx)),
                Stage::Rejected | Stage::Expired | Stage::GrantRefused => Ok(self.view(idx, None)),
            };
            match result {
                Ok(v) => out.push(v),
                Err(e @ (BridgeError::SimulatedCrash(_) | BridgeError::State(_))) => return Err(e),
                Err(e) => out.push(self.view_note(idx, e.to_string())),
            }
        }
        Ok(out)
    }

    /// Frees the offer of an invoiced purchase that the provider answers NotFound for, at the
    /// user's explicit request.
    ///
    /// The purchase keeps its ids, invoice, stage and grant field, and `status` and `resume`
    /// still follow it, so a grant that arrives later is still checked and, if it passes,
    /// installed. Its last status becomes NotFound, and its note is replaced by one that also
    /// keeps the earlier status and note. Its payment request is never shown again. Nothing
    /// else is started: no invoice request, no payment.
    ///
    /// Refused, with nothing changed, unless all of these hold: the risk is accepted; the
    /// purchase is invoiced, without a grant and not yet released; its stored invoice still
    /// verifies, is bound to the NodeId the node reports now, and passes the receipt checks
    /// against the current configuration (limit included); and the provider answers NotFound
    /// to a `paidsvc_getgrant` sent in this command. That answer is not evidence that the
    /// invoice was unpaid; it only shows that the provider does not know the purchase for this
    /// node. Only the provider's current answer is consulted, not an earlier recorded status.
    pub fn release(
        &mut self,
        which: &str,
        accept_second_payment_risk: bool,
    ) -> Result<PurchaseView, BridgeError> {
        if !accept_second_payment_risk {
            return Err(BridgeError::Usage(RELEASE_RISK.into()));
        }
        let idx = self.find(which)?;
        {
            let p = &self.state.purchases[idx];
            if p.released {
                return Err(BridgeError::Refused(
                    "this purchase was already released; nothing was changed".into(),
                ));
            }
            if p.stage != Stage::Invoiced || p.grant.is_some() {
                return Err(BridgeError::Refused(format!(
                    "only an invoiced purchase without a grant can be released, and this one is \
                     {}; nothing was changed",
                    p.stage.as_str()
                )));
            }
        }
        let inv = self.stored_invoice(idx)?;
        // Read the node's NodeId again: a NotFound for another NodeId says nothing about
        // this purchase, and the identity may have been restored since it was cached. The CLI
        // runs one command per process and reads it fresh anyway; this covers a long-lived
        // caller of the library.
        self.node_id = None;
        let node = self.node_id()?;
        if inv.client_node_id != node {
            return Err(BridgeError::Refused(format!(
                "the invoice is bound to NodeId {}, but the node now reports {}. A provider \
                 answers NotFound to another NodeId, so its answer says nothing about this \
                 purchase. Restore the node's identity and run `status`; nothing was changed",
                hex::encode(inv.client_node_id),
                hex::encode(node)
            )));
        }
        if let Err(reason) = self.recheck_invoice(idx, &inv) {
            return Err(BridgeError::Refused(format!(
                "the stored invoice does not match the current configuration ({reason}); \
                 nothing was changed"
            )));
        }
        let answer: GetGrantResult = self
            .call(
                rpc::GET_GRANT,
                &GetGrantParams {
                    purchase_id: hex::encode(inv.purchase_id),
                },
            )
            .map_err(|e| node_error(rpc::GET_GRANT, e))?;
        if answer.status != PurchaseStatus::NotFound {
            return Err(BridgeError::Refused(format!(
                "the provider now reports {}; only a purchase it answers NotFound for can be \
                 released. Run `status`; nothing was changed",
                status_name(answer.status)
            )));
        }
        // The status and note this record held before stay in the new note, so a trace such as
        // an earlier Issued answer whose grant failed its checks is not lost.
        let p = &mut self.state.purchases[idx];
        let earlier = (p.last_status.clone(), p.note.clone());
        let mut note = RELEASED_NOTE.to_string();
        note.push_str(&format!(
            ". Before the release, the last provider status was {}",
            earlier.0.as_deref().unwrap_or("not recorded")
        ));
        if let Some(n) = &earlier.1 {
            note.push_str(&format!(" and the note was: {n}"));
        }
        p.released = true;
        p.last_status = Some(status_name(answer.status));
        p.note = Some(note);
        match self.persist(None) {
            Ok(()) => Ok(self.view(idx, None)),
            // Nothing was written by this call: the save stopped before the rename, or was
            // refused after an earlier unknown outcome. The release is undone in memory too.
            Err(e @ BridgeError::State(StateError::NotSaved { .. } | StateError::Unsettled(_))) => {
                let p = &mut self.state.purchases[idx];
                p.released = false;
                (p.last_status, p.note) = earlier;
                Err(e)
            }
            // NotDurable: the file holds the release, so memory keeps it too. RenameFailed:
            // whether the file holds it is not known, so it is not undone on a guess, and the
            // bridge saves nothing more. In neither case is the save repeated.
            Err(e) => Err(e),
        }
    }

    /// Shows the payment request of an invoiced purchase again, under the same rules as `buy`.
    pub fn show(&mut self, which: &str) -> Result<PurchaseView, BridgeError> {
        let idx = self.find(which)?;
        match self.state.purchases[idx].stage {
            Stage::Invoiced => self.present(idx, true),
            Stage::Requested => Ok(self.withheld(idx, "no verified invoice yet; run `resume`")),
            Stage::Rejected => Ok(self.withheld(
                idx,
                "the invoice failed a check; it is never shown as a payment request",
            )),
            Stage::Granted | Stage::Redeemed => {
                Ok(self.withheld(idx, "a grant was already issued for this purchase"))
            }
            Stage::Expired => Ok(self.withheld(idx, "the purchase expired")),
            Stage::GrantRefused => Ok(self.withheld(
                idx,
                "the provider refused this purchase's grant after the issuer granted it; no \
                 payment request is shown",
            )),
        }
    }
}
