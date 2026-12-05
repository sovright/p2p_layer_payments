//! The verifiable link between a purchase, its credits and one Moderator.
//!
//! The issuer-signed [`Invoice`] carries it:
//! - `service_kind` = [`SERVICE_KIND`];
//! - `terms` = [`Terms::Quota`]; `units` is the number of credits;
//! - `service_params` = a version byte, the Moderator's `key_id` (32 bytes) and
//!   [`context_digest`] (32 bytes).
//!
//! The client checks it before it builds a request, and the provider checks it before it
//! issues, each against the [`PqModeratorConfig`] it holds. The signature is the issuer's
//! Ed25519 invoice signature from `paid-services-types`; nothing new is signed here.

use guac::pq::PqModeratorConfig;
use paid_services_types::codec::{self, Invoice, Network, Terms};
use sha2::{Digest, Sha256};

/// The versioned service kind of a PQ credit purchase.
pub const SERVICE_KIND: &str = "mole.pq.credits/1";

const PARAMS_VERSION: u8 = 1;
const PARAMS_LEN: usize = 1 + 32 + 32;
const CONTEXT_DOMAIN: &[u8] = b"paid-services-mole/v1/moderator-context";

/// SHA-256 over a domain, the Moderator endpoint and its context, each length-prefixed.
pub fn context_digest(config: &PqModeratorConfig) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(CONTEXT_DOMAIN);
    for part in [config.endpoint().as_str().as_bytes(), config.context()] {
        h.update((part.len() as u64).to_be_bytes());
        h.update(part);
    }
    h.finalize().into()
}

/// The `service_params` naming this Moderator.
pub fn encode_params(config: &PqModeratorConfig) -> Vec<u8> {
    let mut out = Vec::with_capacity(PARAMS_LEN);
    out.push(PARAMS_VERSION);
    out.extend_from_slice(&config.key_id());
    out.extend_from_slice(&context_digest(config));
    out
}

/// What a party expects of an invoice besides the Moderator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Expected {
    /// Network.
    pub network: Network,
    /// The pinned issuer key.
    pub issuer_key: [u8; 32],
    /// The provider's NodeId.
    pub provider_node_id: [u8; 32],
    /// The client's NodeId: the client's own, or on the provider side the caller's NodeId from
    /// a [`crate::provider::CallerContext`]. `None` skips the check.
    pub client_node_id: Option<[u8; 32]>,
}

/// A checked credit purchase.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CreditOffer {
    /// The purchase.
    pub purchase_id: [u8; 16],
    /// Credits the purchase buys.
    pub credits: u64,
    /// The invoiced amount.
    pub amount_zat: u64,
    /// SHA-256 of the signed invoice bytes.
    pub invoice_digest: [u8; 32],
}

/// Why an invoice does not authorise a credential from this Moderator.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum MappingError {
    /// The signature or encoding is bad.
    #[error("invoice: {0}")]
    Codec(String),
    /// A field differs from what this party expects.
    #[error("invoice {field} does not match")]
    Field {
        /// The field.
        field: &'static str,
    },
    /// The terms are not a positive quota.
    #[error("invoice terms are not a positive credit quota")]
    Terms,
    /// The params name another Moderator key, another context, or an unknown version.
    #[error("invoice names another Moderator key or context, or unknown params")]
    Moderator,
}

/// Verifies the signed invoice and its link to `config`.
pub fn check_invoice(
    signed: &[u8],
    expected: &Expected,
    config: &PqModeratorConfig,
) -> Result<CreditOffer, MappingError> {
    let key = codec::verification_key(expected.issuer_key)
        .map_err(|e| MappingError::Codec(e.to_string()))?;
    let invoice: Invoice =
        codec::verify_invoice(signed, &key).map_err(|e| MappingError::Codec(e.to_string()))?;
    let field = |field| Err(MappingError::Field { field });
    if invoice.network != expected.network {
        return field("network");
    }
    if invoice.issuer_key != expected.issuer_key {
        return field("issuer_key");
    }
    if invoice.provider_node_id != expected.provider_node_id {
        return field("provider_node_id");
    }
    if let Some(client) = expected.client_node_id {
        if invoice.client_node_id != client {
            return field("client_node_id");
        }
    }
    if invoice.service_kind != SERVICE_KIND {
        return field("service_kind");
    }
    let credits = match invoice.terms {
        Terms::Quota { units } if units > 0 => units,
        _ => return Err(MappingError::Terms),
    };
    if invoice.service_params != encode_params(config) {
        return Err(MappingError::Moderator);
    }
    Ok(CreditOffer {
        purchase_id: invoice.purchase_id,
        credits,
        amount_zat: invoice.amount_zat,
        invoice_digest: Sha256::digest(signed).into(),
    })
}
