//! Error codes of the proposed `paidsvc_*` contract, shared by the bridge and the mock node.
//!
//! These are prototype values for a proposed contract. They are not Zakura RPCs or Zakura
//! error codes.
//!
//! For `paidsvc_requestinvoice` only [`CODE_REJECTED`] is final. Every other code, including
//! codes the bridge does not recognise and standard JSON-RPC codes, leaves the purchase and its
//! request_id in place. `resume` or the next `buy` then retries the same request.

/// The paid-stream service is disabled in the node's config. This says nothing about the purchase.
pub const CODE_DISABLED: i64 = 1;

/// The node could not reach the provider, or the provider did not answer. The provider may or
/// may not have recorded the request, so retry with the same request_id.
pub const CODE_PROVIDER_UNREACHABLE: i64 = 2;

/// The provider definitively refused this request, for example `RequestConflict` or
/// `UnknownService`. Final for this request_id.
pub const CODE_REJECTED: i64 = 3;

/// `paidsvc_installgrant`: the node refused the grant. `paidsvc_redeemgrant`: the provider
/// refused it, for example a grant it does not redeem that way (see [`is_redeem_refusal`]).
pub const CODE_INVALID_GRANT: i64 = 4;

/// The mock node only: its control methods, and an answer the mock cannot build (an encoding
/// failure, or a mock tip too high for an invoice deadline). Not final for an invoice request.
pub const CODE_MOCK_CONTROL: i64 = 9;

/// Whether an error answer to `paidsvc_requestinvoice` ends the purchase.
pub fn is_final_invoice_error(code: i64) -> bool {
    code == CODE_REJECTED
}

/// Whether an error answer to `paidsvc_redeemgrant` is the provider's refusal of the grant
/// (code 4). Every other code, and no answer, leaves the outcome unknown.
///
/// A refusal is not final by itself. A code 4 also comes from a node that now reports
/// another NodeId than the grant is bound to, and from a provider that lost its records. So
/// the sidecar treats a refusal as final, and closes the purchase, only after two checks:
/// - the grant still passes every check against the node's identity, read again, and the
///   configuration;
/// - the provider still reports the same grant as issued.
pub fn is_redeem_refusal(code: i64) -> bool {
    code == CODE_INVALID_GRANT
}
