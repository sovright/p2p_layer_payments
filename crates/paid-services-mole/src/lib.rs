//! **Prototype: mock payment + real post-quantum credential issuance.**
//!
//! A purchase that a *mock* payment source confirms authorises a guac post-quantum (VOLE-ACT)
//! credential issuance by a real [`guac::pq::PqModerator`], and a real
//! [`guac::pq::PqClient`] finishes the credential from the answer. The provider binds each
//! purchase to its first valid request and releases answers only for that request. That one
//! purchase yields one answer holds only under the assumptions the README lists; the tests
//! are not evidence of general security or crash safety.
//!
//! - **Controlled local experiment only.** The provider trusts the caller's
//!   [`provider::CallerContext`]; nothing authenticates it.
//! - Nothing here observes a chain, opens a wallet or moves ZEC. [`payment::MockPaymentSource`]
//!   is the only payment source, and it confirms what a test tells it to.
//! - No transport: the client and the provider exchange bytes through the caller.
//! - No Anchor endorsements: the Moderator runs under
//!   [`guac::pq::PqEndorsementPolicy::NotRequired`], and this crate is what limits issuance.
//! - No presentation or spend handling.
//!
//! Pieces:
//! - [`mapping`]: the issuer-signed invoice names the credits and the Moderator key and
//!   context; both sides check it.
//! - [`provider`]: payment check, then `bound(request) → issued(response)` in a durable record
//!   per purchase; the answer is released only once `issued` is durable.
//! - [`client`]: the pending issuance and the exact request are durable before the request
//!   may be sent; a restart resumes the same request.
//! - [`store`]: one JSON file per purchase, written by temp file, fsync, rename, directory
//!   fsync. The rename is the commit point.

pub mod client;
pub mod mapping;
pub mod payment;
pub mod provider;
pub mod store;
