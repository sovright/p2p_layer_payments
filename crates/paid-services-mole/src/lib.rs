//! **Prototype: mock payment + real post-quantum credits.**
//!
//! A purchase that a *mock* payment source confirms authorises one top-up, by the invoiced
//! credits, of a guac post-quantum (VOLE-ACT) credential by a real [`guac::Moderator`]. The
//! Moderator issues every credential with balance 0; the client presents such a credential
//! against a challenge that asks for a top-up of exactly the invoiced credits and is bound to
//! the invoice, and the provider answers with the top-up. The provider cannot see the
//! presented balance. It binds each purchase to the presentation whose top-up record is saved
//! first and releases answers only for that presentation. That one purchase yields one top-up holds
//! only under the assumptions the README lists; the tests are not evidence of general
//! security or crash safety.
//!
//! - **Controlled local experiment only.** The provider trusts the caller's
//!   [`provider::CallerContext`]; nothing authenticates it.
//! - Nothing here observes a chain, opens a wallet or moves ZEC. [`payment::MockPaymentSource`]
//!   is the only payment source, and it confirms what a test tells it to.
//! - No transport: the client and the provider exchange bytes through the caller.
//! - No Anchor endorsements: the Moderator runs under [`guac::EndorsementPolicy::NotRequired`].
//! - No spending of the credits.
//!
//! Pieces:
//! - [`mapping`]: the issuer-signed invoice names the credits and the Moderator key and
//!   context; both sides check it. It also gives the top-up challenge binding.
//! - [`provider`]: payment check, zero-balance issuance, then one durable top-up record per
//!   purchase; the answer is released only once that record is durable.
//! - [`client`]: each secret state and the bytes it belongs to are durable before the bytes
//!   may be sent; a restart resumes the same request or presentation.
//! - [`store`]: one JSON file per record, written by temp file, fsync, rename, directory
//!   fsync. The rename is the commit point.

pub mod client;
pub mod mapping;
pub mod payment;
pub mod provider;
pub mod store;
