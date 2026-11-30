//! How a service kind plugs into the sidecar: a small adapter trait.
//!
//! The purchase lifecycle, the signed objects and the payment request are the same for every
//! service. An adapter adds only what is specific to its service kind: which terms it sells,
//! what its `service_params` mean, and how a grant is redeemed. Adapters do no I/O.

use crate::codec::{Grant, Invoice};

/// How a verified grant is redeemed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Redemption {
    /// The sidecar installs the grant on the user's own node (the proposed
    /// `paidsvc_installgrant` method), which presents it to the provider. Installing the same
    /// bytes again changes nothing. The purchase stays open after the install, until the
    /// provider reports it expired.
    InstallOnNode,
    /// The sidecar presents the grant to the provider through the node (the proposed
    /// `paidsvc_redeemgrant` method) and gets the service's output back. The first redemption
    /// uses the grant up, and the provider stores the output durably before it answers.
    /// Presenting the same grant again, also after the provider restarts, returns the stored
    /// output and uses nothing more. The purchase is finished once a checked output is stored.
    RedeemWithProvider,
}

impl Redemption {
    /// Whether a redeemed purchase still needs the sidecar's attention.
    pub fn open_after_redemption(self) -> bool {
        matches!(self, Redemption::InstallOnNode)
    }
}

/// The service-specific part of a purchase.
pub trait ServiceAdapter {
    /// The versioned service kind this adapter handles.
    fn service_kind(&self) -> &'static str;

    /// Checks the service-specific parts of a verified invoice: the terms it allows and its
    /// `service_params`.
    fn check_invoice(&self, invoice: &Invoice) -> Result<(), String>;

    /// Checks the service-specific parts of a verified grant.
    fn check_grant(&self, grant: &Grant) -> Result<(), String>;

    /// How a verified grant is redeemed.
    fn redemption(&self) -> Redemption;

    /// Checks the output the provider returned for a [`Redemption::RedeemWithProvider`]
    /// redemption of `grant`. Adapters that redeem another way never receive one, so the
    /// default refuses it.
    fn check_output(&self, grant: &Grant, output: &[u8]) -> Result<(), String> {
        let _ = (grant, output);
        Err(format!(
            "service {} returns no redemption output",
            self.service_kind()
        ))
    }
}
