//! Where the provider learns that a purchase is paid. Mock only.

use std::collections::HashMap;
use std::sync::Mutex;

/// What a payment source reports for a purchase.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PaymentStatus {
    /// The source knows nothing about this purchase.
    Unknown,
    /// A payment was seen but is not confirmed.
    Pending,
    /// The source confirms this many zatoshis paid for the purchase.
    Confirmed {
        /// The confirmed amount.
        amount_zat: u64,
    },
}

/// A source of payment confirmations. Only [`PaymentStatus::Confirmed`] with the invoiced
/// amount authorises an issuance.
pub trait PaymentSource {
    /// The current status of `purchase_id`.
    fn status(&self, purchase_id: &[u8; 16]) -> PaymentStatus;
}

/// **Mock.** Reports exactly what it was told. No chain, wallet or real payment behind it.
#[derive(Debug, Default)]
pub struct MockPaymentSource {
    statuses: Mutex<HashMap<[u8; 16], PaymentStatus>>,
}

impl MockPaymentSource {
    /// Records a seen but unconfirmed payment.
    pub fn mark_pending(&self, purchase_id: [u8; 16]) {
        self.set(purchase_id, PaymentStatus::Pending);
    }

    /// Records a confirmed payment of `amount_zat`.
    pub fn confirm(&self, purchase_id: [u8; 16], amount_zat: u64) {
        self.set(purchase_id, PaymentStatus::Confirmed { amount_zat });
    }

    fn set(&self, purchase_id: [u8; 16], status: PaymentStatus) {
        self.statuses
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(purchase_id, status);
    }
}

impl PaymentSource for MockPaymentSource {
    fn status(&self, purchase_id: &[u8; 16]) -> PaymentStatus {
        self.statuses
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(purchase_id)
            .copied()
            .unwrap_or(PaymentStatus::Unknown)
    }
}

impl<P: PaymentSource + ?Sized> PaymentSource for std::sync::Arc<P> {
    fn status(&self, purchase_id: &[u8; 16]) -> PaymentStatus {
        (**self).status(purchase_id)
    }
}
