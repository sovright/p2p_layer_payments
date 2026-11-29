//! A mock one-shot service: one grant buys one answer of fixed test data.
//!
//! This is the second service adapter. It exists to check that the purchase core is not tied
//! to the relay stream. It sells [`Terms::OneShot`], and a grant is redeemed with the provider
//! (the proposed `paidsvc_redeemgrant` method), not installed on the user's node. The first
//! redemption uses the grant up; presenting the same grant again gets the same output.
//!
//! **Mock only.** No real service sits behind this kind, and the payload is a constant.

use paid_services_types::codec::{Entitlement, Grant, Invoice, Terms};
use paid_services_types::service::{Redemption, ServiceAdapter};

/// The mock one-shot service's versioned service kind.
pub const SERVICE_KIND: &str = "mock.testdata.oneshot/1";

/// The fixed test data a redemption returns.
pub const TEST_DATA: &[u8] = b"paid-services mock one-shot test data";

/// Longest payload an output may carry.
pub const MAX_PAYLOAD_LEN: usize = 256;

const PARAMS_VERSION: u8 = 1;
const OUTPUT_VERSION: u8 = 1;
const GRANT_ID_LEN: usize = 16;

/// The service parameters: a version byte, nothing else.
pub fn encode_params() -> Vec<u8> {
    vec![PARAMS_VERSION]
}

/// Validates the service parameters.
pub fn check_params(bytes: &[u8]) -> Result<(), String> {
    match bytes {
        [PARAMS_VERSION] => Ok(()),
        [version] => Err(format!("unknown test-data params version {version}")),
        _ => Err(format!(
            "test-data params are {} bytes, expected 1",
            bytes.len()
        )),
    }
}

/// Encodes a redemption output: a version byte, the grant_id it answers, then the payload.
pub fn encode_output(grant_id: &[u8; GRANT_ID_LEN], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + GRANT_ID_LEN + payload.len());
    out.push(OUTPUT_VERSION);
    out.extend_from_slice(grant_id);
    out.extend_from_slice(payload);
    out
}

/// Decodes a redemption output into the grant_id it answers and its payload.
pub fn decode_output(bytes: &[u8]) -> Result<([u8; GRANT_ID_LEN], &[u8]), String> {
    let (&version, rest) = bytes.split_first().ok_or("the output is empty")?;
    if version != OUTPUT_VERSION {
        return Err(format!("unknown test-data output version {version}"));
    }
    if rest.len() < GRANT_ID_LEN {
        return Err("the output ends before its grant_id".into());
    }
    let (id, payload) = rest.split_at(GRANT_ID_LEN);
    if payload.is_empty() || payload.len() > MAX_PAYLOAD_LEN {
        return Err(format!(
            "the payload is {} bytes, expected 1 to {MAX_PAYLOAD_LEN}",
            payload.len()
        ));
    }
    let mut grant_id = [0u8; GRANT_ID_LEN];
    grant_id.copy_from_slice(id);
    Ok((grant_id, payload))
}

/// The mock one-shot service's sidecar adapter.
#[derive(Clone, Copy, Debug, Default)]
pub struct TestDataAdapter;

impl ServiceAdapter for TestDataAdapter {
    fn service_kind(&self) -> &'static str {
        SERVICE_KIND
    }

    fn check_invoice(&self, invoice: &Invoice) -> Result<(), String> {
        if invoice.terms != Terms::OneShot {
            return Err("the test-data service sells only one-shot use".into());
        }
        check_params(&invoice.service_params)
    }

    fn check_grant(&self, grant: &Grant) -> Result<(), String> {
        if grant.entitlement != Entitlement::OneShot {
            return Err("a test-data grant must carry a one-shot entitlement".into());
        }
        check_params(&grant.service_params)
    }

    fn redemption(&self) -> Redemption {
        Redemption::RedeemWithProvider
    }

    fn check_output(&self, grant: &Grant, output: &[u8]) -> Result<(), String> {
        let (grant_id, _payload) = decode_output(output)?;
        if grant_id != grant.grant_id {
            return Err("the output answers another grant".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use paid_services_types::codec::Network;

    fn grant(entitlement: Entitlement, service_params: Vec<u8>) -> Grant {
        Grant {
            network: Network::Test,
            issuer_key: [0; 32],
            provider_node_id: [1; 32],
            client_node_id: [2; 32],
            service_kind: SERVICE_KIND.into(),
            offer_id: "testdata-1".into(),
            purchase_id: [3; 16],
            grant_id: [4; 16],
            entitlement,
            service_params,
        }
    }

    #[test]
    fn params_accept_only_version_one() {
        assert_eq!(check_params(&encode_params()), Ok(()));
        assert!(check_params(&[2]).is_err());
        assert!(check_params(&[]).is_err());
        assert!(check_params(&[1, 0]).is_err());
    }

    #[test]
    fn adapter_accepts_only_one_shot_grants_and_redeems_with_the_provider() {
        let a = TestDataAdapter;
        assert!(a
            .check_grant(&grant(Entitlement::OneShot, encode_params()))
            .is_ok());
        let window = Entitlement::HeightWindow {
            start_height: 1,
            end_height: 2,
        };
        assert!(a.check_grant(&grant(window, encode_params())).is_err());
        // Relay parameters are not test-data parameters.
        assert!(a
            .check_grant(&grant(Entitlement::OneShot, vec![1, 0, 0, 0, 1]))
            .is_err());
        assert_eq!(a.redemption(), Redemption::RedeemWithProvider);
        assert!(!a.redemption().open_after_redemption());
    }

    #[test]
    fn output_must_answer_this_grant_with_a_bounded_payload() {
        let a = TestDataAdapter;
        let g = grant(Entitlement::OneShot, encode_params());
        let good = encode_output(&g.grant_id, TEST_DATA);
        assert_eq!(decode_output(&good), Ok((g.grant_id, TEST_DATA)));
        assert!(a.check_output(&g, &good).is_ok());
        assert!(a
            .check_output(&g, &encode_output(&[9; 16], TEST_DATA))
            .is_err());
        assert!(a
            .check_output(&g, &encode_output(&g.grant_id, &[]))
            .is_err());
        assert!(a
            .check_output(&g, &encode_output(&g.grant_id, &[0; MAX_PAYLOAD_LEN + 1]))
            .is_err());
        let mut wrong_version = good.clone();
        wrong_version[0] = 2;
        assert!(a.check_output(&g, &wrong_version).is_err());
        assert!(a.check_output(&g, &good[..10]).is_err());
        assert!(a.check_output(&g, &[]).is_err());
    }
}
