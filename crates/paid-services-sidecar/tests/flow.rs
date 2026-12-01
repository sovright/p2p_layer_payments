//! End-to-end tests against the mock node and mock issuer.
//!
//! Every height, price, margin and confirmation count here is test data. Tests write only
//! under `CARGO_TARGET_TMPDIR`, each in a new directory, and never delete anything.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

use serde_json::json;

use paid_services_mock::{
    self as mock, MockError, MockIssuer, MockNode, MockOffer, MockParams, Tamper,
    OTHER_CLIENT_NODE_ID, TEST_CLIENT_NODE_ID, TEST_PROVIDER_NODE_ID,
};
use paid_services_sidecar::bridge::{
    Bridge, BridgeError, Config, CrashPoint, PaymentRequest, PurchaseView,
};
use paid_services_sidecar::rpc::{RpcClient, RpcError};
use paid_services_sidecar::state::{Stage, StateError};
use paid_services_types::codec::{self, Invoice, Network, Terms};
use paid_services_types::contract;
use paid_services_types::expiry::LIBRUSTZCASH_DEFAULT;
use paid_services_types::rpc;
use paid_services_types::{hex_array, uri};

const BIN: &str = env!("CARGO_BIN_EXE_paid-services-sidecar");
const COOKIE: &str = "__cookie__:flow-test-cookie";
const KIND: &str = paid_services_relay::SERVICE_KIND;
const OFFER: &str = "relay-10";
const OFFER_MARGIN: u32 = 10;

static COUNTER: AtomicU32 = AtomicU32::new(0);

fn fresh_dir(name: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join("flow")
        .join(format!("{name}-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

struct Env {
    issuer: MockIssuer,
    node: MockNode,
    cfg: Config,
    dir: PathBuf,
}

fn spawn_node(issuer: &MockIssuer, client: [u8; 32], controls: bool) -> MockNode {
    MockNode::spawn(
        issuer.clone(),
        client,
        COOKIE,
        "127.0.0.1:0".parse().unwrap(),
        controls,
    )
    .unwrap()
}

fn env_with(name: &str, limit_zat: u64) -> Env {
    env_with_params(name, limit_zat, MockParams::default())
}

fn env_with_params(name: &str, limit_zat: u64, params: MockParams) -> Env {
    let issuer = MockIssuer::new(params);
    let node = spawn_node(&issuer, TEST_CLIENT_NODE_ID, true);
    let dir = fresh_dir(name);
    let cookie_file = dir.join("node.cookie");
    std::fs::write(&cookie_file, COOKIE).unwrap();
    let cfg = Config {
        node_rpc: node.addr,
        cookie_file,
        state_file: dir.join("state.json"),
        network: Network::Test,
        provider_node_id: hex::encode(TEST_PROVIDER_NODE_ID),
        issuer_public_key: hex::encode(issuer.public_key()),
        purchase_limit_zat: limit_zat,
        wallet_expiry_profile: "librustzcash-default".into(),
        offer_margin_blocks: OFFER_MARGIN, // test data
    };
    Env {
        issuer,
        node,
        cfg,
        dir,
    }
}

fn env(name: &str) -> Env {
    env_with(name, 100_000)
}

fn open(env: &Env) -> Bridge {
    Bridge::open(env.cfg.clone()).unwrap()
}

/// Opens the bridge again after an earlier one on the same state was dropped. Reacquiring the
/// lock can fail briefly while other tests spawn processes (see
/// `a_second_process_on_the_same_state_is_locked_out`; the cause is an unverified hypothesis),
/// so only `Locked` is retried, within a fixed bound.
fn reopen(env: &Env) -> Bridge {
    let start = Instant::now();
    loop {
        match Bridge::open(env.cfg.clone()) {
            Ok(b) => return b,
            Err(BridgeError::State(StateError::Locked(_)))
                if start.elapsed() < Duration::from_secs(5) =>
            {
                std::thread::sleep(Duration::from_millis(20))
            }
            Err(e) => panic!("the bridge did not open again: {e}"),
        }
    }
}

/// [`reopen`] with another configuration of the same state, for example another node.
fn reopen_at(cfg: &Config) -> Bridge {
    let start = Instant::now();
    loop {
        match Bridge::open(cfg.clone()) {
            Ok(b) => return b,
            Err(BridgeError::State(StateError::Locked(_)))
                if start.elapsed() < Duration::from_secs(5) =>
            {
                std::thread::sleep(Duration::from_millis(20))
            }
            Err(e) => panic!("the bridge did not open again: {e}"),
        }
    }
}

/// A provider with the same issuer key that has lost every record of this client. Its only
/// record belongs to another client, so its purchase ids do not collide with the first
/// provider's. Returns its issuer, its node and a configuration that points at that node.
fn provider_without_records(env: &Env) -> (MockIssuer, MockNode, Config) {
    let issuer = MockIssuer::new(MockParams::default());
    issuer
        .request_invoice(OTHER_CLIENT_NODE_ID, KIND, OFFER, [0xee; 16])
        .unwrap();
    let node = spawn_node(&issuer, TEST_CLIENT_NODE_ID, true);
    let mut cfg = env.cfg.clone();
    cfg.node_rpc = node.addr;
    (issuer, node, cfg)
}

fn offered(v: &PurchaseView) -> (String, bool) {
    match &v.payment {
        Some(PaymentRequest::Offered { uri, reshown, .. }) => (uri.clone(), *reshown),
        other => panic!("expected a payment request, got {other:?}"),
    }
}

fn withheld(v: &PurchaseView) -> String {
    match &v.payment {
        Some(PaymentRequest::Withheld(reason)) => reason.clone(),
        other => panic!("expected a withheld payment request, got {other:?}"),
    }
}

fn pid_of(v: &PurchaseView) -> [u8; 16] {
    hex_array(v.purchase_id.as_deref().expect("purchase_id")).unwrap()
}

fn invoice_of(env: &Env, pid: [u8; 16]) -> Invoice {
    let key = codec::verification_key(env.issuer.public_key()).unwrap();
    codec::verify_invoice(&env.issuer.invoice_bytes(pid).unwrap(), &key).unwrap()
}

/// Mock payment included in the next block, then mined to 3 confirmations (test data).
fn pay_and_confirm(env: &Env, pid: [u8; 16]) {
    env.issuer.pay(pid, None, None).unwrap();
    env.issuer.mine(2).unwrap();
}

fn write_config(env: &Env) -> PathBuf {
    let path = env.dir.join("bridge.json");
    std::fs::write(&path, serde_json::to_string_pretty(&env.cfg).unwrap()).unwrap();
    path
}

fn cli(args: &[&str]) -> Output {
    Command::new(BIN).args(args).output().unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[test]
fn signed_invoice_to_uri_pending_issued_verified_grant_mock_install() {
    let env = env("happy");
    let mut b = open(&env);
    let v = b.buy(KIND, OFFER).unwrap();
    assert_eq!(v.stage, Stage::Invoiced);
    let (request, reshown) = offered(&v);
    assert!(!reshown);
    let pid = pid_of(&v);
    let inv = invoice_of(&env, pid);

    // An independent read-back of the request with the ZIP 321 reference parser.
    let parsed = zip321::TransactionRequest::from_uri(&request).unwrap();
    assert_eq!(parsed.payments().len(), 1);
    let payment = parsed.payments().values().next().unwrap();
    assert_eq!(payment.recipient_address().encode(), inv.destination);
    assert_eq!(payment.amount().unwrap().into_u64(), inv.amount_zat);
    assert_eq!(
        payment.memo().unwrap().as_slice()[..inv.memo.len()],
        inv.memo[..]
    );

    let v = b.status(None).unwrap().remove(0);
    assert_eq!(v.last_status.as_deref(), Some("Pending"));
    assert_eq!(v.stage, Stage::Invoiced);

    // The mock pays with the expiry the wallet profile sets at send time, not the deadline.
    env.issuer.pay(pid, None, None).unwrap();
    env.issuer.mine(1).unwrap(); // 2 of 3 confirmations
    let v = b.status(None).unwrap().remove(0);
    assert_eq!(v.last_status.as_deref(), Some("PaymentSeen"));
    assert_eq!(v.stage, Stage::Invoiced);
    assert_eq!(env.node.installed_count(), 0);
    // A seen payment withholds the request, for `show` and for a repeated `buy`.
    let shown = b.show(v.purchase_id.as_deref().unwrap()).unwrap();
    assert!(withheld(&shown).contains("seen a payment"));
    assert!(withheld(&b.buy(KIND, OFFER).unwrap()).contains("seen a payment"));

    env.issuer.mine(1).unwrap(); // 3 of 3
    let v = b.status(None).unwrap().remove(0);
    assert_eq!(v.stage, Stage::Redeemed);
    assert_eq!(v.last_status.as_deref(), Some("Issued"));
    let grant_bytes = env.issuer.grant_bytes(pid).unwrap();
    assert_eq!(env.node.installed(pid).unwrap(), grant_bytes);
    assert_eq!(
        b.state().purchases[0].grant.as_deref().unwrap(),
        hex::encode(&grant_bytes)
    );
    let key = codec::verification_key(env.issuer.public_key()).unwrap();
    let grant = codec::verify_grant(&grant_bytes, &key).unwrap();
    assert_eq!(v.entitlement, Some(grant.entitlement));
    let Terms::HeightWindow { blocks } = inv.terms else {
        panic!("the relay offer sells a height window");
    };
    env.issuer.mine(blocks).unwrap();
    let v = b.status(None).unwrap().remove(0);
    assert_eq!(v.stage, Stage::Expired);
}

#[test]
fn lost_requestinvoice_answer_is_retried_with_the_same_request_id() {
    let env = env("lost-requestinvoice");
    env.node.drop_next(rpc::REQUEST_INVOICE);
    let mut b = open(&env);
    let err = b.buy(KIND, OFFER).unwrap_err();
    assert!(matches!(err, BridgeError::NodeUnreachable(_)), "{err}");
    assert_eq!(b.state().purchases[0].stage, Stage::Requested);
    assert_eq!(
        env.issuer.invoices_created(),
        1,
        "the provider did process it"
    );
    let request_id = b.state().purchases[0].request_id.clone();

    let v = b.resume().unwrap().remove(0);
    assert_eq!(v.stage, Stage::Invoiced);
    assert_eq!(v.request_id, request_id);
    assert_eq!(env.issuer.invoices_created(), 1);
    let pid = pid_of(&v);
    assert_eq!(
        b.state().purchases[0].invoice.as_deref().unwrap(),
        hex::encode(env.issuer.invoice_bytes(pid).unwrap())
    );
    let (first, _) = offered(&v);

    // Buying the same service again continues the same purchase with the same request.
    let again = b.buy(KIND, OFFER).unwrap();
    assert_eq!(again.purchase_id, v.purchase_id);
    let (second, reshown) = offered(&again);
    assert_eq!(first, second);
    assert!(reshown);
    assert_eq!(env.issuer.invoices_created(), 1);
    assert_eq!(b.state().purchases.len(), 1);
}

#[test]
fn lost_getgrant_answer_changes_nothing() {
    let env = env("lost-getgrant");
    let mut b = open(&env);
    let pid = pid_of(&b.buy(KIND, OFFER).unwrap());
    pay_and_confirm(&env, pid);
    env.node.drop_next(rpc::GET_GRANT);
    let v = b.status(None).unwrap().remove(0);
    assert_eq!(v.stage, Stage::Invoiced);
    assert!(v.note.unwrap().contains("got no answer"));
    assert_eq!(env.node.installed_count(), 0);

    let v = b.status(None).unwrap().remove(0);
    assert_eq!(v.stage, Stage::Redeemed);
    assert_eq!(
        env.node.installed(pid).unwrap(),
        env.issuer.grant_bytes(pid).unwrap()
    );
}

#[test]
fn lost_installgrant_answer_reinstalls_the_same_grant() {
    let env = env("lost-installgrant");
    let mut b = open(&env);
    let pid = pid_of(&b.buy(KIND, OFFER).unwrap());
    pay_and_confirm(&env, pid);
    env.node.drop_next(rpc::INSTALL_GRANT);
    let v = b.status(None).unwrap().remove(0);
    assert_eq!(v.stage, Stage::Granted);
    assert!(v.note.unwrap().contains("installgrant got no answer"));
    assert_eq!(env.node.installed_count(), 1, "the node did process it");

    let v = b.resume().unwrap().remove(0);
    assert_eq!(v.stage, Stage::Redeemed);
    assert_eq!(env.node.calls(rpc::INSTALL_GRANT), 2);
    assert_eq!(env.node.installed_count(), 1);
    assert_eq!(
        env.node.installed(pid).unwrap(),
        env.issuer.grant_bytes(pid).unwrap()
    );
}

fn stage_on_disk(path: &Path) -> String {
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    v["purchases"][0]["stage"].as_str().unwrap().to_string()
}

#[test]
fn restart_after_each_persisted_step() {
    for point in [
        CrashPoint::AfterRequested,
        CrashPoint::AfterInvoiced,
        CrashPoint::AfterGranted,
        CrashPoint::AfterRedeemed,
    ] {
        let env = env(&format!("restart-{point:?}"));
        {
            let mut b = open(&env);
            let err = match point {
                CrashPoint::AfterRequested | CrashPoint::AfterInvoiced => {
                    b.set_crash_point(Some(point));
                    b.buy(KIND, OFFER).unwrap_err()
                }
                CrashPoint::AfterGranted | CrashPoint::AfterRedeemed => {
                    let pid = pid_of(&b.buy(KIND, OFFER).unwrap());
                    pay_and_confirm(&env, pid);
                    b.set_crash_point(Some(point));
                    b.status(None).unwrap_err()
                }
            };
            assert!(
                matches!(err, BridgeError::SimulatedCrash(p) if p == point),
                "{point:?}: {err}"
            );
        } // Dropping the bridge releases the lock; the next run sees only what is on disk.

        let expected_on_disk = match point {
            CrashPoint::AfterRequested => "requested",
            CrashPoint::AfterInvoiced => "invoiced",
            CrashPoint::AfterGranted => "granted",
            CrashPoint::AfterRedeemed => "redeemed",
        };
        assert_eq!(stage_on_disk(&env.cfg.state_file), expected_on_disk);
        let invoices_before = env.issuer.invoices_created();
        assert_eq!(
            invoices_before,
            usize::from(point != CrashPoint::AfterRequested),
            "{point:?}"
        );

        let mut b = open(&env);
        let v = b.resume().unwrap().remove(0);
        assert_eq!(b.state().purchases.len(), 1, "{point:?}");
        assert_eq!(env.issuer.invoices_created(), 1, "{point:?}");
        match point {
            CrashPoint::AfterRequested | CrashPoint::AfterInvoiced => {
                assert_eq!(v.stage, Stage::Invoiced, "{point:?}");
                offered(&v);
            }
            CrashPoint::AfterGranted | CrashPoint::AfterRedeemed => {
                assert_eq!(v.stage, Stage::Redeemed, "{point:?}");
                let pid = pid_of(&v);
                assert_eq!(env.node.installed_count(), 1);
                assert_eq!(
                    env.node.installed(pid).unwrap(),
                    env.issuer.grant_bytes(pid).unwrap()
                );
            }
        }
    }
}

#[test]
fn same_request_id_repeats_and_conflicting_terms() {
    // The mock contract: same client and request_id, same answer bytes; other terms, an error.
    let issuer = MockIssuer::new(MockParams::default());
    let request_id = [7u8; 16];
    let first = issuer
        .request_invoice(TEST_CLIENT_NODE_ID, KIND, "relay-10", request_id)
        .unwrap();
    let again = issuer
        .request_invoice(TEST_CLIENT_NODE_ID, KIND, "relay-10", request_id)
        .unwrap();
    assert_eq!(first, again);
    assert_eq!(issuer.invoices_created(), 1);
    assert_eq!(
        issuer.request_invoice(TEST_CLIENT_NODE_ID, KIND, "relay-20", request_id),
        Err(MockError::RequestConflict)
    );

    // The bridge: a stored request whose terms now conflict is rejected and shows nothing.
    let env = env("conflict");
    env.issuer
        .request_invoice(TEST_CLIENT_NODE_ID, KIND, "relay-10", request_id)
        .unwrap();
    let state = json!({
        "format": 2,
        "purchases": [{
            "request_id": hex::encode(request_id),
            "service_kind": KIND,
            "offer_id": "relay-20",
            "stage": "requested"
        }]
    });
    std::fs::write(&env.cfg.state_file, state.to_string()).unwrap();
    let mut b = open(&env);
    let v = b.resume().unwrap().remove(0);
    assert_eq!(v.stage, Stage::Rejected);
    assert!(v.note.unwrap().contains("RequestConflict"));
    assert!(v.payment.is_none());
    let shown = b.show(&hex::encode(request_id)).unwrap();
    assert!(withheld(&shown).contains("failed a check"));
}

#[test]
fn tampered_invoices_never_become_payment_requests() {
    for (tamper, expected) in [
        (Tamper::InvoiceWrongKey, "signature does not verify"),
        (Tamper::InvoiceGrantDomain, "signature does not verify"),
        (Tamper::InvoiceWrongNetwork, "another network"),
        (Tamper::InvoiceWrongProvider, "another provider NodeId"),
        (Tamper::InvoiceWrongClient, "another client NodeId"),
        (Tamper::InvoiceWrongService, "is for service"),
    ] {
        let env = env(&format!("tamper-{tamper:?}"));
        env.node.set_tamper(tamper);
        let mut b = open(&env);
        match b.buy(KIND, OFFER).unwrap_err() {
            BridgeError::Rejected(msg) => assert!(msg.contains(expected), "{tamper:?}: {msg}"),
            other => panic!("{tamper:?}: {other}"),
        }
        assert_eq!(b.state().purchases[0].stage, Stage::Rejected);
        assert!(b.state().purchases[0].invoice.is_none());
        let request_id = b.state().purchases[0].request_id.clone();
        let shown = b.show(&request_id).unwrap();
        withheld(&shown);
    }
}

#[test]
fn tampered_grants_are_not_installed() {
    for (tamper, expected) in [
        (Tamper::GrantWrongKey, "signature does not verify"),
        (Tamper::GrantInvoiceDomain, "signature does not verify"),
        (Tamper::GrantOtherClient, "another client NodeId"),
        (Tamper::IssuedWithoutGrant, "carried no grant"),
    ] {
        let env = env(&format!("tamper-{tamper:?}"));
        let mut b = open(&env);
        let pid = pid_of(&b.buy(KIND, OFFER).unwrap());
        env.node.set_tamper(tamper);
        pay_and_confirm(&env, pid);
        let v = b.status(None).unwrap().remove(0);
        assert_eq!(v.stage, Stage::Invoiced, "{tamper:?}");
        let note = v.note.unwrap();
        assert!(note.contains(expected), "{tamper:?}: {note}");
        assert!(b.state().purchases[0].grant.is_none());
        assert_eq!(env.node.installed_count(), 0);
        assert_eq!(env.node.calls(rpc::INSTALL_GRANT), 0);
    }
}

#[test]
fn mock_contract_setgrant_refuses_a_grant_for_another_node() {
    let env = env("foreign-grant");
    let mut b = open(&env);
    let pid = pid_of(&b.buy(KIND, OFFER).unwrap());
    pay_and_confirm(&env, pid);
    assert_eq!(b.status(None).unwrap()[0].stage, Stage::Redeemed);
    let grant = env.issuer.grant_bytes(pid).unwrap();

    let other = spawn_node(&env.issuer, OTHER_CLIENT_NODE_ID, false);
    let client = RpcClient::new(other.addr, COOKIE).unwrap();
    let err = client
        .call(rpc::INSTALL_GRANT, json!({"grant": hex::encode(&grant)}))
        .unwrap_err();
    assert!(
        matches!(&err, RpcError::Rpc { code, .. } if *code == mock::CODE_INVALID_GRANT),
        "{err}"
    );
    assert_eq!(other.installed_count(), 0);
}

/// Mock-contract test only: the other node's identity is a configured value standing in for
/// a TLS-proven NodeId. It does not test real P2P authentication.
#[test]
fn mock_contract_getgrant_from_another_nodeid_is_not_found() {
    let env = env("other-nodeid");
    let mut b = open(&env);
    let pid = pid_of(&b.buy(KIND, OFFER).unwrap());
    pay_and_confirm(&env, pid);

    let other = spawn_node(&env.issuer, OTHER_CLIENT_NODE_ID, false);
    let client = RpcClient::new(other.addr, COOKIE).unwrap();
    let answer = client
        .call(rpc::GET_GRANT, json!({"purchase_id": hex::encode(pid)}))
        .unwrap();
    assert_eq!(answer, json!({"status": "NotFound"}));
    let unknown = client
        .call(
            rpc::GET_GRANT,
            json!({"purchase_id": hex::encode([9u8; 16])}),
        )
        .unwrap();
    assert_eq!(
        unknown, answer,
        "unknown and foreign purchases look the same"
    );
    // Mock controls are off on this node.
    let err = client.call("mock_mine", json!({"blocks": 1})).unwrap_err();
    assert!(matches!(err, RpcError::Rpc { code: -32601, .. }), "{err}");
}

#[test]
fn invoice_above_the_purchase_limit_is_rejected() {
    let env = env_with("over-limit", 10_000);
    let mut b = open(&env);
    match b.buy(KIND, OFFER).unwrap_err() {
        BridgeError::Rejected(msg) => assert!(msg.contains("purchase limit"), "{msg}"),
        other => panic!("{other}"),
    }
    assert_eq!(b.state().purchases[0].stage, Stage::Rejected);
}

#[test]
fn a_valid_stored_invoice_is_shown_again_after_a_restart() {
    let env = env("reshow");
    let pid = {
        let mut b = open(&env);
        let v = b.buy(KIND, OFFER).unwrap();
        offered(&v);
        pid_of(&v)
    };
    let mut b = reopen(&env);
    let (request, reshown) = offered(&b.show(&hex::encode(pid)).unwrap());
    assert!(reshown);
    assert_eq!(request, uri::build_payment_uri(&invoice_of(&env, pid)));
}

#[test]
fn a_lowered_limit_withholds_the_stored_request_without_rejecting_it() {
    let mut env = env("lowered-limit");
    let pid = {
        let mut b = open(&env);
        pid_of(&b.buy(KIND, OFFER).unwrap())
    };
    let amount = invoice_of(&env, pid).amount_zat;

    env.cfg.purchase_limit_zat = amount - 1;
    {
        let mut b = reopen(&env);
        let shown = b.show(&hex::encode(pid)).unwrap();
        let again = b.buy(KIND, OFFER).unwrap();
        let resumed = b.resume().unwrap().remove(0);
        for v in [shown, again, resumed] {
            let reason = withheld(&v);
            assert!(reason.contains("purchase limit"), "{reason}");
            assert_eq!(v.stage, Stage::Invoiced);
        }
        assert_eq!(b.state().purchases.len(), 1);
    }
    assert_eq!(stage_on_disk(&env.cfg.state_file), "invoiced");
    assert_eq!(env.issuer.invoices_created(), 1);

    // The purchase was not rejected: with the limit back, the same request is shown again.
    env.cfg.purchase_limit_zat = amount;
    let mut b = reopen(&env);
    offered(&b.show(&hex::encode(pid)).unwrap());
}

#[test]
fn a_substituted_invoice_from_the_same_issuer_is_never_shown() {
    for (name, other_offer, expected) in [
        ("other-offer", "relay-20", "is for service"),
        ("other-purchase", OFFER, "purchase_id differs"),
    ] {
        let env = env(&format!("substituted-{name}"));
        let pid = {
            let mut b = open(&env);
            pid_of(&b.buy(KIND, OFFER).unwrap())
        };
        // Another invoice the same issuer signed for this client, written into the state file.
        let (other_pid, other_bytes) = env
            .issuer
            .request_invoice(TEST_CLIENT_NODE_ID, KIND, other_offer, [0x5a; 16])
            .unwrap();
        assert_ne!(other_pid, pid);
        let mut state: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&env.cfg.state_file).unwrap()).unwrap();
        state["purchases"][0]["invoice"] = json!(hex::encode(&other_bytes));
        std::fs::write(&env.cfg.state_file, state.to_string()).unwrap();

        let mut b = reopen(&env);
        let v = b.show(&hex::encode(pid)).unwrap();
        let reason = withheld(&v);
        assert!(reason.contains(expected), "{name}: {reason}");
        assert_eq!(v.stage, Stage::Invoiced, "{name}");
    }
}

#[test]
fn a_lowered_limit_does_not_block_recovering_an_issued_grant() {
    let mut env = env("lowered-limit-grant");
    let pid = {
        let mut b = open(&env);
        pid_of(&b.buy(KIND, OFFER).unwrap())
    };
    pay_and_confirm(&env, pid);

    env.cfg.purchase_limit_zat = 1;
    let mut b = reopen(&env);
    let v = b.resume().unwrap().remove(0);
    assert_eq!(v.stage, Stage::Redeemed);
    assert_eq!(
        env.node.installed(pid).unwrap(),
        env.issuer.grant_bytes(pid).unwrap()
    );
}

#[test]
fn corrupt_state_file_is_refused_and_left_untouched() {
    for (name, contents) in [
        ("garbage", "{not json".to_string()),
        (
            "inconsistent",
            json!({"format": 2, "purchases": [{
                "request_id": "00112233445566778899aabbccddeeff",
                "service_kind": KIND,
                "offer_id": OFFER,
                "stage": "redeemed"
            }]})
            .to_string(),
        ),
        (
            "unknown-format",
            json!({"format": 99, "purchases": []}).to_string(),
        ),
    ] {
        let env = env(&format!("corrupt-{name}"));
        std::fs::write(&env.cfg.state_file, &contents).unwrap();
        let err = Bridge::open(env.cfg.clone()).err().expect("open must fail");
        assert!(
            matches!(err, BridgeError::State(StateError::Corrupt { .. })),
            "{name}: {err}"
        );
        let cfg_path = write_config(&env);
        let out = cli(&["--config", cfg_path.to_str().unwrap(), "status"]);
        assert_eq!(out.status.code(), Some(4), "{name}: {}", text(&out.stderr));
        assert!(text(&out.stderr).contains("left untouched"));
        assert_eq!(
            std::fs::read_to_string(&env.cfg.state_file).unwrap(),
            contents
        );
    }
}

#[test]
fn a_second_process_on_the_same_state_is_locked_out() {
    let env = env("locked");
    let held = open(&env);
    let err = Bridge::open(env.cfg.clone())
        .err()
        .expect("second open must fail");
    assert!(
        matches!(err, BridgeError::State(StateError::Locked(_))),
        "{err}"
    );

    let cfg_path = write_config(&env);
    let out = cli(&["--config", cfg_path.to_str().unwrap(), "buy", KIND, OFFER]);
    assert_eq!(out.status.code(), Some(3), "{}", text(&out.stderr));
    assert!(text(&out.stderr).contains("holds the lock"));
    assert_eq!(env.issuer.invoices_created(), 0);

    drop(held);
    // Lock reacquisition failed intermittently during parallel test runs. Hypothesis, not
    // verified: another test spawning a process can briefly share the lock file's open file
    // description before exec closes it. A bridge that spawns child processes could see the
    // same. Retry only Locked within a fixed bound; other errors fail immediately.
    let start = Instant::now();
    loop {
        match Bridge::open(env.cfg.clone()) {
            Ok(_) => break,
            Err(BridgeError::State(StateError::Locked(_)))
                if start.elapsed() < Duration::from_secs(5) =>
            {
                std::thread::sleep(Duration::from_millis(20))
            }
            Err(e) => panic!("the lock was not released: {e}"),
        }
    }
}

#[test]
fn expired_invoice_is_not_offered_again() {
    let env = env("expired");
    let mut b = open(&env);
    let v = b.buy(KIND, OFFER).unwrap();
    offered(&v);
    let pid = pid_of(&v);
    let inv = invoice_of(&env, pid);

    // The tip reaches the deadline: the offer window closed long before.
    env.issuer
        .mine(inv.deadline_height - env.issuer.tip())
        .unwrap();
    let shown = b.show(v.purchase_id.as_deref().unwrap()).unwrap();
    assert!(withheld(&shown).contains("offer window closed"));

    // One block later the provider reports Expired.
    env.issuer.mine(1).unwrap();
    let shown = b.show(v.purchase_id.as_deref().unwrap()).unwrap();
    assert!(withheld(&shown).contains("status is Expired"));
    assert_eq!(b.state().purchases[0].stage, Stage::Expired);
    let shown = b.show(v.purchase_id.as_deref().unwrap()).unwrap();
    assert!(withheld(&shown).contains("expired"));
    let next = b.buy(KIND, OFFER).unwrap();
    assert_ne!(next.purchase_id, v.purchase_id);
    assert_eq!(env.issuer.invoices_created(), 2);
    offered(&next);
}

#[test]
fn buy_closes_an_expired_purchase_without_status() {
    let env = env("expired-buy");
    let mut b = open(&env);
    let v = b.buy(KIND, OFFER).unwrap();
    let inv = invoice_of(&env, pid_of(&v));
    env.issuer
        .mine(inv.deadline_height + 1 - env.issuer.tip())
        .unwrap();

    // No `status` in between: the repeated buy sees Expired, closes the purchase and
    // starts nothing in the same call.
    let again = b.buy(KIND, OFFER).unwrap();
    assert_eq!(again.purchase_id, v.purchase_id);
    assert!(withheld(&again).contains("status is Expired"));
    assert_eq!(b.state().purchases[0].stage, Stage::Expired);
    assert_eq!(env.issuer.invoices_created(), 1);

    let next = b.buy(KIND, OFFER).unwrap();
    assert_ne!(next.purchase_id, v.purchase_id);
    assert_eq!(env.issuer.invoices_created(), 2);
    offered(&next);
}

#[test]
fn no_grant_from_a_local_txid_or_a_user_claim() {
    // The CLI has no way to report a payment: such arguments are usage errors that change nothing.
    let env = env("no-local-claims");
    let cfg_path = write_config(&env);
    let cfg = cfg_path.to_str().unwrap();
    for args in [
        vec!["--config", cfg, "status", "--txid", "00ff"],
        vec!["--config", cfg, "status", "--paid"],
        vec!["--config", cfg, "buy", KIND, OFFER, "--txid", "00ff"],
        vec!["--config", cfg, "show", "--paid"],
    ] {
        let out = cli(&args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
    }
    assert!(!env.cfg.state_file.exists());

    // Without a verified grant nothing is installed, however far the chain moves.
    let mut b = open(&env);
    b.buy(KIND, OFFER).unwrap();
    env.issuer.mine(400).unwrap();
    let v = b.status(None).unwrap().remove(0);
    assert_eq!(v.stage, Stage::Expired);
    assert!(b.state().purchases[0].grant.is_none());
    assert_eq!(env.node.installed_count(), 0);
}

#[test]
fn underpaid_and_noncompliant_payments_get_no_grant_and_no_new_request() {
    for (name, amount, expiry, status) in [
        ("underpaid", Some(1_000), None, "Underpaid"),
        ("expiry-zero", None, Some(0), "NeedsReconciliation"),
        (
            "expiry-above-deadline",
            None,
            Some(u32::MAX),
            "NeedsReconciliation",
        ),
    ] {
        let env = env(name);
        let mut b = open(&env);
        let v = b.buy(KIND, OFFER).unwrap();
        let pid = pid_of(&v);
        env.issuer.pay(pid, amount, expiry).unwrap();
        env.issuer.mine(5).unwrap();
        let v = b.status(None).unwrap().remove(0);
        assert_eq!(v.last_status.as_deref(), Some(status), "{name}");
        assert_eq!(v.stage, Stage::Invoiced, "{name}");
        assert_eq!(env.node.installed_count(), 0, "{name}");
        let shown = b.show(v.purchase_id.as_deref().unwrap()).unwrap();
        assert!(withheld(&shown).contains(status), "{name}");
    }
}

#[test]
fn destinations_and_rpc_endpoints_are_checked() {
    let main = mock::mock_destination(Network::Main, 0);
    let err = uri::check_destination(&main, Network::Test).unwrap_err();
    assert!(err.contains("network"), "{err}");
    assert!(
        uri::check_destination(&mock::mock_destination(Network::Test, 0), Network::Test).is_ok()
    );
    assert!(uri::check_destination("not-an-address", Network::Test).is_err());

    assert!(RpcClient::new("10.0.0.1:8232".parse().unwrap(), COOKIE).is_err());
    let env = env("bad-cookie");
    let client = RpcClient::new(env.node.addr, "__cookie__:wrong").unwrap();
    let err = client.call("getblockcount", json!([])).unwrap_err();
    assert!(
        matches!(&err, RpcError::Protocol(m) if m.contains("401")),
        "{err}"
    );
}

#[test]
fn the_offer_window_closes_early_but_does_not_stop_a_late_payment() {
    let env = env("offer-window");
    let mut b = open(&env);
    let v = b.buy(KIND, OFFER).unwrap();
    let pid = pid_of(&v);
    let inv = invoice_of(&env, pid);
    let profile = LIBRUSTZCASH_DEFAULT;
    let expiry_at = |tip: u32| profile.expiry_for_tip(Network::Test, tip).unwrap();
    match &v.payment {
        Some(PaymentRequest::Offered {
            expected_expiry, ..
        }) => assert_eq!(*expected_expiry, expiry_at(env.issuer.tip())),
        other => panic!("expected a payment request, got {other:?}"),
    }

    // The window closes at the first tip where the expected expiry plus the margin passes
    // the deadline, before the deadline itself.
    while expiry_at(env.issuer.tip()) + OFFER_MARGIN <= inv.deadline_height {
        env.issuer.mine(1).unwrap();
    }
    assert!(env.issuer.tip() < inv.deadline_height);
    let shown = b.show(v.purchase_id.as_deref().unwrap()).unwrap();
    assert!(withheld(&shown).contains("offer window closed"));

    // A user who scanned the earlier request can still pay late. Once a wallet's expiry
    // passes the deadline, a payment included before the deadline still breaks the rule.
    while expiry_at(env.issuer.tip()) <= inv.deadline_height {
        env.issuer.mine(1).unwrap();
    }
    let included = env.issuer.pay(pid, None, None).unwrap();
    assert!(included <= inv.deadline_height);
    env.issuer.mine(5).unwrap();
    let v = b.status(None).unwrap().remove(0);
    assert_eq!(v.last_status.as_deref(), Some("NeedsReconciliation"));
    assert_eq!(v.stage, Stage::Invoiced);
    assert_eq!(env.node.installed_count(), 0);
}

#[test]
fn malformed_invoice_answer_keeps_the_request_for_retry() {
    let env = env("malformed-answer");
    env.node.set_tamper(Tamper::MalformedInvoiceAnswer);
    let mut b = open(&env);
    let err = b.buy(KIND, OFFER).unwrap_err();
    assert!(
        matches!(&err, BridgeError::Retryable(m) if m.contains("malformed invoice answer")),
        "{err}"
    );
    assert_eq!(b.state().purchases[0].stage, Stage::Requested);
    assert_eq!(env.issuer.invoices_created(), 1, "the provider recorded it");
    let request_id = b.state().purchases[0].request_id.clone();

    env.node.set_tamper(Tamper::None);
    let v = b.resume().unwrap().remove(0);
    assert_eq!(v.stage, Stage::Invoiced);
    assert_eq!(v.request_id, request_id);
    assert_eq!(env.issuer.invoices_created(), 1);
    offered(&v);
}

const REQUEST_INVOICE: &str = rpc::REQUEST_INVOICE;

#[test]
fn transient_error_before_the_provider_keeps_the_request_for_retry() {
    let env = env("transient-before");
    env.node.fail_next(
        REQUEST_INVOICE,
        contract::CODE_PROVIDER_UNREACHABLE,
        "provider did not answer",
        false,
    );
    let mut b = open(&env);
    let err = b.buy(KIND, OFFER).unwrap_err();
    assert!(matches!(err, BridgeError::Retryable(_)), "{err}");
    assert_eq!(err.exit_code(), 5);
    assert_eq!(b.state().purchases[0].stage, Stage::Requested);
    let request_id = b.state().purchases[0].request_id.clone();
    assert_eq!(env.issuer.invoices_created(), 0);

    let v = b.resume().unwrap().remove(0);
    assert_eq!(v.stage, Stage::Invoiced);
    assert_eq!(v.request_id, request_id);
    assert!(v.note.is_none());
    offered(&v);
    assert_eq!(env.issuer.invoices_created(), 1);
    assert_eq!(b.state().purchases.len(), 1);
}

#[test]
fn transient_error_after_the_provider_recorded_the_request_returns_the_same_invoice() {
    let env = env("transient-after");
    env.node.fail_next(
        REQUEST_INVOICE,
        contract::CODE_PROVIDER_UNREACHABLE,
        "answer lost on the way back",
        true,
    );
    let mut b = open(&env);
    let err = b.buy(KIND, OFFER).unwrap_err();
    assert!(matches!(err, BridgeError::Retryable(_)), "{err}");
    assert_eq!(b.state().purchases[0].stage, Stage::Requested);
    assert_eq!(env.issuer.invoices_created(), 1, "the provider recorded it");
    let request_id = b.state().purchases[0].request_id.clone();

    // The next buy continues the same purchase; it does not start a new request.
    let v = b.buy(KIND, OFFER).unwrap();
    assert_eq!(v.stage, Stage::Invoiced);
    assert_eq!(v.request_id, request_id);
    assert_eq!(b.state().purchases.len(), 1);
    assert_eq!(env.issuer.invoices_created(), 1);
    let pid = pid_of(&v);
    assert_eq!(
        b.state().purchases[0].invoice.as_deref().unwrap(),
        hex::encode(env.issuer.invoice_bytes(pid).unwrap())
    );
}

#[test]
fn definitive_provider_rejection_is_final_and_reported() {
    let env = env("definitive-reject");
    let mut b = open(&env);
    match b.buy(KIND, "no-such-offer").unwrap_err() {
        BridgeError::Rejected(msg) => {
            assert!(
                msg.contains("code 3") && msg.contains("UnknownService"),
                "{msg}"
            )
        }
        other => panic!("{other}"),
    }
    assert_eq!(b.state().purchases[0].stage, Stage::Rejected);
    assert!(b.state().purchases[0]
        .note
        .as_deref()
        .unwrap()
        .contains("UnknownService"));
    drop(b);

    let cfg_path = write_config(&env);
    let out = cli(&[
        "--config",
        cfg_path.to_str().unwrap(),
        "buy",
        KIND,
        "another-unknown-offer",
    ]);
    assert_eq!(out.status.code(), Some(6), "{}", text(&out.stderr));
    let stderr = text(&out.stderr);
    assert!(
        stderr.contains("rejected") && stderr.contains("UnknownService"),
        "{stderr}"
    );
}

#[test]
fn unrecognized_or_nonfinal_error_codes_keep_the_request() {
    for (code, expected) in [
        (42, "unrecognized error code"),
        (-32601, "unrecognized error code"),
        (contract::CODE_DISABLED, "disabled on the node"),
    ] {
        let env = env(&format!("nonfinal-{code}"));
        env.node
            .fail_next(REQUEST_INVOICE, code, "test error", false);
        let mut b = open(&env);
        match b.buy(KIND, OFFER).unwrap_err() {
            BridgeError::Retryable(msg) => {
                assert!(
                    msg.contains(expected) && msg.contains(&format!("code {code}")),
                    "{msg}"
                )
            }
            other => panic!("code {code}: {other}"),
        }
        let p = &b.state().purchases[0];
        assert_eq!(p.stage, Stage::Requested, "code {code}");
        assert!(p.note.as_deref().unwrap().contains(&format!("code {code}")));
        let request_id = p.request_id.clone();

        let v = b.resume().unwrap().remove(0);
        assert_eq!(v.stage, Stage::Invoiced, "code {code}");
        assert_eq!(v.request_id, request_id);
        assert_eq!(b.state().purchases.len(), 1);
        assert_eq!(env.issuer.invoices_created(), 1);
    }
}

/// The sidecar binary end to end against an in-process mock node. The mock's own binary has
/// a smoke test in the mock crate.
#[test]
fn cli_end_to_end_against_the_mock_node() {
    let env = env("cli-demo");
    let cfg_path = write_config(&env);
    let cfg = cfg_path.to_str().unwrap();

    let out = cli(&["--config", cfg, "buy", KIND, OFFER]);
    let stdout = text(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert!(text(&out.stderr).contains("SIMULATION ONLY"));
    assert!(stdout.contains("zcash:utest1"), "{stdout}");
    assert!(stdout.contains("do not pay"), "{stdout}");
    let pid = stdout
        .lines()
        .find_map(|l| l.strip_prefix("purchase "))
        .and_then(|l| l.split_whitespace().next())
        .unwrap()
        .to_string();

    pay_and_confirm(&env, hex_array(&pid).unwrap());
    let out = cli(&["--config", cfg, "status"]);
    let stdout = text(&out.stdout);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert!(stdout.contains("stage redeemed"), "{stdout}");
    assert!(stdout.contains("mock install"), "{stdout}");

    let out = cli(&["--config", cfg, "show", &pid]);
    assert!(text(&out.stdout).contains("already issued"));
}

#[test]
fn the_sidecar_buys_only_kinds_it_has_an_adapter_for() {
    let env = env("adapters");
    let mut b = open(&env);
    for (kind, offer, expected) in [
        ("not a kind", OFFER, "not a versioned service kind"),
        ("example.other/1", OFFER, "no adapter for service kind"),
        (KIND, "bad offer", "not an offer id"),
    ] {
        match b.buy(kind, offer).unwrap_err() {
            BridgeError::Usage(msg) => assert!(msg.contains(expected), "{kind}: {msg}"),
            other => panic!("{kind}: {other}"),
        }
    }
    assert!(b.state().purchases.is_empty(), "nothing was requested");
    assert_eq!(env.issuer.invoices_created(), 0);
}

#[test]
fn the_relay_adapter_rejects_terms_it_does_not_sell() {
    let mut params = MockParams::default();
    let mut quota = MockOffer::relay("relay-quota", 25_000, 10);
    quota.terms = Terms::Quota { units: 5 };
    params.offers.push(quota);
    let env = env_with_params("relay-quota", 100_000, params);
    let mut b = open(&env);
    match b.buy(KIND, "relay-quota").unwrap_err() {
        BridgeError::Rejected(msg) => {
            assert!(
                msg.contains("service adapter") && msg.contains("height windows"),
                "{msg}"
            )
        }
        other => panic!("{other}"),
    }
    assert_eq!(b.state().purchases[0].stage, Stage::Rejected);
}

#[test]
fn status_continues_after_an_invalid_stored_invoice() {
    let env = env("status-per-purchase");
    let mut b = open(&env);
    b.buy(KIND, OFFER).unwrap();
    b.buy(KIND, "relay-20").unwrap();
    drop(b);
    let mut state: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&env.cfg.state_file).unwrap()).unwrap();
    state["purchases"][0]["invoice"] = json!("00");
    std::fs::write(&env.cfg.state_file, serde_json::to_vec(&state).unwrap()).unwrap();
    let before = env.node.calls(rpc::GET_GRANT);
    let mut b = reopen(&env);
    let views = b.status(None).unwrap();
    assert_eq!(views.len(), 2);
    assert!(views[0]
        .note
        .as_deref()
        .unwrap()
        .contains("stored invoice no longer verifies"));
    assert!(views[1].note.is_none(), "{:?}", views[1].note);
    assert_eq!(env.node.calls(rpc::GET_GRANT), before + 1);

    // Named alone, the broken purchase's error is still the command's error.
    let first = b.state().purchases[0].request_id.clone();
    let err = b.status(Some(&first)).unwrap_err();
    assert!(matches!(err, BridgeError::Rejected(_)), "{err}");
    drop(b);

    // On the command line: `status` reports the note and exits 0; `status PURCHASE` for the
    // broken purchase still exits with the rejection code.
    let cfg_path = write_config(&env);
    let cfg = cfg_path.to_str().unwrap();
    let out = cli(&["--config", cfg, "status"]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert!(text(&out.stdout).contains("stored invoice no longer verifies"));
    let out = cli(&["--config", cfg, "status", &first]);
    assert_eq!(out.status.code(), Some(6), "{}", text(&out.stderr));
}

#[test]
fn only_the_canonical_destination_encoding_is_accepted() {
    let canonical = mock::mock_destination(Network::Test, 0);
    assert!(uri::check_destination(&canonical, Network::Test).is_ok());

    // The address parser refuses an all-upper-case unified address before any comparison,
    // so it never reaches the payment request check.
    let upper = canonical.to_ascii_uppercase();
    let err = uri::check_destination(&upper, Network::Test).unwrap_err();
    assert!(err.contains("not a Zcash address"), "{err}");

    // The parser trims surrounding whitespace; such a destination is refused with its own
    // reason instead of failing the payment request comparison.
    for padded in [
        format!(" {canonical} "),
        format!("{canonical}\n"),
        format!("\t{canonical}"),
    ] {
        let err = uri::check_destination(&padded, Network::Test).unwrap_err();
        assert!(err.contains("canonical"), "{err}");
    }

    // The payment request comparison stays byte for byte.
    let env = env("padded-destination");
    let mut b = open(&env);
    let view = b.buy(KIND, OFFER).unwrap();
    let mut inv = invoice_of(&env, pid_of(&view));
    inv.destination = format!(" {} ", inv.destination);
    let request = uri::build_payment_uri(&inv);
    assert!(uri::verify_payment_uri(&request, &inv, Network::Test).is_err());
}

#[test]
fn rejected_mock_payments_do_not_mine_a_block() {
    let env = env("mock-payment-errors");
    let tip = env.issuer.tip();
    assert!(matches!(
        env.issuer.pay([0; 16], None, None),
        Err(MockError::UnknownPurchase)
    ));
    assert_eq!(env.issuer.tip(), tip);
    let mut b = open(&env);
    let v = b.buy(KIND, OFFER).unwrap();
    let id = pid_of(&v);
    env.issuer.pay(id, None, None).unwrap();
    let paid_tip = env.issuer.tip();
    assert!(matches!(
        env.issuer.pay(id, None, None),
        Err(MockError::AlreadyPaid)
    ));
    assert_eq!(env.issuer.tip(), paid_tip);
}

#[test]
fn oversized_mock_heights_are_rejected_without_changing_the_tip() {
    let env = env("mock-height-limits");
    let client = RpcClient::from_cookie_file(env.node.addr, &env.cfg.cookie_file).unwrap();
    let tip = env.issuer.tip();
    let mut b = open(&env);
    let v = b.buy(KIND, OFFER).unwrap();
    // Out of the u32 range: refused as invalid parameters. In range but past the top: the
    // mock's own refusal. Neither moves the tip.
    for (params, expected) in [
        (json!({"blocks": 4294967296u64}), -32602),
        (json!({"blocks": u32::MAX}), contract::CODE_MOCK_CONTROL),
    ] {
        let err = client.call("mock_mine", params).unwrap_err();
        assert!(
            matches!(err, RpcError::Rpc { code, .. } if code == expected),
            "{err}"
        );
        assert_eq!(env.issuer.tip(), tip);
    }
    let err = client
        .call(
            "mock_pay",
            json!({"purchase_id": v.purchase_id, "expiry_height": 4294967296u64}),
        )
        .unwrap_err();
    assert!(matches!(err, RpcError::Rpc { code: -32602, .. }), "{err}");
    assert_eq!(env.issuer.tip(), tip);
    assert!(
        env.issuer.mine(1).is_ok(),
        "overflow must not poison the issuer lock"
    );

    // A tip that leaves no room for the deadline margin refuses the invoice instead of
    // panicking with the issuer lock held. The sidecar keeps the request for a retry.
    env.issuer.mine(u32::MAX - env.issuer.tip()).unwrap();
    let invoices = env.issuer.invoices_created();
    let err = b.buy(KIND, "relay-20").unwrap_err();
    assert!(matches!(err, BridgeError::Retryable(_)), "{err}");
    assert_eq!(env.issuer.invoices_created(), invoices);
    assert_eq!(env.issuer.tip(), u32::MAX);
}

#[test]
fn not_found_keeps_an_invoiced_purchase_and_blocks_its_offer() {
    let env = env("notfound-lockup");
    let mut b = open(&env);
    let v = b.buy(KIND, OFFER).unwrap();
    offered(&v);
    let before = b.state().purchases[0].clone();
    drop(b);

    // The provider loses its records: the node now reaches one that does not know the purchase.
    let (lost, _node, cfg) = provider_without_records(&env);
    let mut b = reopen_at(&cfg);
    let s = b.status(None).unwrap().remove(0);
    assert_eq!(s.last_status.as_deref(), Some("NotFound"));
    assert_eq!(s.stage, Stage::Invoiced);
    for _ in 0..2 {
        let again = b.buy(KIND, OFFER).unwrap();
        assert_eq!(again.purchase_id, v.purchase_id);
        assert!(withheld(&again).contains("NotFound"), "{:?}", again.payment);
    }

    // Nothing closes it on its own and no new invoice is requested.
    assert_eq!(lost.invoices_created(), 1, "only the other client's record");
    assert_eq!(b.state().purchases.len(), 1);
    let p = &b.state().purchases[0];
    assert_eq!(p.stage, Stage::Invoiced);
    assert_eq!(
        (&p.request_id, &p.purchase_id, &p.invoice, &p.grant),
        (
            &before.request_id,
            &before.purchase_id,
            &before.invoice,
            &before.grant
        )
    );
}
