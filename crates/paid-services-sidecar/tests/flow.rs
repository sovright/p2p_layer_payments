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
    adapter_for, Bridge, BridgeError, Config, CrashPoint, PaymentRequest, PurchaseView,
};
use paid_services_sidecar::rpc::{RpcClient, RpcError};
use paid_services_sidecar::state::{SaveFault, Stage, StateError, StateFile};
use paid_services_types::codec::{self, Entitlement, Grant, Invoice, Network, Terms};
use paid_services_types::contract;
use paid_services_types::expiry::LIBRUSTZCASH_DEFAULT;
use paid_services_types::rpc;
use paid_services_types::{hex_array, hex_bytes, uri};

const BIN: &str = env!("CARGO_BIN_EXE_paid-services-sidecar");
const COOKIE: &str = "__cookie__:flow-test-cookie";
const KIND: &str = paid_services_relay::SERVICE_KIND;
const OFFER: &str = "relay-10";
const ONE_SHOT: &str = paid_services_testdata::SERVICE_KIND;
const ONE_SHOT_OFFER: &str = "testdata-1";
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
/// lock failed now and then during parallel runs. One traced failure, in the reshow test and
/// absorbed by this retry, coincided with a process another thread was starting.
/// tests/state_lock.rs reproduces that mechanism on macOS: a child holds a copy of the lock's
/// descriptor until its exec. The store now unlocks when it is dropped. Earlier failures had
/// the same symptom but were not traced, so the bounded retry of `Locked` is kept unchanged.
fn reopen(env: &Env) -> Bridge {
    reopen_with(&env.cfg)
}

/// [`reopen`] with another configuration of the same state, for example another node.
fn reopen_with(cfg: &Config) -> Bridge {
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

/// A provider with the same issuer key that has lost every record of this client. Its first
/// `others` records belong to another client, so the purchase ids it hands out next do not
/// collide with ids this client already holds. Returns its issuer, its node and a
/// configuration that points at that node.
fn provider_without_records(env: &Env, others: u8) -> (MockIssuer, MockNode, Config) {
    let issuer = MockIssuer::new(MockParams::default());
    for n in 0..others {
        issuer
            .request_invoice(OTHER_CLIENT_NODE_ID, KIND, OFFER, [0xe0 + n; 16])
            .unwrap();
    }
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
        (
            "grant-refused-without-grant",
            json!({"format": 2, "purchases": [{
                "request_id": "00112233445566778899aabbccddeeff",
                "service_kind": ONE_SHOT,
                "offer_id": ONE_SHOT_OFFER,
                "stage": "grant_refused",
                "purchase_id": "ffeeddccbbaa99887766554433221100",
                "invoice": "00"
            }]})
            .to_string(),
        ),
    ] {
        let env = env(&format!("corrupt-{name}"));
        std::fs::write(&env.cfg.state_file, &contents).unwrap();
        let err = Bridge::open(env.cfg.clone()).err().expect("open must fail");
        assert!(
            matches!(err, BridgeError::State(StateError::Corrupt { .. })),
            "{name}: {err}"
        );
        if name == "grant-refused-without-grant" {
            assert!(
                err.to_string().contains("stage grant_refused without"),
                "{name}: {err}"
            );
        }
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
    // Lock reacquisition failed intermittently during parallel test runs. tests/state_lock.rs
    // reproduces one mechanism on macOS, a child holding a copy of the lock's descriptor until
    // its exec, and the store now unlocks when it is dropped. This test's own failures were
    // not traced, so the bounded retry of Locked is kept unchanged; other errors fail
    // immediately.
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

fn grant_of(env: &Env, pid: [u8; 16]) -> Grant {
    let key = codec::verification_key(env.issuer.public_key()).unwrap();
    codec::verify_grant(&env.issuer.grant_bytes(pid).unwrap(), &key).unwrap()
}

/// The output the mock provider gives for a purchase's one-shot grant.
fn expected_output(env: &Env, pid: [u8; 16]) -> String {
    hex::encode(paid_services_testdata::encode_output(
        &grant_of(env, pid).grant_id,
        paid_services_testdata::TEST_DATA,
    ))
}

#[test]
fn a_one_shot_purchase_uses_the_same_core_and_is_redeemed_with_the_provider() {
    let env = env("one-shot");
    let mut b = open(&env);
    let v = b.buy(ONE_SHOT, ONE_SHOT_OFFER).unwrap();
    assert_eq!(v.stage, Stage::Invoiced);
    // The same signed invoice, checks and payment request as the relay stream.
    let (request, _) = offered(&v);
    let pid = pid_of(&v);
    assert_eq!(invoice_of(&env, pid).terms, Terms::OneShot);
    assert!(zip321::TransactionRequest::from_uri(&request).is_ok());

    pay_and_confirm(&env, pid);
    let v = b.status(None).unwrap().remove(0);
    assert_eq!(v.stage, Stage::Redeemed);
    assert_eq!(v.entitlement, Some(Entitlement::OneShot));
    assert_eq!(
        v.output.as_deref(),
        Some(expected_output(&env, pid).as_str())
    );
    assert_eq!(env.issuer.uses(pid), 1);
    assert_eq!(env.node.calls(rpc::REDEEM_GRANT), 1);
    // Not handled like a relay grant: nothing is installed on the node.
    assert_eq!(env.node.calls(rpc::INSTALL_GRANT), 0);
    assert_eq!(env.node.installed_count(), 0);

    // A redeemed one-shot purchase is finished: status and resume leave it alone.
    assert!(b.status(None).unwrap().is_empty());
    assert!(b.resume().unwrap().is_empty());
    assert_eq!(env.node.calls(rpc::REDEEM_GRANT), 1);

    // The output survives a restart, and one purchase buys one use: buying the offer again
    // starts a new purchase.
    drop(b);
    let mut b = reopen(&env);
    assert_eq!(b.state().purchases[0].output, v.output);
    let again = b.buy(ONE_SHOT, ONE_SHOT_OFFER).unwrap();
    assert_eq!(again.stage, Stage::Invoiced);
    assert_ne!(pid_of(&again), pid);
    assert_eq!(b.state().purchases.len(), 2);
    // The redeemed purchase is finished, so its grant does not withhold the new request.
    offered(&again);
}

#[test]
fn one_state_file_buys_both_services_and_each_is_redeemed_its_own_way() {
    let env = env("two-services");
    let mut b = open(&env);
    let relay = pid_of(&b.buy(KIND, OFFER).unwrap());
    let one_shot = pid_of(&b.buy(ONE_SHOT, ONE_SHOT_OFFER).unwrap());
    pay_and_confirm(&env, relay);
    pay_and_confirm(&env, one_shot);

    let views = b.status(None).unwrap();
    assert_eq!(views.len(), 2);
    assert!(views.iter().all(|v| v.stage == Stage::Redeemed));
    assert_eq!(
        env.node.installed(relay).unwrap(),
        env.issuer.grant_bytes(relay).unwrap()
    );
    assert!(env.node.installed(one_shot).is_none());
    assert_eq!(env.node.calls(rpc::INSTALL_GRANT), 1);
    assert_eq!(env.node.calls(rpc::REDEEM_GRANT), 1);
    assert_eq!(env.issuer.uses(relay), 0);
    assert_eq!(env.issuer.uses(one_shot), 1);

    // The relay purchase stays open until it expires; the one-shot purchase is finished.
    let still_open = b.status(None).unwrap();
    assert_eq!(still_open.len(), 1);
    assert_eq!(still_open[0].service_kind, KIND);
    assert_eq!(env.node.calls(rpc::INSTALL_GRANT), 1);
    assert_eq!(env.node.calls(rpc::REDEEM_GRANT), 1);

    // Only the one-shot purchase writes an output field.
    let on_disk: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&env.cfg.state_file).unwrap()).unwrap();
    assert!(on_disk["purchases"][0].get("output").is_none());
    assert!(on_disk["purchases"][1]["output"].is_string());
}

#[test]
fn a_lost_redeem_answer_presents_the_same_grant_and_uses_it_once() {
    let env = env("lost-redeemgrant");
    let mut b = open(&env);
    let pid = pid_of(&b.buy(ONE_SHOT, ONE_SHOT_OFFER).unwrap());
    pay_and_confirm(&env, pid);
    env.node.drop_next(rpc::REDEEM_GRANT);
    let v = b.status(None).unwrap().remove(0);
    assert_eq!(v.stage, Stage::Granted);
    assert!(v.note.unwrap().contains("present the same grant again"));
    assert!(v.output.is_none());
    assert_eq!(env.issuer.uses(pid), 1, "the provider did redeem it");

    // While the answer is missing, buying the offer again starts nothing new.
    let again = b.buy(ONE_SHOT, ONE_SHOT_OFFER).unwrap();
    assert_eq!(pid_of(&again), pid);
    assert_eq!(b.state().purchases.len(), 1);
    assert_eq!(env.issuer.invoices_created(), 1);

    let v = b.resume().unwrap().remove(0);
    assert_eq!(v.stage, Stage::Redeemed);
    assert_eq!(
        v.output.as_deref(),
        Some(expected_output(&env, pid).as_str())
    );
    assert_eq!(env.node.calls(rpc::REDEEM_GRANT), 2);
    assert_eq!(env.issuer.uses(pid), 1, "the retry used nothing more");
}

#[test]
fn a_restart_around_redemption_never_uses_a_grant_twice() {
    let env = env("restart-redeem");
    let mut b = open(&env);
    let first = pid_of(&b.buy(ONE_SHOT, ONE_SHOT_OFFER).unwrap());
    pay_and_confirm(&env, first);
    // Stops after the grant is stored, before it is presented.
    b.set_crash_point(Some(CrashPoint::AfterGranted));
    assert!(matches!(
        b.status(None),
        Err(BridgeError::SimulatedCrash(CrashPoint::AfterGranted))
    ));
    assert_eq!(env.node.calls(rpc::REDEEM_GRANT), 0);
    drop(b);
    let mut b = reopen(&env);
    let v = b.resume().unwrap().remove(0);
    assert_eq!(v.stage, Stage::Redeemed);
    assert_eq!(env.issuer.uses(first), 1);

    // Stops right after the output is stored: nothing is presented again.
    let second = pid_of(&b.buy(ONE_SHOT, ONE_SHOT_OFFER).unwrap());
    pay_and_confirm(&env, second);
    b.set_crash_point(Some(CrashPoint::AfterRedeemed));
    assert!(matches!(
        b.status(None),
        Err(BridgeError::SimulatedCrash(CrashPoint::AfterRedeemed))
    ));
    drop(b);
    let mut b = reopen(&env);
    assert!(b.resume().unwrap().is_empty());
    assert_eq!(env.node.calls(rpc::REDEEM_GRANT), 2);
    assert_eq!(env.issuer.uses(second), 1);
    assert_eq!(
        b.state().purchases[1].output.as_deref(),
        Some(expected_output(&env, second).as_str())
    );
}

/// Mock-contract test only: the provider side of the proposed `paidsvc_redeemgrant`, called
/// directly. The other node's identity is a configured value, not a TLS-proven NodeId.
#[test]
fn mock_contract_redeemgrant_answers_a_grant_the_same_way_and_refuses_others() {
    let env = env("redeem-contract");
    let mut b = open(&env);
    let relay = pid_of(&b.buy(KIND, OFFER).unwrap());
    let one_shot = pid_of(&b.buy(ONE_SHOT, ONE_SHOT_OFFER).unwrap());
    pay_and_confirm(&env, relay);
    pay_and_confirm(&env, one_shot);
    let relay_grant = env.issuer.grant_bytes(relay).unwrap();
    let one_shot_grant = env.issuer.grant_bytes(one_shot).unwrap();
    let is_invalid_grant = |e: &RpcError| matches!(e, RpcError::Rpc { code, .. } if *code == contract::CODE_INVALID_GRANT);

    let client = RpcClient::new(env.node.addr, COOKIE).unwrap();
    let redeem = |g: &[u8]| client.call(rpc::REDEEM_GRANT, json!({"grant": hex::encode(g)}));
    let first = redeem(&one_shot_grant).unwrap();
    assert_eq!(redeem(&one_shot_grant).unwrap(), first);
    assert_eq!(env.issuer.uses(one_shot), 1);

    // A relay grant is redeemed on the node, never with the provider.
    let err = redeem(&relay_grant).unwrap_err();
    assert!(is_invalid_grant(&err), "{err}");
    assert_eq!(env.issuer.uses(relay), 0);

    // Another node cannot redeem this client's grant.
    let other = spawn_node(&env.issuer, OTHER_CLIENT_NODE_ID, false);
    let err = RpcClient::new(other.addr, COOKIE)
        .unwrap()
        .call(
            rpc::REDEEM_GRANT,
            json!({"grant": hex::encode(&one_shot_grant)}),
        )
        .unwrap_err();
    assert!(is_invalid_grant(&err), "{err}");
    assert_eq!(env.issuer.uses(one_shot), 1);

    // Each adapter refuses the other service's grant, and only the one-shot adapter takes an
    // output, and only for its own grant.
    let (relay_g, one_shot_g) = (grant_of(&env, relay), grant_of(&env, one_shot));
    let (relay_a, one_shot_a) = (adapter_for(KIND).unwrap(), adapter_for(ONE_SHOT).unwrap());
    assert!(relay_a.check_grant(&one_shot_g).is_err());
    assert!(one_shot_a.check_grant(&relay_g).is_err());
    let output = hex_bytes(first["output"].as_str().unwrap()).unwrap();
    assert!(one_shot_a.check_output(&one_shot_g, &output).is_ok());
    assert!(one_shot_a.check_output(&relay_g, &output).is_err());
    assert!(relay_a.check_output(&relay_g, &output).is_err());
}

/// How each tampered `grant_id` in an install or redeem answer is handled: uppercase hex names
/// the same grant, while bad hex or another grant's id keeps the purchase for a retry.
const GRANT_ID_ANSWERS: [(Tamper, Option<&str>); 3] = [
    (Tamper::GrantIdUppercase, None),
    (Tamper::GrantIdMalformed, Some("not 16 bytes of hex")),
    (Tamper::OtherGrantId, Some("names another grant")),
];

#[test]
fn an_install_answer_names_the_grant_by_its_bytes() {
    for (tamper, refused) in GRANT_ID_ANSWERS {
        let env = env(&format!("install-grant-id-{tamper:?}"));
        let mut b = open(&env);
        let pid = pid_of(&b.buy(KIND, OFFER).unwrap());
        pay_and_confirm(&env, pid);
        env.node.set_tamper(tamper);
        let v = b.status(None).unwrap().remove(0);
        let v = match refused {
            None => v,
            Some(reason) => {
                assert_eq!(v.stage, Stage::Granted, "{tamper:?}");
                let note = v.note.unwrap();
                assert!(
                    note.contains("does not match the grant") && note.contains(reason),
                    "{tamper:?}: {note}"
                );
                // An honest answer to the retry finishes the install of the same grant.
                env.node.set_tamper(Tamper::None);
                b.resume().unwrap().remove(0)
            }
        };
        assert_eq!(v.stage, Stage::Redeemed, "{tamper:?}");
        assert!(v.note.is_none(), "{tamper:?}");
        assert_eq!(env.node.installed_count(), 1, "{tamper:?}");
        assert_eq!(
            env.node.installed(pid).unwrap(),
            env.issuer.grant_bytes(pid).unwrap()
        );
    }
}

#[test]
fn a_redeem_answer_names_the_grant_by_its_bytes() {
    for (tamper, refused) in GRANT_ID_ANSWERS {
        let env = env(&format!("redeem-grant-id-{tamper:?}"));
        let mut b = open(&env);
        let pid = pid_of(&b.buy(ONE_SHOT, ONE_SHOT_OFFER).unwrap());
        pay_and_confirm(&env, pid);
        env.node.set_tamper(tamper);
        let v = b.status(None).unwrap().remove(0);
        let v = match refused {
            None => v,
            Some(reason) => {
                assert_eq!(v.stage, Stage::Granted, "{tamper:?}");
                assert!(v.output.is_none(), "{tamper:?}");
                let note = v.note.unwrap();
                assert!(
                    note.contains("failed a check") && note.contains(reason),
                    "{tamper:?}: {note}"
                );
                // An honest answer to the retry returns the output of the same grant.
                env.node.set_tamper(Tamper::None);
                let v = b.resume().unwrap().remove(0);
                assert_eq!(env.node.calls(rpc::REDEEM_GRANT), 2, "{tamper:?}");
                v
            }
        };
        assert_eq!(v.stage, Stage::Redeemed, "{tamper:?}");
        assert!(v.note.is_none(), "{tamper:?}");
        assert_eq!(
            v.output.as_deref(),
            Some(expected_output(&env, pid).as_str()),
            "{tamper:?}"
        );
        assert_eq!(env.issuer.uses(pid), 1, "{tamper:?}");
    }
}

const REFUSAL: &str = "InvalidGrant: refused by the test provider";

/// Buys and pays a one-shot purchase, then stops right after the grant is stored, before it is
/// presented. Returns the purchase id; the bridge is dropped.
fn granted_one_shot(env: &Env) -> [u8; 16] {
    let mut b = open(env);
    let pid = pid_of(&b.buy(ONE_SHOT, ONE_SHOT_OFFER).unwrap());
    pay_and_confirm(env, pid);
    b.set_crash_point(Some(CrashPoint::AfterGranted));
    assert!(matches!(
        b.status(None),
        Err(BridgeError::SimulatedCrash(CrashPoint::AfterGranted))
    ));
    pid
}

/// A code 4 from `paidsvc_redeemgrant` closes a one-shot purchase when the grant still matches
/// the node and the provider still reports that grant as issued. Nothing is redeemed, the paid
/// purchase keeps its ids for reconciliation, and the offer can be bought again.
#[test]
fn a_final_redeem_refusal_closes_the_purchase_and_frees_the_offer() {
    let env = env("redeem-refused");
    let mut b = open(&env);
    let pid = pid_of(&b.buy(ONE_SHOT, ONE_SHOT_OFFER).unwrap());
    pay_and_confirm(&env, pid);
    env.node.fail_next(
        rpc::REDEEM_GRANT,
        contract::CODE_INVALID_GRANT,
        REFUSAL,
        false,
    );
    let v = b.status(None).unwrap().remove(0);
    assert_eq!(v.stage.as_str(), "grant_refused");
    let note = v.note.clone().unwrap();
    assert!(
        note.contains("refused by the test provider")
            && note.contains("final")
            && note.contains("kept"),
        "{note}"
    );
    assert!(v.output.is_none());
    assert_eq!(env.issuer.uses(pid), 0);
    assert_eq!(env.node.calls(rpc::REDEEM_GRANT), 1);

    // The record keeps what reconciling the payment needs.
    assert_eq!(stage_on_disk(&env.cfg.state_file), "grant_refused");
    let p = &b.state().purchases[0];
    assert!(p.purchase_id.is_some() && p.invoice.is_some() && p.grant.is_some());

    // The purchase is closed: nothing presents the grant again.
    assert!(b.status(None).unwrap().is_empty());
    assert!(b.resume().unwrap().is_empty());
    assert_eq!(env.node.calls(rpc::REDEEM_GRANT), 1);
    let shown = b.show(&hex::encode(pid)).unwrap();
    assert!(withheld(&shown).contains("refused"), "{}", withheld(&shown));

    // The offer is free again; the new purchase needs its own payment and says so.
    let again = b.buy(ONE_SHOT, ONE_SHOT_OFFER).unwrap();
    assert_eq!(again.stage, Stage::Invoiced);
    assert_ne!(pid_of(&again), pid);
    assert_eq!(b.state().purchases.len(), 2);
    assert_eq!(env.issuer.invoices_created(), 2);
    let note = again.note.unwrap_or_default();
    assert!(
        note.contains(&hex::encode(pid)) && note.contains("own payment"),
        "{note}"
    );
}

/// Every other redeem error leaves the outcome unknown under the contract: the purchase keeps
/// its grant, the offer stays taken, and `resume` presents the same grant again.
#[test]
fn nonfinal_redeem_errors_keep_the_grant_and_say_the_outcome_is_unknown() {
    for code in [1, 2, 3, 9, 42, -32601] {
        let env = env(&format!("redeem-nonfinal-{code}"));
        let mut b = open(&env);
        let pid = pid_of(&b.buy(ONE_SHOT, ONE_SHOT_OFFER).unwrap());
        pay_and_confirm(&env, pid);
        env.node
            .fail_next(rpc::REDEEM_GRANT, code, "test error", false);
        let v = b.status(None).unwrap().remove(0);
        assert_eq!(v.stage, Stage::Granted, "{code}");
        let note = v.note.unwrap();
        assert!(
            note.contains("outcome is unknown") && !note.contains("refused"),
            "{code}: {note}"
        );
        assert_eq!(
            pid_of(&b.buy(ONE_SHOT, ONE_SHOT_OFFER).unwrap()),
            pid,
            "{code}"
        );
        assert_eq!(env.issuer.invoices_created(), 1, "{code}");
        let v = b.resume().unwrap().remove(0);
        assert_eq!(v.stage, Stage::Redeemed, "{code}");
        assert_eq!(env.issuer.uses(pid), 1, "{code}");
    }

    // The provider redeemed the grant before the error was sent. Closing on this error would
    // drop a grant that was already used; the retry gets the same output and uses nothing more.
    let env = env("redeem-nonfinal-after-processing");
    let mut b = open(&env);
    let pid = pid_of(&b.buy(ONE_SHOT, ONE_SHOT_OFFER).unwrap());
    pay_and_confirm(&env, pid);
    env.node.fail_next(
        rpc::REDEEM_GRANT,
        contract::CODE_PROVIDER_UNREACHABLE,
        "test error",
        true,
    );
    let v = b.status(None).unwrap().remove(0);
    assert_eq!(v.stage, Stage::Granted);
    assert_eq!(env.issuer.uses(pid), 1);
    let v = b.resume().unwrap().remove(0);
    assert_eq!(v.stage, Stage::Redeemed);
    assert_eq!(
        v.output.as_deref(),
        Some(expected_output(&env, pid).as_str())
    );
    assert_eq!(env.issuer.uses(pid), 1);
}

/// A code 4 for a grant bound to another NodeId than the node reports now is not final: the
/// node's identity may come back. The purchase stays open, and the same grant is redeemed once
/// when it does.
#[test]
fn a_code_4_after_the_node_changed_identity_keeps_the_purchase_open() {
    let env = env("redeem-other-identity");
    let pid = granted_one_shot(&env);

    let other = spawn_node(&env.issuer, OTHER_CLIENT_NODE_ID, false);
    let mut cfg = env.cfg.clone();
    cfg.node_rpc = other.addr;
    let mut b = reopen_with(&cfg);
    let v = b.resume().unwrap().remove(0);
    assert_eq!(v.stage, Stage::Granted);
    let note = v.note.unwrap();
    assert!(
        note.contains("code 4") && note.contains("does not match"),
        "{note}"
    );
    assert_eq!(other.calls(rpc::REDEEM_GRANT), 1);
    // The identity check alone kept it open: the provider was not asked for its status.
    assert_eq!(other.calls(rpc::GET_GRANT), 0);
    assert_eq!(env.issuer.uses(pid), 0);
    drop(b);

    let mut b = reopen(&env);
    let v = b.resume().unwrap().remove(0);
    assert_eq!(v.stage, Stage::Redeemed);
    assert_eq!(env.issuer.uses(pid), 1);
}

/// A provider that lost its records answers code 4 and no longer knows the purchase. That
/// breaks the proposed contract, and it does not show the refusal is final: the purchase stays
/// open, nothing new is bought, and the same grant is redeemed once if the records come back.
#[test]
fn a_code_4_from_a_provider_that_lost_its_records_keeps_the_purchase_open() {
    let env = env("redeem-lost-records");
    let pid = granted_one_shot(&env);

    // Same issuer key and provider, no records: a provider restarted without its storage.
    let forgetful = MockIssuer::new(MockParams::default());
    let node = spawn_node(&forgetful, TEST_CLIENT_NODE_ID, false);
    let mut cfg = env.cfg.clone();
    cfg.node_rpc = node.addr;
    let mut b = reopen_with(&cfg);
    let v = b.resume().unwrap().remove(0);
    assert_eq!(v.stage, Stage::Granted);
    let note = v.note.unwrap();
    assert!(
        note.contains("code 4") && note.contains("NotFound") && note.contains("stays open"),
        "{note}"
    );
    assert_eq!(pid_of(&b.buy(ONE_SHOT, ONE_SHOT_OFFER).unwrap()), pid);
    assert_eq!(forgetful.invoices_created(), 0);
    drop(b);

    let mut b = reopen(&env);
    let v = b.resume().unwrap().remove(0);
    assert_eq!(v.stage, Stage::Redeemed);
    assert_eq!(env.issuer.uses(pid), 1);
}

/// A state file written before this change can hold a one-shot purchase at `granted` with the
/// old "refused" note. The note decides nothing; the next answer to the same grant does.
#[test]
fn an_old_refusal_note_does_not_decide_a_granted_purchase() {
    let env = env("redeem-old-note");
    let pid = granted_one_shot(&env);
    let mut on_disk: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&env.cfg.state_file).unwrap()).unwrap();
    on_disk["purchases"][0]["note"] =
        json!("the provider refused the grant: node error 4: InvalidGrant: an earlier answer");
    std::fs::write(
        &env.cfg.state_file,
        serde_json::to_vec_pretty(&on_disk).unwrap(),
    )
    .unwrap();

    let mut b = reopen(&env);
    assert_eq!(pid_of(&b.buy(ONE_SHOT, ONE_SHOT_OFFER).unwrap()), pid);
    assert_eq!(env.node.calls(rpc::REDEEM_GRANT), 0);
    env.node.fail_next(
        rpc::REDEEM_GRANT,
        contract::CODE_INVALID_GRANT,
        REFUSAL,
        false,
    );
    let v = b.resume().unwrap().remove(0);
    assert_eq!(v.stage.as_str(), "grant_refused");
    assert_eq!(env.issuer.uses(pid), 0);
}

/// A code 4 is not confirmed while a check cannot be completed: the node's identity cannot be
/// read, or the provider's status does not arrive. The purchase stays open, and the same grant
/// is redeemed once on the next `resume`.
#[test]
fn a_code_4_whose_checks_get_no_answer_keeps_the_purchase_open() {
    for case in ["drop-getgrant", "getgrant-code-2", "drop-getminermeshinfo"] {
        let env = env(&format!("redeem-unconfirmed-{case}"));
        let pid = granted_one_shot(&env);
        let mut b = reopen(&env);
        env.node.fail_next(
            rpc::REDEEM_GRANT,
            contract::CODE_INVALID_GRANT,
            REFUSAL,
            false,
        );
        match case {
            "drop-getgrant" => env.node.drop_next(rpc::GET_GRANT),
            "getgrant-code-2" => env.node.fail_next(
                rpc::GET_GRANT,
                contract::CODE_PROVIDER_UNREACHABLE,
                "test error",
                false,
            ),
            _ => env.node.drop_next("getminermeshinfo"),
        }
        let v = b.resume().unwrap().remove(0);
        assert_eq!(v.stage, Stage::Granted, "{case}");
        let note = v.note.unwrap();
        let expected = if case == "drop-getminermeshinfo" {
            "identity could not be read"
        } else {
            "paidsvc_getgrant failed"
        };
        assert!(
            note.contains(expected) && note.contains("stays open"),
            "{case}: {note}"
        );
        assert_eq!(env.issuer.uses(pid), 0, "{case}");

        let v = b.resume().unwrap().remove(0);
        assert_eq!(v.stage, Stage::Redeemed, "{case}");
        assert_eq!(env.issuer.uses(pid), 1, "{case}");
    }
}

/// A code 4 is not confirmed when the provider reports another grant for the purchase, or
/// none, as issued: that is not the same grant the sidecar holds.
#[test]
fn a_code_4_while_the_provider_reports_another_or_no_grant_keeps_the_purchase_open() {
    for (tamper, expected) in [
        (Tamper::GrantOtherClient, "another grant"),
        (Tamper::IssuedWithoutGrant, "without a usable grant"),
    ] {
        let env = env(&format!("redeem-other-grant-{tamper:?}"));
        let pid = granted_one_shot(&env);
        let mut b = reopen(&env);
        env.node.set_tamper(tamper);
        env.node.fail_next(
            rpc::REDEEM_GRANT,
            contract::CODE_INVALID_GRANT,
            REFUSAL,
            false,
        );
        let v = b.resume().unwrap().remove(0);
        assert_eq!(v.stage, Stage::Granted, "{tamper:?}");
        let note = v.note.unwrap();
        assert!(
            note.contains(expected) && note.contains("stays open"),
            "{tamper:?}: {note}"
        );
        assert_eq!(env.issuer.uses(pid), 0, "{tamper:?}");

        env.node.set_tamper(Tamper::None);
        let v = b.resume().unwrap().remove(0);
        assert_eq!(v.stage, Stage::Redeemed, "{tamper:?}");
        assert_eq!(env.issuer.uses(pid), 1, "{tamper:?}");
    }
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
    let (lost, _node, cfg) = provider_without_records(&env, 1);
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

fn write_config_at(env: &Env, cfg: &Config, name: &str) -> PathBuf {
    let path = env.dir.join(name);
    std::fs::write(&path, serde_json::to_string_pretty(cfg).unwrap()).unwrap();
    path
}

fn view_of<'a>(views: &'a [PurchaseView], purchase_id: &str) -> &'a PurchaseView {
    views
        .iter()
        .find(|v| v.purchase_id.as_deref() == Some(purchase_id))
        .expect("a view of that purchase")
}

#[test]
fn release_needs_the_explicit_risk_flag() {
    let env = env("release-flag");
    let mut b = open(&env);
    let old = b.buy(KIND, OFFER).unwrap().purchase_id.unwrap();
    drop(b);
    let (_lost, _node, cfg) = provider_without_records(&env, 1);
    let path = write_config_at(&env, &cfg, "lost.json");
    let path = path.to_str().unwrap();
    let before = std::fs::read(&env.cfg.state_file).unwrap();

    let out = cli(&["--config", path, "release", &old]);
    assert_eq!(out.status.code(), Some(2), "{}", text(&out.stderr));
    assert!(text(&out.stderr).contains("--accept-second-payment-risk"));
    assert!(text(&out.stderr).contains("second payment"));
    assert_eq!(std::fs::read(&env.cfg.state_file).unwrap(), before);
    // The flag is checked before the state is opened, so a held lock does not change the code.
    let mut held = reopen_at(&cfg);
    let out = cli(&["--config", path, "release", &old]);
    assert_eq!(out.status.code(), Some(2), "{}", text(&out.stderr));
    // The library refuses the same way.
    assert!(matches!(
        held.release(&old, false),
        Err(BridgeError::Usage(m)) if m.contains("--accept-second-payment-risk")
    ));
    assert!(!held.state().purchases[0].released);
    drop(held);

    let out = cli(&[
        "--config",
        path,
        "release",
        &old,
        "--accept-second-payment-risk",
    ]);
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    assert!(text(&out.stdout).contains("released after NotFound"));
    assert!(reopen_at(&cfg).state().purchases[0].released);
}

#[test]
fn release_keeps_the_record_and_frees_the_offer() {
    let env = env("release-frees");
    let mut b = open(&env);
    let old = b.buy(KIND, OFFER).unwrap().purchase_id.unwrap();
    let before = b.state().purchases[0].clone();
    drop(b);
    let (lost, lost_node, cfg) = provider_without_records(&env, 1);
    let mut b = reopen_at(&cfg);
    let s = b.status(None).unwrap().remove(0);
    assert!(
        s.note
            .as_deref()
            .unwrap()
            .contains("cannot tell lost provider records"),
        "{:?}",
        s.note
    );

    let r = b.release(&old, true).unwrap();
    assert!(r.released);
    assert_eq!(r.stage, Stage::Invoiced);
    assert!(r
        .note
        .as_deref()
        .unwrap()
        .contains("does not show that the invoice was unpaid"));
    // Every id, the invoice and the stage are kept; nothing is requested or started.
    let p = b.state().purchases[0].clone();
    assert_eq!(
        (&p.request_id, &p.purchase_id, &p.invoice, &p.grant),
        (
            &before.request_id,
            &before.purchase_id,
            &before.invoice,
            &before.grant
        )
    );
    assert_eq!(
        (&p.service_kind, &p.offer_id),
        (&before.service_kind, &before.offer_id)
    );
    assert_eq!(b.state().purchases.len(), 1);
    assert_eq!(lost.invoices_created(), 1, "release requests no invoice");

    // The old payment request is never shown again.
    assert!(withheld(&b.show(&old).unwrap()).contains("released"));

    // A new purchase takes an explicit buy, and its request names the earlier one.
    let next = b.buy(KIND, OFFER).unwrap();
    let next_id = next.purchase_id.clone().unwrap();
    assert_ne!(next_id, old);
    offered(&next);
    let warning = next.warning.clone().unwrap();
    assert!(
        warning.contains(&old) && warning.contains("additional payment"),
        "{warning}"
    );
    assert_eq!(lost.invoices_created(), 2);

    // After a restart the release holds. `resume` still asks about the released purchase but
    // never shows its request; the new request is shown again with the same warning.
    drop(b);
    let mut b = reopen_at(&cfg);
    assert!(b.state().purchases[0].released);
    let asked = lost_node.calls(rpc::GET_GRANT);
    let views = b.resume().unwrap();
    assert!(withheld(view_of(&views, &old)).contains("released"));
    let again = view_of(&views, &next_id);
    offered(again);
    assert!(again.warning.as_deref().unwrap().contains(&old));
    // One poll for the released purchase, one poll and one presenting check for the new one.
    assert_eq!(lost_node.calls(rpc::GET_GRANT), asked + 3);
    let followed = b.status(None).unwrap();
    assert_eq!(
        followed.len(),
        2,
        "status follows the released purchase too"
    );
    assert!(view_of(&followed, &old).released);
    assert!(matches!(
        b.release(&old, true),
        Err(BridgeError::Refused(m)) if m.contains("already released")
    ));
    assert_eq!(lost.invoices_created(), 2);
}

#[test]
fn release_is_refused_after_a_node_identity_change() {
    let env = env("release-identity");
    let mut b = open(&env);
    let old = b.buy(KIND, OFFER).unwrap().purchase_id.unwrap();
    drop(b);

    // The node's identity changed. Its new NodeId gets NotFound for the old purchase.
    let other = spawn_node(&env.issuer, OTHER_CLIENT_NODE_ID, true);
    let mut cfg = env.cfg.clone();
    cfg.node_rpc = other.addr;
    let mut b = reopen_at(&cfg);
    let s = b.status(None).unwrap().remove(0);
    assert_eq!(s.last_status.as_deref(), Some("NotFound"));
    let note = s.note.unwrap();
    assert!(note.contains(&hex::encode(TEST_CLIENT_NODE_ID)), "{note}");
    assert!(note.contains(&hex::encode(OTHER_CLIENT_NODE_ID)), "{note}");
    assert!(note.contains("Restore the node's identity"), "{note}");

    let before = std::fs::read(&env.cfg.state_file).unwrap();
    let asked = other.calls(rpc::GET_GRANT);
    let err = b.release(&old, true).unwrap_err();
    assert!(
        matches!(&err, BridgeError::Refused(m) if m.contains("Restore the node's identity")),
        "{err}"
    );
    assert_eq!(
        other.calls(rpc::GET_GRANT),
        asked,
        "nothing is asked under another NodeId"
    );
    assert_eq!(std::fs::read(&env.cfg.state_file).unwrap(), before);
    let again = b.buy(KIND, OFFER).unwrap();
    assert_eq!(again.purchase_id.as_deref(), Some(old.as_str()));
    withheld(&again);
    drop(b);

    // With the identity restored, the purchase is followed again and offered as before.
    let mut b = reopen(&env);
    let s = b.status(None).unwrap().remove(0);
    assert_eq!(s.last_status.as_deref(), Some("Pending"));
    let shown = b.buy(KIND, OFFER).unwrap();
    assert_eq!(shown.purchase_id.as_deref(), Some(old.as_str()));
    offered(&shown);
    assert!(shown.note.is_none(), "no stale diagnosis: {:?}", shown.note);
    assert_eq!(env.issuer.invoices_created(), 1);
}

#[test]
fn only_a_not_found_invoiced_purchase_can_be_released() {
    // Every answer for a purchase the provider knows refuses the release. Underpaid and
    // NeedsReconciliation are the provider's own record of a payment.
    for (name, payment, status) in [
        ("release-pending", None, "Pending"),
        ("release-seen", Some((None, None, 0)), "PaymentSeen"),
        (
            "release-underpaid",
            Some((Some(1_000), None, 5)),
            "Underpaid",
        ),
        (
            "release-reconcile",
            Some((None, Some(0), 5)),
            "NeedsReconciliation",
        ),
    ] {
        let env = env(name);
        let mut b = open(&env);
        let v = b.buy(KIND, OFFER).unwrap();
        if let Some((amount, expiry, blocks)) = payment {
            env.issuer.pay(pid_of(&v), amount, expiry).unwrap();
            env.issuer.mine(blocks).unwrap();
        }
        let before = std::fs::read(&env.cfg.state_file).unwrap();
        let err = b
            .release(v.purchase_id.as_deref().unwrap(), true)
            .unwrap_err();
        assert!(
            matches!(&err, BridgeError::Refused(m) if m.contains(status)),
            "{name}: {err}"
        );
        assert_eq!(
            std::fs::read(&env.cfg.state_file).unwrap(),
            before,
            "{name}"
        );
        assert!(!b.state().purchases[0].released, "{name}");
    }

    // A purchase with a grant is not invoiced any more.
    {
        let env = env("release-granted");
        let mut b = open(&env);
        let w = b.buy(KIND, "relay-20").unwrap();
        pay_and_confirm(&env, pid_of(&w));
        let redeemed = b.status(Some(w.purchase_id.as_deref().unwrap())).unwrap();
        assert_eq!(redeemed[0].stage, Stage::Redeemed);
        let err = b
            .release(w.purchase_id.as_deref().unwrap(), true)
            .unwrap_err();
        assert!(
            matches!(&err, BridgeError::Refused(m) if m.contains("only an invoiced purchase")),
            "{err}"
        );
    }

    // The stored invoice must still pass the receipt checks, the purchase limit included.
    let env = env("release-limit");
    let mut b = open(&env);
    let old = b.buy(KIND, OFFER).unwrap().purchase_id.unwrap();
    drop(b);
    let (_lost, _node, mut cfg) = provider_without_records(&env, 1);
    cfg.purchase_limit_zat = 1;
    let mut b = reopen_at(&cfg);
    let err = b.release(&old, true).unwrap_err();
    assert!(
        matches!(&err, BridgeError::Refused(m) if m.contains("current configuration")),
        "{err}"
    );
    assert!(!b.state().purchases[0].released);
}

#[test]
fn a_grant_that_arrives_after_a_release_is_installed() {
    for via_resume in [false, true] {
        late_grant_after_release(via_resume);
    }
}

fn late_grant_after_release(via_resume: bool) {
    let env = env(&format!("release-late-grant-{via_resume}"));
    let mut b = open(&env);
    let v = b.buy(KIND, OFFER).unwrap();
    let old = v.purchase_id.clone().unwrap();
    drop(b);
    let (lost, _lost_node, cfg) = provider_without_records(&env, 1);
    let mut b = reopen_at(&cfg);
    b.release(&old, true).unwrap();
    let next = b.buy(KIND, OFFER).unwrap();
    let next_id = next.purchase_id.clone().unwrap();
    offered(&next);
    drop(b);

    // The first provider is reachable again and still has its record, unpaid so far. The
    // released request stays withheld.
    let mut b = reopen(&env);
    let views = b.status(None).unwrap();
    assert_eq!(
        view_of(&views, &old).last_status.as_deref(),
        Some("Pending")
    );
    assert!(withheld(&b.show(&old).unwrap()).contains("released"));

    // The old invoice turns out to be paid. `status` finds the grant, checks it against the
    // invoice and this node, and installs it.
    pay_and_confirm(&env, pid_of(&v));
    let views = if via_resume {
        b.resume().unwrap()
    } else {
        b.status(None).unwrap()
    };
    let late = view_of(&views, &old);
    assert_eq!(late.stage, Stage::Redeemed);
    assert!(late.released);
    assert_eq!(env.node.installed_count(), 1);
    assert!(env.node.installed(pid_of(&v)).is_some());

    // The newer purchase is no longer offered, and `buy` reports the granted one.
    let shown = b.show(&next_id).unwrap();
    assert!(
        withheld(&shown).contains("already has a grant"),
        "{:?}",
        shown.payment
    );
    let again = b.buy(KIND, OFFER).unwrap();
    assert_eq!(again.purchase_id.as_deref(), Some(old.as_str()));
    assert!(again
        .note
        .as_deref()
        .unwrap()
        .contains("already has a granted purchase"));
    assert_eq!(env.issuer.invoices_created(), 1);
    assert_eq!(lost.invoices_created(), 2);
}

#[test]
fn release_loses_nothing_when_it_cannot_finish() {
    let env = env("release-interrupted");
    let mut b = open(&env);
    let old = b.buy(KIND, OFFER).unwrap().purchase_id.unwrap();
    drop(b);
    let (_lost, lost_node, cfg) = provider_without_records(&env, 1);
    let mut b = reopen_at(&cfg);
    b.status(None).unwrap();
    let before = std::fs::read(&env.cfg.state_file).unwrap();

    // The answer to the release's own getgrant is lost.
    lost_node.drop_next(rpc::GET_GRANT);
    let err = b.release(&old, true).unwrap_err();
    assert!(matches!(err, BridgeError::NodeUnreachable(_)), "{err}");
    assert_eq!(std::fs::read(&env.cfg.state_file).unwrap(), before);
    assert!(!b.state().purchases[0].released);

    // The temporary file cannot be written, a real failure before the commit point: the state
    // file is not replaced and keeps the purchase exactly as it was.
    std::fs::create_dir(env.cfg.state_file.with_file_name("state.json.tmp")).unwrap();
    let in_memory = b.state().purchases[0].clone();
    let err = b.release(&old, true).unwrap_err();
    assert!(
        matches!(err, BridgeError::State(StateError::NotSaved { .. })),
        "{err}"
    );
    assert_eq!(std::fs::read(&env.cfg.state_file).unwrap(), before);
    assert_eq!(
        b.state().purchases[0],
        in_memory,
        "nothing is released in memory either"
    );
    drop(b);
    let b = reopen_at(&cfg);
    assert!(!b.state().purchases[0].released);
    assert_eq!(
        b.state().purchases[0].purchase_id.as_deref(),
        Some(old.as_str())
    );
}

#[test]
fn only_a_released_purchase_is_written_with_the_new_field() {
    let env = env("release-compat");
    let mut b = open(&env);
    let old = b.buy(KIND, OFFER).unwrap().purchase_id.unwrap();
    drop(b);
    // A file without a released purchase has no new field, so older sidecars still read it.
    assert!(!std::fs::read_to_string(&env.cfg.state_file)
        .unwrap()
        .contains("released"));

    let (_lost, _node, cfg) = provider_without_records(&env, 1);
    let mut b = reopen_at(&cfg);
    b.release(&old, true).unwrap();
    drop(b);
    let saved = std::fs::read_to_string(&env.cfg.state_file).unwrap();
    assert!(saved.contains("\"released\": true"), "{saved}");

    // A released purchase must have been invoiced; anything else is refused as corrupt.
    let state: serde_json::Value = serde_json::from_str(&saved).unwrap();
    for (field, value) in [("stage", json!("rejected")), ("invoice", json!(null))] {
        let mut bad = state.clone();
        bad["purchases"][0][field] = value;
        std::fs::write(&env.cfg.state_file, serde_json::to_vec(&bad).unwrap()).unwrap();
        let err = Bridge::open(cfg.clone()).err().expect("open must fail");
        assert!(
            matches!(err, BridgeError::State(StateError::Corrupt { .. })),
            "{field}: {err}"
        );
    }
}

#[test]
fn a_new_request_names_every_released_purchase_of_its_offer() {
    let env = env("release-two");
    let mut b = open(&env);
    let first = b.buy(KIND, OFFER).unwrap().purchase_id.unwrap();
    drop(b);
    let (_p2, _n2, cfg2) = provider_without_records(&env, 1);
    let mut b = reopen_at(&cfg2);
    b.release(&first, true).unwrap();
    let second = b.buy(KIND, OFFER).unwrap().purchase_id.unwrap();
    drop(b);

    // The second provider loses its records too.
    let (_p3, _n3, cfg3) = provider_without_records(&env, 2);
    let mut b = reopen_at(&cfg3);
    b.release(&second, true).unwrap();
    let third = b.buy(KIND, OFFER).unwrap();
    offered(&third);
    let warning = third.warning.unwrap();
    assert!(
        warning.contains(&first) && warning.contains(&second),
        "{warning}"
    );
    assert!(warning.contains("additional payment"), "{warning}");
}

#[test]
fn a_reused_purchase_id_is_refused() {
    let env = env("release-reused-id");
    let mut b = open(&env);
    let first = b.buy(KIND, OFFER).unwrap().purchase_id.unwrap();
    drop(b);

    // A provider that lost everything hands out ids from the first one again.
    let fresh = MockIssuer::new(MockParams::default());
    let node = spawn_node(&fresh, TEST_CLIENT_NODE_ID, true);
    let mut cfg = env.cfg.clone();
    cfg.node_rpc = node.addr;
    let mut b = reopen_at(&cfg);
    b.release(&first, true).unwrap();
    let err = b.buy(KIND, OFFER).unwrap_err();
    assert!(
        matches!(&err, BridgeError::Rejected(m) if m.contains(&first)),
        "{err}"
    );
    assert_eq!(b.state().purchases[1].stage, Stage::Rejected);

    // The released purchase is untouched, and the next buy gets another id.
    assert!(b.state().purchases[0].released);
    assert_eq!(
        b.state().purchases[0].purchase_id.as_deref(),
        Some(first.as_str())
    );
    let next = b.buy(KIND, OFFER).unwrap();
    assert_ne!(next.purchase_id.as_deref(), Some(first.as_str()));
    offered(&next);
}

#[test]
fn release_keeps_the_earlier_note() {
    let env = env("release-earlier-note");
    let mut b = open(&env);
    let v = b.buy(KIND, OFFER).unwrap();
    let old = v.purchase_id.clone().unwrap();
    // The provider reports Issued without a grant: the only local trace that it saw a payment.
    pay_and_confirm(&env, pid_of(&v));
    env.node.set_tamper(Tamper::IssuedWithoutGrant);
    let s = b.status(None).unwrap().remove(0);
    assert_eq!(s.last_status.as_deref(), Some("Issued"));
    let trace = s.note.unwrap();
    drop(b);

    // After the records are lost, `status` reports NotFound and keeps the stored note.
    let (_lost, _node, cfg) = provider_without_records(&env, 1);
    let mut b = reopen_at(&cfg);
    let s = b.status(None).unwrap().remove(0);
    assert_eq!(s.last_status.as_deref(), Some("NotFound"));
    assert_eq!(b.state().purchases[0].note.as_deref(), Some(trace.as_str()));
    assert!(s.note.unwrap().contains(&trace));

    // The release replaces the note with one that still holds that trace.
    let note = b.release(&old, true).unwrap().note.unwrap();
    assert!(note.contains(&trace), "{note}");
    assert!(note.contains("last provider status was NotFound"), "{note}");
}

#[test]
fn a_release_whose_save_fails_before_the_rename_is_undone() {
    let env = env("release-save-before");
    let mut b = open(&env);
    let old = b.buy(KIND, OFFER).unwrap().purchase_id.unwrap();
    drop(b);
    let (_lost, _node, cfg) = provider_without_records(&env, 1);
    let mut b = reopen_at(&cfg);
    b.status(None).unwrap();
    let on_disk = std::fs::read(&env.cfg.state_file).unwrap();
    let in_memory = b.state().clone();

    b.set_save_fault(Some(SaveFault::BeforeRename));
    let err = b.release(&old, true).unwrap_err();
    assert!(
        matches!(err, BridgeError::State(StateError::NotSaved { .. })),
        "{err}"
    );
    assert!(err.to_string().contains("was not replaced"), "{err}");
    assert_eq!(err.exit_code(), 4);
    assert_eq!(std::fs::read(&env.cfg.state_file).unwrap(), on_disk);
    assert_eq!(*b.state(), in_memory, "the release is undone in memory");
    let kept: StateFile = serde_json::from_slice(&on_disk).unwrap();
    assert_eq!(*b.state(), kept, "memory matches the file that was kept");

    // The same bridge goes on from the old state: the offer is still held, and the next
    // release completes, once.
    let again = b.buy(KIND, OFFER).unwrap();
    assert_eq!(again.purchase_id.as_deref(), Some(old.as_str()));
    withheld(&again);
    b.release(&old, true).unwrap();
    let note = b.state().purchases[0].note.clone().unwrap();
    assert_eq!(note.matches("Before the release").count(), 1, "{note}");
    drop(b);
    assert!(reopen_at(&cfg).state().purchases[0].released);
}

#[test]
fn a_release_whose_save_fails_after_the_rename_keeps_the_release() {
    let env = env("release-save-after");
    let mut b = open(&env);
    let old = b.buy(KIND, OFFER).unwrap().purchase_id.unwrap();
    drop(b);
    let (_lost, _node, cfg) = provider_without_records(&env, 1);
    let mut b = reopen_at(&cfg);
    b.status(None).unwrap();

    b.set_save_fault(Some(SaveFault::AfterRename));
    let err = b.release(&old, true).unwrap_err();
    assert!(
        matches!(err, BridgeError::State(StateError::NotDurable { .. })),
        "{err}"
    );
    assert!(
        err.to_string()
            .contains("whether it survives a crash is unknown"),
        "{err}"
    );
    assert_eq!(err.exit_code(), 4);
    // The file holds the release, and memory holds the same state: nothing was undone.
    let on_disk: StateFile =
        serde_json::from_slice(&std::fs::read(&env.cfg.state_file).unwrap()).unwrap();
    assert!(on_disk.purchases[0].released);
    assert_eq!(on_disk, *b.state());

    // The same bridge does not release again, and it goes on saving: the freed offer can be
    // bought.
    assert!(matches!(
        b.release(&old, true),
        Err(BridgeError::Refused(m)) if m.contains("already released")
    ));
    let next = b.buy(KIND, OFFER).unwrap();
    offered(&next);
    assert!(next.warning.as_deref().unwrap().contains(&old));
    drop(b);
    let b = reopen_at(&cfg);
    assert!(b.state().purchases[0].released);
    assert_eq!(b.state().purchases.len(), 2);
}

#[test]
fn a_release_whose_rename_fails_is_not_undone_and_nothing_more_is_saved() {
    // The rename reports an error either without running or after it replaced the file. The
    // bridge cannot tell the two apart, so both must behave the same way.
    for (fault, file_has_release) in [
        (SaveFault::RenameFails, false),
        (SaveFault::RenameFailsAfterReplacing, true),
    ] {
        let env = env(&format!("release-rename-{file_has_release}"));
        let mut b = open(&env);
        let old = b.buy(KIND, OFFER).unwrap().purchase_id.unwrap();
        drop(b);
        let (_lost, _node, cfg) = provider_without_records(&env, 1);
        let mut b = reopen_at(&cfg);
        b.status(None).unwrap();

        b.set_save_fault(Some(fault));
        let err = b.release(&old, true).unwrap_err();
        assert!(
            matches!(err, BridgeError::State(StateError::RenameFailed { .. })),
            "{fault:?}: {err}"
        );
        assert!(err.to_string().contains("is not known"), "{err}");
        assert_eq!(err.exit_code(), 4);
        // Not undone on a guess: memory keeps the release, whatever the file holds.
        assert!(b.state().purchases[0].released, "{fault:?}");
        let on_disk: StateFile =
            serde_json::from_slice(&std::fs::read(&env.cfg.state_file).unwrap()).unwrap();
        assert_eq!(on_disk.purchases[0].released, file_has_release, "{fault:?}");

        // The same bridge saves nothing more, so the file stays as the rename left it.
        let before = std::fs::read(&env.cfg.state_file).unwrap();
        let err = b.buy(KIND, OFFER).unwrap_err();
        assert!(
            matches!(err, BridgeError::State(StateError::Unsettled(_))),
            "{fault:?}: {err}"
        );
        assert_eq!(
            std::fs::read(&env.cfg.state_file).unwrap(),
            before,
            "{fault:?}"
        );
        drop(b);

        // Opening the state again reads what the file holds, and work goes on from there.
        let mut b = reopen_at(&cfg);
        assert_eq!(
            b.state().purchases[0].released,
            file_has_release,
            "{fault:?}"
        );
        if file_has_release {
            offered(&b.buy(KIND, OFFER).unwrap());
        } else {
            assert!(b.release(&old, true).unwrap().released);
        }
    }
}
