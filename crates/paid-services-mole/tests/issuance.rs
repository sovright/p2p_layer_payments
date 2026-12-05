//! Mock-confirmed payment → real guac PQ Moderator issuance → real PQ Client credential.
//!
//! Crashes are simulated: the provider returns at the crash point, the test drops it and opens
//! the store again, as a restarted process would. No process is killed. Everything is
//! written under `CARGO_TARGET_TMPDIR`, each test in a new directory, and nothing is deleted.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

use ed25519_zebra::SigningKey;
use guac::pq::{
    PqClient, PqCredentialRequest, PqEndorsementPolicy, PqIssuanceInput, PqModerator,
    PqModeratorConfig,
};
use guac::url::Url;
use paid_services_mole::client::{ClientError, ClientStage, CreditClient};
use paid_services_mole::mapping::{self, Expected, MappingError};
use paid_services_mole::payment::{MockPaymentSource, PaymentStatus};
use paid_services_mole::provider::{
    create_moderator_key, create_moderator_key_with, load_moderator, CallerContext, CrashPoint,
    CreditIssuer, Fault, IssueError, KeyFault, KeyFileError, ProviderSettings, Stage,
};
use paid_services_mole::store::{SaveFault, StoreError};
use paid_services_types::codec::{self, Invoice, Network, Terms};

const NOW: u64 = 1_800_000_000;
const ISSUER_SEED: [u8; 32] = [7; 32];
const MODERATOR_SECRET: [u8; 32] = [3; 32];
const OTHER_MODERATOR_SECRET: [u8; 32] = [4; 32];
const PROVIDER: [u8; 32] = [0x50; 32];
const CLIENT: [u8; 32] = [0xc1; 32];
const AMOUNT: u64 = 250_000;
const CREDITS: u64 = 40;
const CONTEXT: &[u8] = b"paid-services-mole test";

static COUNTER: AtomicU32 = AtomicU32::new(0);

fn fresh_dir(name: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join("mole")
        .join(format!("{name}-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn endpoint() -> Url {
    Url::parse("https://provider.invalid/mole").unwrap()
}

fn moderator_from(secret: &[u8; 32]) -> PqModerator {
    PqModerator::from_secret_bytes(
        secret,
        endpoint(),
        CONTEXT.to_vec(),
        PqEndorsementPolicy::NotRequired,
    )
    .unwrap()
}

fn issuer_key() -> SigningKey {
    SigningKey::from(ISSUER_SEED)
}

fn settings() -> ProviderSettings {
    ProviderSettings {
        network: Network::Test,
        issuer_key: codec::public_key_bytes(&issuer_key()),
        provider_node_id: PROVIDER,
    }
}

/// The caller as the (absent) transport would authenticate it: the invoice's client.
fn caller() -> CallerContext {
    CallerContext::from_authenticated_transport(CLIENT)
}

fn client_expected() -> Expected {
    Expected {
        network: Network::Test,
        issuer_key: codec::public_key_bytes(&issuer_key()),
        provider_node_id: PROVIDER,
        client_node_id: Some(CLIENT),
    }
}

fn invoice(purchase: u8, credits: u64, config: &PqModeratorConfig) -> Invoice {
    Invoice {
        network: Network::Test,
        issuer_key: codec::public_key_bytes(&issuer_key()),
        provider_node_id: PROVIDER,
        client_node_id: CLIENT,
        service_kind: mapping::SERVICE_KIND.into(),
        offer_id: "credits-40".into(),
        purchase_id: [purchase; 16],
        amount_zat: AMOUNT,
        destination: "mock-destination-not-payable".into(),
        memo: Vec::new(),
        deadline_height: 1_000,
        confirmations: 1,
        terms: Terms::Quota { units: credits },
        service_params: mapping::encode_params(config),
    }
}

fn sign(inv: &Invoice) -> Vec<u8> {
    codec::sign_invoice(inv, &issuer_key()).unwrap()
}

type Issuer = CreditIssuer<Arc<MockPaymentSource>>;

struct Env {
    provider_dir: PathBuf,
    client_dir: PathBuf,
    payments: Arc<MockPaymentSource>,
    config: PqModeratorConfig,
}

impl Env {
    fn new(name: &str) -> Self {
        let base = fresh_dir(name);
        let config = moderator_from(&MODERATOR_SECRET).configuration().clone();
        let provider_dir = base.join("provider");
        let client_dir = base.join("client");
        Issuer::create_store(&provider_dir, &config).unwrap();
        CreditClient::create_store(&client_dir).unwrap();
        Self {
            provider_dir,
            client_dir,
            payments: Arc::new(MockPaymentSource::default()),
            config,
        }
    }

    /// Opens the provider, as a (re)started process does.
    fn issuer(&self) -> Issuer {
        CreditIssuer::open(
            &self.provider_dir,
            moderator_from(&MODERATOR_SECRET),
            settings(),
            Arc::clone(&self.payments),
        )
        .unwrap()
    }

    fn client(&self) -> CreditClient {
        CreditClient::open(&self.client_dir, client_expected()).unwrap()
    }

    fn signed(&self, purchase: u8) -> Vec<u8> {
        sign(&invoice(purchase, CREDITS, &self.config))
    }

    fn confirm(&self, purchase: u8) {
        self.payments.confirm([purchase; 16], AMOUNT);
    }

    /// A second, independent client's request for the same purchase.
    fn other_request(&self) -> PqCredentialRequest {
        let challenge = moderator_from(&MODERATOR_SECRET)
            .redemption_challenge(NOW)
            .unwrap();
        PqClient
            .request_credential(
                PqIssuanceInput::WithoutEndorsement,
                CREDITS,
                &self.config,
                &challenge,
            )
            .unwrap()
            .0
    }
}

fn same_request(a: &PqCredentialRequest, b: &PqCredentialRequest) -> bool {
    a.endorsement_type() == b.endorsement_type()
        && a.redemption() == b.redemption()
        && a.issuance() == b.issuance()
}

#[test]
fn a_confirmed_purchase_issues_a_credential_with_the_invoiced_credits() {
    let env = Env::new("happy");
    env.confirm(1);
    let issuer = env.issuer();
    let client = env.client();
    let signed = env.signed(1);
    let request = client
        .begin(
            &signed,
            issuer.configuration(),
            &issuer.challenge(NOW).unwrap(),
        )
        .unwrap();
    let response = issuer.handle(&caller(), &signed, &request, NOW).unwrap();
    let credential = client.finish(&[1; 16], &response, &env.config).unwrap();
    assert_eq!(credential.balance(), CREDITS);

    let record = issuer.record(&[1; 16]).unwrap().unwrap();
    assert_eq!(record.stage, Stage::Issued);
    assert_eq!(record.credits, CREDITS);
    assert_eq!(record.moderator_key_id, hex::encode(env.config.key_id()));
    assert_eq!(
        client.record(&[1; 16]).unwrap().unwrap().stage,
        ClientStage::Complete
    );
    let stored = client.credential(&[1; 16], &env.config).unwrap().unwrap();
    assert_eq!(stored.balance(), CREDITS);
    // finish on a complete purchase returns the stored credential.
    assert_eq!(
        client
            .finish(&[1; 16], &response, &env.config)
            .unwrap()
            .balance(),
        CREDITS
    );
}

#[test]
fn only_an_explicitly_confirmed_payment_of_the_invoiced_amount_authorises() {
    let env = Env::new("unpaid");
    let issuer = env.issuer();
    let client = env.client();
    let signed = env.signed(2);
    let request = client
        .begin(
            &signed,
            issuer.configuration(),
            &issuer.challenge(NOW).unwrap(),
        )
        .unwrap();

    let refuse = |expect: &dyn Fn(&IssueError) -> bool| {
        let err = issuer
            .handle(&caller(), &signed, &request, NOW)
            .unwrap_err();
        assert!(expect(&err), "{err}");
        assert_eq!(issuer.record(&[2; 16]).unwrap(), None, "nothing bound");
    };
    refuse(&|e| matches!(e, IssueError::NotPaid(PaymentStatus::Unknown)));
    env.payments.mark_pending([2; 16]);
    refuse(&|e| matches!(e, IssueError::NotPaid(PaymentStatus::Pending)));
    env.payments.confirm([2; 16], AMOUNT - 1);
    refuse(&|e| matches!(e, IssueError::AmountMismatch { paid, .. } if *paid == AMOUNT - 1));
    env.payments.confirm([2; 16], AMOUNT + 1);
    refuse(&|e| matches!(e, IssueError::AmountMismatch { paid, .. } if *paid == AMOUNT + 1));
    // Another purchase's confirmation does not count.
    env.confirm(3);
    refuse(&|e| matches!(e, IssueError::AmountMismatch { .. }));

    env.confirm(2);
    let response = issuer.handle(&caller(), &signed, &request, NOW).unwrap();
    assert_eq!(
        client
            .finish(&[2; 16], &response, &env.config)
            .unwrap()
            .balance(),
        CREDITS
    );
}

#[test]
fn the_same_request_again_gets_the_same_stored_bytes() {
    let env = Env::new("repeat");
    env.confirm(4);
    let issuer = env.issuer();
    let client = env.client();
    let signed = env.signed(4);
    let request = client
        .begin(
            &signed,
            issuer.configuration(),
            &issuer.challenge(NOW).unwrap(),
        )
        .unwrap();
    let first = issuer.handle(&caller(), &signed, &request, NOW).unwrap();
    let record = issuer.record(&[4; 16]).unwrap().unwrap();
    // The first answer is lost; the client resends its stored request, later.
    let (stored_invoice, resent) = client.pending_request(&[4; 16]).unwrap();
    assert_eq!(stored_invoice, signed);
    assert!(same_request(&resent, &request));
    let second = issuer
        .handle(&caller(), &signed, &resent, NOW + 3_600)
        .unwrap();
    assert_eq!(first.to_bytes(), second.to_bytes());
    assert_eq!(issuer.record(&[4; 16]).unwrap().unwrap(), record);
    assert_eq!(
        client
            .finish(&[4; 16], &second, &env.config)
            .unwrap()
            .balance(),
        CREDITS
    );
}

#[test]
fn another_request_for_a_bound_or_issued_purchase_is_refused() {
    let env = Env::new("other");
    env.confirm(5);
    let signed = env.signed(5);
    let issuer = env.issuer();
    let client = env.client();
    let request = client
        .begin(
            &signed,
            issuer.configuration(),
            &issuer.challenge(NOW).unwrap(),
        )
        .unwrap();

    // Bound, not issued.
    let fault = Fault {
        crash: Some(CrashPoint::AfterBind),
        ..Fault::default()
    };
    assert!(matches!(
        issuer.handle_with(&caller(), &signed, &request, NOW, fault),
        Err(IssueError::SimulatedCrash(CrashPoint::AfterBind))
    ));
    drop(issuer);
    let issuer = env.issuer();
    let bound = issuer.record(&[5; 16]).unwrap().unwrap();
    assert_eq!(bound.stage, Stage::Bound);
    assert!(matches!(
        issuer.handle(&caller(), &signed, &env.other_request(), NOW),
        Err(IssueError::RequestMismatch)
    ));
    assert_eq!(issuer.record(&[5; 16]).unwrap().unwrap(), bound);

    // Issued.
    issuer.handle(&caller(), &signed, &request, NOW).unwrap();
    let issued = issuer.record(&[5; 16]).unwrap().unwrap();
    assert_eq!(issued.request_digest, bound.request_digest);
    assert!(matches!(
        issuer.handle(&caller(), &signed, &env.other_request(), NOW),
        Err(IssueError::RequestMismatch)
    ));
    assert_eq!(issuer.record(&[5; 16]).unwrap().unwrap(), issued);

    // Another signed invoice for the same purchase id.
    let mut other = invoice(5, CREDITS, &env.config);
    other.offer_id = "credits-40-b".into();
    assert!(matches!(
        issuer.handle(&caller(), &sign(&other), &request, NOW),
        Err(IssueError::InvoiceMismatch)
    ));
}

#[test]
fn concurrent_different_requests_bind_exactly_one() {
    let env = Env::new("concurrent-different");
    env.confirm(6);
    let signed = env.signed(6);
    let issuer = env.issuer();
    let requests: Vec<_> = (0..6).map(|_| env.other_request()).collect();
    let results: Vec<_> = std::thread::scope(|s| {
        let handles: Vec<_> = requests
            .iter()
            .map(|r| s.spawn(|| issuer.handle(&caller(), &signed, r, NOW)))
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let ok = results.iter().filter(|r| r.is_ok()).count();
    let mismatch = results
        .iter()
        .filter(|r| matches!(r, Err(IssueError::RequestMismatch)))
        .count();
    assert_eq!((ok, mismatch), (1, requests.len() - 1), "{results:?}");
    let record = issuer.record(&[6; 16]).unwrap().unwrap();
    let winner = results.iter().position(|r| r.is_ok()).unwrap();
    assert_eq!(
        record.request_digest,
        hex::encode(paid_services_mole::provider::request_digest(
            &requests[winner]
        ))
    );
}

#[test]
fn concurrent_copies_of_one_request_all_get_the_same_bytes() {
    let env = Env::new("concurrent-same");
    env.confirm(7);
    let signed = env.signed(7);
    let issuer = env.issuer();
    let request = env.other_request();
    let results: Vec<_> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..4)
            .map(|_| s.spawn(|| issuer.handle(&caller(), &signed, &request, NOW).unwrap()))
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    for r in &results {
        assert_eq!(r.to_bytes(), results[0].to_bytes());
    }
}

#[test]
fn crash_after_bind_before_the_answer_is_saved() {
    let env = Env::new("crash-bind");
    env.confirm(8);
    let signed = env.signed(8);
    let client = env.client();
    let issuer = env.issuer();
    let request = client
        .begin(
            &signed,
            issuer.configuration(),
            &issuer.challenge(NOW).unwrap(),
        )
        .unwrap();
    let fault = Fault {
        crash: Some(CrashPoint::AfterBind),
        ..Fault::default()
    };
    assert!(matches!(
        issuer.handle_with(&caller(), &signed, &request, NOW, fault),
        Err(IssueError::SimulatedCrash(CrashPoint::AfterBind))
    ));
    drop(issuer);

    // Restart. The purchase is bound, with no answer stored or released.
    let issuer = env.issuer();
    let record = issuer.record(&[8; 16]).unwrap().unwrap();
    assert_eq!(
        (record.stage, record.response.as_deref()),
        (Stage::Bound, None)
    );
    // The payment source is not asked again once the purchase is bound.
    env.payments.mark_pending([8; 16]);
    let (_, resent) = client.pending_request(&[8; 16]).unwrap();
    let response = issuer
        .handle(&caller(), &signed, &resent, NOW + 120)
        .unwrap();
    let record = issuer.record(&[8; 16]).unwrap().unwrap();
    assert_eq!(record.stage, Stage::Issued);
    assert_eq!(record.response, Some(hex::encode(response.to_bytes())));
    assert_eq!(
        client
            .finish(&[8; 16], &response, &env.config)
            .unwrap()
            .balance(),
        CREDITS
    );
}

#[test]
fn crash_after_the_answer_is_saved_loses_only_the_reply() {
    let env = Env::new("crash-issued");
    env.confirm(9);
    let signed = env.signed(9);
    let client = env.client();
    let issuer = env.issuer();
    let request = client
        .begin(
            &signed,
            issuer.configuration(),
            &issuer.challenge(NOW).unwrap(),
        )
        .unwrap();
    let fault = Fault {
        crash: Some(CrashPoint::AfterIssued),
        ..Fault::default()
    };
    assert!(matches!(
        issuer.handle_with(&caller(), &signed, &request, NOW, fault),
        Err(IssueError::SimulatedCrash(CrashPoint::AfterIssued))
    ));
    drop(issuer);

    let issuer = env.issuer();
    let record = issuer.record(&[9; 16]).unwrap().unwrap();
    assert_eq!(record.stage, Stage::Issued);
    let stored = record.response.clone().unwrap();
    let (_, resent) = client.pending_request(&[9; 16]).unwrap();
    let response = issuer.handle(&caller(), &signed, &resent, NOW).unwrap();
    assert_eq!(hex::encode(response.to_bytes()), stored);
    assert_eq!(issuer.record(&[9; 16]).unwrap().unwrap(), record);
    assert_eq!(
        client
            .finish(&[9; 16], &response, &env.config)
            .unwrap()
            .balance(),
        CREDITS
    );
}

/// Each save fault at the `bound` save, then the next call on the same provider and after a
/// reopen.
#[test]
fn bind_save_faults_follow_the_commit_point() {
    let cases = [
        (SaveFault::BeforeRename, false, false),
        (SaveFault::RenameFails, false, true),
        (SaveFault::RenameFailsAfterReplacing, true, true),
        (SaveFault::AfterRename, true, false),
    ];
    for (i, (fault, record_visible, unsettled)) in cases.into_iter().enumerate() {
        let env = Env::new(&format!("bind-fault-{i}"));
        let purchase = 10 + i as u8;
        env.confirm(purchase);
        let signed = env.signed(purchase);
        let client = env.client();
        let issuer = env.issuer();
        let request = client
            .begin(
                &signed,
                issuer.configuration(),
                &issuer.challenge(NOW).unwrap(),
            )
            .unwrap();
        let err = issuer
            .handle_with(
                &caller(),
                &signed,
                &request,
                NOW,
                Fault {
                    bind_save: Some(fault),
                    ..Fault::default()
                },
            )
            .unwrap_err();
        let expected = match fault {
            SaveFault::BeforeRename => {
                matches!(err, IssueError::Store(StoreError::NotSaved { .. }))
            }
            SaveFault::RenameFails | SaveFault::RenameFailsAfterReplacing => {
                matches!(err, IssueError::Store(StoreError::RenameFailed { .. }))
            }
            SaveFault::AfterRename => {
                matches!(err, IssueError::Store(StoreError::NotDurable { .. }))
            }
        };
        assert!(expected, "{fault:?}: {err}");
        let record = issuer.record(&[purchase; 16]).unwrap();
        assert_eq!(record.is_some(), record_visible, "{fault:?}");
        if let Some(r) = &record {
            assert_eq!(r.stage, Stage::Bound);
        }

        let issuer = if unsettled {
            // Nothing more is saved until the store is opened again.
            assert!(matches!(
                issuer.handle(&caller(), &signed, &request, NOW),
                Err(IssueError::Store(StoreError::Unsettled))
            ));
            drop(issuer);
            env.issuer()
        } else {
            issuer
        };
        if record_visible {
            assert!(matches!(
                issuer.handle(&caller(), &signed, &env.other_request(), NOW),
                Err(IssueError::RequestMismatch)
            ));
        }
        let response = issuer.handle(&caller(), &signed, &request, NOW).unwrap();
        assert_eq!(
            client
                .finish(&[purchase; 16], &response, &env.config)
                .unwrap()
                .balance(),
            CREDITS,
            "{fault:?}"
        );
    }
}

/// Save faults at the `issued` save: no answer is released, and the next call answers.
#[test]
fn issued_save_faults_release_nothing_until_the_answer_is_durable() {
    for (i, fault) in [SaveFault::BeforeRename, SaveFault::AfterRename]
        .into_iter()
        .enumerate()
    {
        let env = Env::new(&format!("issued-fault-{i}"));
        let purchase = 20 + i as u8;
        env.confirm(purchase);
        let signed = env.signed(purchase);
        let client = env.client();
        let issuer = env.issuer();
        let request = client
            .begin(
                &signed,
                issuer.configuration(),
                &issuer.challenge(NOW).unwrap(),
            )
            .unwrap();
        let err = issuer
            .handle_with(
                &caller(),
                &signed,
                &request,
                NOW,
                Fault {
                    issued_save: Some(fault),
                    ..Fault::default()
                },
            )
            .unwrap_err();
        let record = issuer.record(&[purchase; 16]).unwrap().unwrap();
        match fault {
            SaveFault::BeforeRename => {
                assert!(matches!(
                    err,
                    IssueError::Store(StoreError::NotSaved { .. })
                ));
                assert_eq!(record.stage, Stage::Bound);
            }
            _ => {
                assert!(matches!(
                    err,
                    IssueError::Store(StoreError::NotDurable { .. })
                ));
                assert_eq!(record.stage, Stage::Issued);
            }
        }
        let response = issuer.handle(&caller(), &signed, &request, NOW).unwrap();
        if let Some(stored) = &record.response {
            assert_eq!(&hex::encode(response.to_bytes()), stored);
        }
        assert_eq!(
            client
                .finish(&[purchase; 16], &response, &env.config)
                .unwrap()
                .balance(),
            CREDITS
        );
    }
}

#[test]
fn a_restarted_client_resumes_the_same_request_before_and_after_sending() {
    let env = Env::new("client-restart");
    env.confirm(30);
    env.confirm(31);
    let issuer = env.issuer();
    let challenge = issuer.challenge(NOW).unwrap();

    // Crash before sending.
    let client = env.client();
    let signed_a = env.signed(30);
    let request_a = client
        .begin(&signed_a, issuer.configuration(), &challenge)
        .unwrap();
    drop(client);
    let client = env.client();
    let (_, resent_a) = client.pending_request(&[30; 16]).unwrap();
    assert!(same_request(&resent_a, &request_a));
    assert!(matches!(
        client.begin(&signed_a, issuer.configuration(), &challenge),
        Err(ClientError::AlreadyStarted)
    ));
    let response_a = issuer.handle(&caller(), &signed_a, &resent_a, NOW).unwrap();
    assert_eq!(
        client
            .finish(&[30; 16], &response_a, &env.config)
            .unwrap()
            .balance(),
        CREDITS
    );

    // Crash after sending, before finishing; the provider restarts too.
    let signed_b = env.signed(31);
    let request_b = client
        .begin(&signed_b, issuer.configuration(), &challenge)
        .unwrap();
    let lost = issuer
        .handle(&caller(), &signed_b, &request_b, NOW)
        .unwrap();
    drop(client);
    drop(issuer);
    let client = env.client();
    let issuer = env.issuer();
    let (_, resent_b) = client.pending_request(&[31; 16]).unwrap();
    let response_b = issuer
        .handle(&caller(), &signed_b, &resent_b, NOW + 60)
        .unwrap();
    assert_eq!(lost.to_bytes(), response_b.to_bytes());
    assert_eq!(
        client
            .finish(&[31; 16], &response_b, &env.config)
            .unwrap()
            .balance(),
        CREDITS
    );
}

#[test]
fn client_save_faults_hand_out_nothing_unsaved() {
    let env = Env::new("client-faults");
    env.confirm(32);
    let issuer = env.issuer();
    let client = env.client();
    let signed = env.signed(32);
    let challenge = issuer.challenge(NOW).unwrap();

    // begin: nothing saved, so no request leaves and none is stored.
    assert!(matches!(
        client.begin_with(
            &signed,
            issuer.configuration(),
            &challenge,
            Some(SaveFault::BeforeRename)
        ),
        Err(ClientError::Store(StoreError::NotSaved { .. }))
    ));
    assert_eq!(client.record(&[32; 16]).unwrap(), None);
    let request = client
        .begin(&signed, issuer.configuration(), &challenge)
        .unwrap();
    let response = issuer.handle(&caller(), &signed, &request, NOW).unwrap();

    // finish: the credential is not stored, the record stays pending, and a second finish
    // with the same answer completes it.
    assert!(matches!(
        client.finish_with(
            &[32; 16],
            &response,
            &env.config,
            Some(SaveFault::BeforeRename)
        ),
        Err(ClientError::Store(StoreError::NotSaved { .. }))
    ));
    assert_eq!(
        client.record(&[32; 16]).unwrap().unwrap().stage,
        ClientStage::Pending
    );
    assert_eq!(
        client
            .finish(&[32; 16], &response, &env.config)
            .unwrap()
            .balance(),
        CREDITS
    );
}

#[test]
fn requests_for_other_credits_or_invalid_proofs_never_bind() {
    let env = Env::new("bad-requests");
    env.confirm(40);
    let issuer = env.issuer();
    let signed = env.signed(40);
    let challenge = issuer.challenge(NOW).unwrap();

    let (wrong_credits, _) = PqClient
        .request_credential(
            PqIssuanceInput::WithoutEndorsement,
            CREDITS + 1,
            &env.config,
            &challenge,
        )
        .unwrap();
    assert!(matches!(
        issuer.handle(&caller(), &signed, &wrong_credits, NOW),
        Err(IssueError::Moderator(guac::Error::Amount))
    ));
    assert_eq!(issuer.record(&[40; 16]).unwrap(), None);

    let good = env.other_request();
    let mut issuance = good.issuance().to_vec();
    let last = issuance.len() - 1;
    issuance[last] ^= 1;
    let tampered =
        PqCredentialRequest::from_parts(good.endorsement_type(), good.redemption(), &issuance)
            .unwrap();
    assert!(matches!(
        issuer.handle(&caller(), &signed, &tampered, NOW),
        Err(IssueError::Moderator(_))
    ));
    assert_eq!(issuer.record(&[40; 16]).unwrap(), None);

    issuer.handle(&caller(), &signed, &good, NOW).unwrap();
    assert_eq!(
        issuer.record(&[40; 16]).unwrap().unwrap().stage,
        Stage::Issued
    );
}

#[test]
fn invoices_that_name_another_moderator_issuer_client_or_terms_are_refused() {
    let env = Env::new("mapping");
    env.confirm(41);
    let issuer = env.issuer();
    let client = env.client();
    let challenge = issuer.challenge(NOW).unwrap();
    let request = env.other_request();
    let other_config = moderator_from(&OTHER_MODERATOR_SECRET)
        .configuration()
        .clone();
    let other_context = PqModerator::from_secret_bytes(
        &MODERATOR_SECRET,
        endpoint(),
        b"another context".to_vec(),
        PqEndorsementPolicy::NotRequired,
    )
    .unwrap()
    .configuration()
    .clone();

    let both = |inv: Vec<u8>, expect: &dyn Fn(&MappingError) -> bool| {
        match issuer.handle(&caller(), &inv, &request, NOW) {
            Err(IssueError::Invoice(e)) => assert!(expect(&e), "provider: {e}"),
            other => panic!("provider: {other:?}"),
        }
        match client.begin(&inv, &env.config, &challenge) {
            Err(ClientError::Invoice(e)) => assert!(expect(&e), "client: {e}"),
            other => panic!("client: {:?}", other.map(|_| ())),
        }
    };
    both(sign(&invoice(41, CREDITS, &other_config)), &|e| {
        *e == MappingError::Moderator
    });
    both(sign(&invoice(41, CREDITS, &other_context)), &|e| {
        *e == MappingError::Moderator
    });
    let mut one_shot = invoice(41, CREDITS, &env.config);
    one_shot.terms = Terms::OneShot;
    both(sign(&one_shot), &|e| *e == MappingError::Terms);
    let mut zero = invoice(41, CREDITS, &env.config);
    zero.terms = Terms::Quota { units: 0 };
    both(sign(&zero), &|e| *e == MappingError::Terms);
    let mut kind = invoice(41, CREDITS, &env.config);
    kind.service_kind = "mock.testdata.oneshot/1".into();
    both(sign(&kind), &|e| {
        *e == MappingError::Field {
            field: "service_kind",
        }
    });
    let forged = codec::sign_invoice(
        &invoice(41, CREDITS, &env.config),
        &SigningKey::from([9; 32]),
    )
    .unwrap();
    both(forged, &|e| matches!(e, MappingError::Codec(_)));

    // Only the client knows its own NodeId.
    let mut someone_else = invoice(41, CREDITS, &env.config);
    someone_else.client_node_id = [0xee; 32];
    assert!(matches!(
        client.begin(&sign(&someone_else), &env.config, &challenge),
        Err(ClientError::Invoice(MappingError::Field {
            field: "client_node_id"
        }))
    ));
    assert_eq!(issuer.record(&[41; 16]).unwrap(), None);
    assert_eq!(client.record(&[41; 16]).unwrap(), None);
}

#[test]
fn a_changed_or_missing_moderator_key_is_an_explicit_error() {
    let env = Env::new("key-change");
    env.confirm(50);
    let issuer = env.issuer();
    let client = env.client();
    let signed = env.signed(50);
    let request = client
        .begin(
            &signed,
            issuer.configuration(),
            &issuer.challenge(NOW).unwrap(),
        )
        .unwrap();
    let response = issuer.handle(&caller(), &signed, &request, NOW).unwrap();
    drop(issuer);

    // The provider store refuses another key; nothing is answered under it.
    match CreditIssuer::open(
        &env.provider_dir,
        moderator_from(&OTHER_MODERATOR_SECRET),
        settings(),
        Arc::clone(&env.payments),
    ) {
        Err(IssueError::ModeratorKeyChanged { recorded, current }) => {
            assert_eq!(recorded, hex::encode(env.config.key_id()));
            assert_ne!(recorded, current);
        }
        other => panic!("{:?}", other.map(|_| ())),
    }

    // The client finishes its pending state only under the key it was built for.
    let other_config = moderator_from(&OTHER_MODERATOR_SECRET)
        .configuration()
        .clone();
    assert!(matches!(
        client.finish(&[50; 16], &response, &other_config),
        Err(ClientError::ModeratorKeyChanged { .. })
    ));
    assert_eq!(
        client
            .finish(&[50; 16], &response, &env.config)
            .unwrap()
            .balance(),
        CREDITS
    );

    // Key files: a missing key is not replaced by a new one.
    let dir = fresh_dir("key-file");
    let path = dir.join("moderator.key");
    assert!(matches!(
        load_moderator(&path, endpoint(), CONTEXT.to_vec()),
        Err(KeyFileError::Missing(_))
    ));
    assert!(!path.exists());
    let made = create_moderator_key(&path, endpoint(), CONTEXT.to_vec()).unwrap();
    assert!(matches!(
        create_moderator_key(&path, endpoint(), CONTEXT.to_vec()),
        Err(KeyFileError::AlreadyExists(_))
    ));
    let loaded = load_moderator(&path, endpoint(), CONTEXT.to_vec()).unwrap();
    assert_eq!(
        loaded.configuration().key_id(),
        made.configuration().key_id()
    );
    let short = dir.join("short.key");
    std::fs::write(&short, [1u8; 31]).unwrap();
    #[cfg(unix)]
    {
        // Private, so that the length check is the one that answers.
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&short, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    assert!(matches!(
        load_moderator(&short, endpoint(), CONTEXT.to_vec()),
        Err(KeyFileError::Malformed(_))
    ));
}

#[test]
fn a_missing_store_is_an_error_and_one_opener_holds_it() {
    let env = Env::new("store");
    let missing = env.provider_dir.with_file_name("never-created");
    assert!(matches!(
        CreditIssuer::open(
            &missing,
            moderator_from(&MODERATOR_SECRET),
            settings(),
            Arc::clone(&env.payments)
        ),
        Err(IssueError::Store(StoreError::Missing(_)))
    ));
    assert!(!missing.exists(), "open does not create a store");
    assert!(matches!(
        CreditClient::open(&missing, client_expected()),
        Err(ClientError::Store(StoreError::Missing(_)))
    ));
    assert!(matches!(
        Issuer::create_store(&env.provider_dir, &env.config),
        Err(IssueError::Store(StoreError::AlreadyExists(_)))
    ));

    let first = env.issuer();
    assert!(matches!(
        CreditIssuer::open(
            &env.provider_dir,
            moderator_from(&MODERATOR_SECRET),
            settings(),
            Arc::clone(&env.payments)
        ),
        Err(IssueError::Store(StoreError::Locked(_)))
    ));
    drop(first);
    let again = env.issuer();

    let _client = env.client();
    assert!(matches!(
        CreditClient::open(&env.client_dir, client_expected()),
        Err(ClientError::Store(StoreError::Locked(_)))
    ));

    // A records directory that goes away is reported, not read as "no record". (Moved, not
    // deleted.)
    std::fs::rename(
        env.provider_dir.join("records"),
        env.provider_dir.join("records.moved"),
    )
    .unwrap();
    assert!(matches!(
        again.record(&[1; 16]),
        Err(IssueError::Store(StoreError::Missing(_)))
    ));
    env.confirm(1);
    assert!(matches!(
        again.handle(&caller(), &env.signed(1), &env.other_request(), NOW),
        Err(IssueError::Store(StoreError::Missing(_)))
    ));
}

/// Not part of the guarantees: the provider never re-releases a different answer, so this
/// only records what the probe saw earlier.
#[test]
fn the_moderator_answer_is_deterministic_for_one_request_and_key() {
    let env = Env::new("determinism");
    let request = env.other_request();
    let a = moderator_from(&MODERATOR_SECRET)
        .prepare_issuance(&request, CREDITS, NOW)
        .unwrap()
        .into_response();
    let b = moderator_from(&MODERATOR_SECRET)
        .prepare_issuance(&request, CREDITS, NOW + 86_400)
        .unwrap()
        .into_response();
    assert_eq!(a.to_bytes(), b.to_bytes());
}

/// Defence in depth behind the store-level key check and the guac proof: records edited on
/// disk (a test edit of a test file) are refused, not trusted.
#[test]
fn records_that_disagree_with_the_moderator_or_the_invoice_are_refused() {
    let env = Env::new("tampered");
    env.confirm(60);
    let issuer = env.issuer();
    let client = env.client();
    let signed = env.signed(60);
    let challenge = issuer.challenge(NOW).unwrap();
    let request = client
        .begin(&signed, issuer.configuration(), &challenge)
        .unwrap();
    let response = issuer.handle(&caller(), &signed, &request, NOW).unwrap();

    // A provider record that names another Moderator key.
    let name = hex::encode([60u8; 16]);
    let provider_record = env
        .provider_dir
        .join("records")
        .join(format!("{name}.json"));
    let text = std::fs::read_to_string(&provider_record).unwrap();
    let key = hex::encode(env.config.key_id());
    std::fs::write(&provider_record, text.replace(&key, &"ab".repeat(32))).unwrap();
    assert!(matches!(
        issuer.handle(&caller(), &signed, &request, NOW),
        Err(IssueError::ModeratorKeyChanged { .. })
    ));

    // A client record whose credits differ from what the answer holds.
    let client_record = env.client_dir.join("records").join(format!("{name}.json"));
    let text = std::fs::read_to_string(&client_record).unwrap();
    let edited = text.replace(
        &format!("\"credits\": {CREDITS},"),
        &format!("\"credits\": {},", CREDITS + 1),
    );
    assert_ne!(edited, text);
    std::fs::write(&client_record, edited).unwrap();
    assert!(matches!(
        client.finish(&[60; 16], &response, &env.config),
        Err(ClientError::WrongBalance { expected, got }) if expected == CREDITS + 1 && got == CREDITS
    ));
}

#[test]
fn a_caller_the_invoice_does_not_name_is_refused_without_a_record() {
    let env = Env::new("caller");
    env.confirm(70);
    let issuer = env.issuer();
    let client = env.client();
    let signed = env.signed(70);
    let request = client
        .begin(
            &signed,
            issuer.configuration(),
            &issuer.challenge(NOW).unwrap(),
        )
        .unwrap();
    let stranger = CallerContext::from_authenticated_transport([0xee; 32]);

    // A paid purchase, a valid request, the wrong caller: refused, nothing recorded.
    assert!(matches!(
        issuer.handle(&stranger, &signed, &request, NOW),
        Err(IssueError::CallerMismatch)
    ));
    assert_eq!(issuer.record(&[70; 16]).unwrap(), None);

    // The named client gets it; the stranger still gets nothing, not even the stored answer.
    let response = issuer.handle(&caller(), &signed, &request, NOW).unwrap();
    let record = issuer.record(&[70; 16]).unwrap().unwrap();
    assert!(matches!(
        issuer.handle(&stranger, &signed, &request, NOW),
        Err(IssueError::CallerMismatch)
    ));
    assert_eq!(issuer.record(&[70; 16]).unwrap().unwrap(), record);
    assert_eq!(
        client
            .finish(&[70; 16], &response, &env.config)
            .unwrap()
            .balance(),
        CREDITS
    );
}

#[cfg(unix)]
#[test]
fn store_directories_and_files_are_private_to_the_user() {
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    let chmod =
        |p: &Path, m: u32| std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
    let env = Env::new("perms");
    env.confirm(80);
    let issuer = env.issuer();
    let client = env.client();
    let signed = env.signed(80);
    let name = hex::encode([80u8; 16]);

    // A stale temporary file with wide bits does not pass them on.
    let stale = env
        .client_dir
        .join("records")
        .join(format!("{name}.json.tmp"));
    std::fs::write(&stale, b"stale").unwrap();
    chmod(&stale, 0o644);
    let challenge = issuer.challenge(NOW).unwrap();
    let request = client
        .begin(&signed, issuer.configuration(), &challenge)
        .unwrap();
    let response = issuer.handle(&caller(), &signed, &request, NOW).unwrap();
    assert_eq!(
        client
            .finish(&[80; 16], &response, &env.config)
            .unwrap()
            .balance(),
        CREDITS
    );
    // A save stopped before its rename leaves a private temporary file.
    let signed_81 = env.signed(81);
    assert!(client
        .begin_with(
            &signed_81,
            issuer.configuration(),
            &challenge,
            Some(SaveFault::BeforeRename)
        )
        .is_err());
    let left = env
        .client_dir
        .join("records")
        .join(format!("{}.json.tmp", hex::encode([81u8; 16])));

    for root in [&env.provider_dir, &env.client_dir] {
        assert_eq!(mode(root), 0o700, "{}", root.display());
        assert_eq!(mode(&root.join("records")), 0o700);
        assert_eq!(mode(&root.join("store.json")), 0o600);
        assert_eq!(mode(&root.join("lock")), 0o600);
        assert_eq!(
            mode(&root.join("records").join(format!("{name}.json"))),
            0o600
        );
    }
    assert_eq!(mode(&left), 0o600);
    drop(issuer);
    drop(client);

    // Stores and records that group or other users can reach are refused.
    let client_records = env.client_dir.join("records");
    chmod(&client_records, 0o770);
    assert!(matches!(
        CreditClient::open(&env.client_dir, client_expected()),
        Err(ClientError::Store(StoreError::Permissions {
            mode: 0o770,
            ..
        }))
    ));
    chmod(&client_records, 0o700);
    let client = env.client();
    let record = client_records.join(format!("{name}.json"));
    chmod(&record, 0o640);
    assert!(matches!(
        client.record(&[80; 16]),
        Err(ClientError::Store(StoreError::Permissions {
            mode: 0o640,
            ..
        }))
    ));
    chmod(&env.provider_dir, 0o750);
    assert!(matches!(
        CreditIssuer::open(
            &env.provider_dir,
            moderator_from(&MODERATOR_SECRET),
            settings(),
            Arc::clone(&env.payments)
        ),
        Err(IssueError::Store(StoreError::Permissions {
            mode: 0o750,
            ..
        }))
    ));

    // The Moderator key file too.
    let dir = fresh_dir("key-perms");
    let key = dir.join("moderator.key");
    create_moderator_key(&key, endpoint(), CONTEXT.to_vec()).unwrap();
    assert_eq!(mode(&key), 0o600);
    chmod(&key, 0o640);
    assert!(matches!(
        load_moderator(&key, endpoint(), CONTEXT.to_vec()),
        Err(KeyFileError::Permissions(_, 0o640))
    ));
}

fn is_not_durable<T>(result: &Result<T, ClientError>) -> bool {
    matches!(
        result,
        Err(ClientError::Store(StoreError::NotDurable { .. }))
    )
}

/// `finish` and `credential` hand out a stored credential only once it is durable. A `finish`
/// that ended `NotDurable` leaves the complete record behind; every later read repeats the
/// sync first. The sync is made to fail for real by taking read permission off the records
/// directory, so it cannot be opened for the sync; reading the record needs only search
/// permission. This is an open failure, not an `fsync` that itself fails.
#[test]
fn a_stored_credential_is_handed_out_only_once_durable() {
    use std::os::unix::fs::PermissionsExt;
    let chmod = |p: &std::path::Path, m: u32| {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap()
    };
    let env = Env::new("durable-credential");
    env.confirm(90);
    let issuer = env.issuer();
    let client = env.client();
    let signed = env.signed(90);
    let request = client
        .begin(
            &signed,
            issuer.configuration(),
            &issuer.challenge(NOW).unwrap(),
        )
        .unwrap();
    let response = issuer.handle(&caller(), &signed, &request, NOW).unwrap();

    // The rename lands and the directory sync fails: complete on disk, not known durable.
    assert!(is_not_durable(&client.finish_with(
        &[90; 16],
        &response,
        &env.config,
        Some(SaveFault::AfterRename)
    )));
    let record = client.record(&[90; 16]).unwrap().unwrap();
    assert_eq!(record.stage, ClientStage::Complete);
    let stored = record.credential.clone().unwrap();

    let records = env.client_dir.join("records");
    chmod(&records, 0o300);
    // Fail rather than pass silently where permissions do not apply (for example as root).
    assert!(
        std::fs::read_dir(&records).is_err(),
        "this test needs directory permissions to apply to the user running it"
    );
    // The sync fails again: neither a retried finish nor credential hands the credential out.
    assert!(is_not_durable(&client.finish(
        &[90; 16],
        &response,
        &env.config
    )));
    assert!(is_not_durable(&client.credential(&[90; 16], &env.config)));
    // Nor after a restart.
    drop(client);
    let client = env.client();
    assert!(is_not_durable(&client.credential(&[90; 16], &env.config)));
    assert!(is_not_durable(&client.finish(
        &[90; 16],
        &response,
        &env.config
    )));

    // Once the sync succeeds, both hand out the stored credential, and the record is as it was.
    chmod(&records, 0o700);
    let from_finish = client.finish(&[90; 16], &response, &env.config).unwrap();
    let from_credential = client.credential(&[90; 16], &env.config).unwrap().unwrap();
    assert_eq!(hex::encode(&*from_finish.to_storage_bytes()), stored);
    assert_eq!(hex::encode(&*from_credential.to_storage_bytes()), stored);
    assert_eq!(client.record(&[90; 16]).unwrap().unwrap(), record);
}

/// Everything `open` could have changed under `root`: each entry's kind, mode, length, mtime
/// and contents, including the directory's own.
type Snapshot = Vec<(String, bool, u32, u64, std::time::SystemTime, Vec<u8>)>;

fn snapshot(root: &std::path::Path) -> Snapshot {
    use std::os::unix::fs::PermissionsExt;
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(path) = stack.pop() {
        let meta = std::fs::symlink_metadata(&path).unwrap();
        if meta.is_dir() {
            for entry in std::fs::read_dir(&path).unwrap() {
                stack.push(entry.unwrap().path());
            }
        }
        let contents = if meta.is_file() {
            std::fs::read(&path).unwrap()
        } else {
            Vec::new()
        };
        out.push((
            path.strip_prefix(root).unwrap().display().to_string(),
            meta.is_dir(),
            meta.permissions().mode(),
            meta.len(),
            meta.modified().unwrap(),
            contents,
        ));
    }
    out.sort();
    out
}

/// `open` creates nothing: not in a private directory that is not a store, not in a store
/// whose lock file or marker is gone, and not in a normal store. (Files are moved aside, not
/// deleted.)
#[test]
fn opening_a_store_writes_nothing_and_a_missing_lock_or_marker_is_missing() {
    use std::os::unix::fs::PermissionsExt;
    let env = Env::new("open-writes-nothing");
    let open_issuer = |dir: &std::path::Path| {
        CreditIssuer::open(
            dir,
            moderator_from(&MODERATOR_SECRET),
            settings(),
            Arc::clone(&env.payments),
        )
        .map(|_| ())
    };

    // A private directory that is not a store.
    let plain = env.client_dir.with_file_name("not-a-store");
    std::fs::create_dir(&plain).unwrap();
    std::fs::set_permissions(&plain, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(plain.join("notes.txt"), b"not a store").unwrap();
    let before = snapshot(&plain);
    assert!(matches!(
        CreditClient::open(&plain, client_expected()),
        Err(ClientError::Store(StoreError::Missing(_)))
    ));
    assert!(matches!(
        open_issuer(&plain),
        Err(IssueError::Store(StoreError::Missing(_)))
    ));
    assert_eq!(snapshot(&plain), before);

    // A store without its lock file.
    let lock = env.client_dir.join("lock");
    let lock_aside = env.client_dir.with_file_name("client-lock.aside");
    std::fs::rename(&lock, &lock_aside).unwrap();
    let before = snapshot(&env.client_dir);
    match CreditClient::open(&env.client_dir, client_expected()) {
        Err(ClientError::Store(StoreError::Missing(path))) => assert_eq!(path, lock),
        other => panic!("{:?}", other.map(|_| ())),
    }
    assert_eq!(snapshot(&env.client_dir), before);
    std::fs::rename(&lock_aside, &lock).unwrap();

    // A store without its marker.
    let marker = env.provider_dir.join("store.json");
    let marker_aside = env.provider_dir.with_file_name("provider-store.json.aside");
    std::fs::rename(&marker, &marker_aside).unwrap();
    let before = snapshot(&env.provider_dir);
    assert!(matches!(
        open_issuer(&env.provider_dir),
        Err(IssueError::Store(StoreError::Missing(_)))
    ));
    assert_eq!(snapshot(&env.provider_dir), before);
    std::fs::rename(&marker_aside, &marker).unwrap();

    // A normal store opens, and opening it writes nothing either.
    let (client_before, provider_before) = (snapshot(&env.client_dir), snapshot(&env.provider_dir));
    drop(env.client());
    drop(env.issuer());
    assert_eq!(snapshot(&env.client_dir), client_before);
    assert_eq!(snapshot(&env.provider_dir), provider_before);
}

fn entries(dir: &std::path::Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

/// A key file is published whole or not at all: a write cut short or stopped before the link
/// leaves nothing at the name and no temporary file, and a failure after the link is reported
/// as "in place, not known durable", never as "nothing written".
#[test]
fn a_moderator_key_file_is_published_whole_or_not_at_all() {
    use std::os::unix::fs::PermissionsExt;
    let key = "moderator.key".to_string();
    let dir = fresh_dir("key-partial");
    let path = dir.join(&key);
    for fault in [KeyFault::PartialWrite, KeyFault::BeforeLink] {
        match create_moderator_key_with(&path, endpoint(), CONTEXT.to_vec(), Some(fault)) {
            Err(KeyFileError::NotPublished { path: p, .. }) => assert_eq!(p, path),
            other => panic!("{fault:?}: {:?}", other.map(|_| ())),
        }
        assert!(!path.exists(), "{fault:?}");
        assert_eq!(entries(&dir), Vec::<String>::new(), "{fault:?}");
    }
    // A later attempt is not blocked by the failed ones.
    let made = create_moderator_key(&path, endpoint(), CONTEXT.to_vec()).unwrap();
    assert_eq!(
        load_moderator(&path, endpoint(), CONTEXT.to_vec())
            .unwrap()
            .configuration()
            .key_id(),
        made.configuration().key_id()
    );
    assert_eq!(entries(&dir), vec![key.clone()]);

    let dir = fresh_dir("key-after-link");
    let path = dir.join(&key);
    match create_moderator_key_with(
        &path,
        endpoint(),
        CONTEXT.to_vec(),
        Some(KeyFault::AfterLink),
    ) {
        Err(KeyFileError::NotDurable { path: p, .. }) => assert_eq!(p, path),
        other => panic!("{:?}", other.map(|_| ())),
    }
    // The whole key is in place, private, and nothing else is left.
    load_moderator(&path, endpoint(), CONTEXT.to_vec()).unwrap();
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(entries(&dir), vec![key.clone()]);
    assert!(matches!(
        create_moderator_key(&path, endpoint(), CONTEXT.to_vec()),
        Err(KeyFileError::AlreadyExists(_))
    ));
}

/// Creating a key never replaces or removes one that is already there, and concurrent
/// creators publish exactly one whole key. A reader racing them sees no key or the whole
/// winning key, never a partial one.
#[test]
fn creating_a_moderator_key_never_replaces_another_and_one_concurrent_creator_wins() {
    use std::sync::atomic::AtomicBool;
    use std::sync::Barrier;
    let key = "moderator.key".to_string();

    // A key made by someone else is left byte for byte as it was.
    let dir = fresh_dir("key-existing");
    let path = dir.join(&key);
    create_moderator_key(&path, endpoint(), CONTEXT.to_vec()).unwrap();
    let theirs = std::fs::read(&path).unwrap();
    assert!(matches!(
        create_moderator_key(&path, endpoint(), CONTEXT.to_vec()),
        Err(KeyFileError::AlreadyExists(_))
    ));
    assert_eq!(std::fs::read(&path).unwrap(), theirs);
    assert_eq!(entries(&dir), vec![key.clone()]);

    let dir = fresh_dir("key-concurrent");
    let path = Arc::new(dir.join(&key));
    const CREATORS: usize = 8;
    let barrier = Arc::new(Barrier::new(CREATORS + 1));
    let done = Arc::new(AtomicBool::new(false));
    let reader = {
        let (path, barrier, done) = (Arc::clone(&path), Arc::clone(&barrier), Arc::clone(&done));
        std::thread::spawn(move || {
            barrier.wait();
            loop {
                match load_moderator(&path, endpoint(), CONTEXT.to_vec()) {
                    Ok(m) => return Some(m.configuration().key_id()),
                    Err(KeyFileError::Missing(_)) if done.load(Ordering::SeqCst) => return None,
                    Err(KeyFileError::Missing(_)) => continue,
                    Err(other) => panic!("the reader saw {other}"),
                }
            }
        })
    };
    let creators: Vec<_> = (0..CREATORS)
        .map(|_| {
            let (path, barrier) = (Arc::clone(&path), Arc::clone(&barrier));
            std::thread::spawn(move || {
                barrier.wait();
                create_moderator_key(&path, endpoint(), CONTEXT.to_vec())
                    .map(|m| m.configuration().key_id())
            })
        })
        .collect();
    let results: Vec<_> = creators.into_iter().map(|h| h.join().unwrap()).collect();
    done.store(true, Ordering::SeqCst);
    let seen = reader.join().unwrap();

    let winners: Vec<_> = results.iter().filter_map(|r| r.as_ref().ok()).collect();
    assert_eq!(winners.len(), 1, "{results:?}");
    for r in &results {
        assert!(
            matches!(r, Ok(_) | Err(KeyFileError::AlreadyExists(_))),
            "{r:?}"
        );
    }
    let published = load_moderator(&path, endpoint(), CONTEXT.to_vec())
        .unwrap()
        .configuration()
        .key_id();
    assert_eq!(&published, winners[0]);
    if let Some(seen) = seen {
        assert_eq!(seen, published);
    }
    assert_eq!(entries(&dir), vec![key]);
}

/// Documented behaviour, not a check of the answer: on a complete purchase `finish` does not
/// look at the answer it is given. An answer to another request, which a pending purchase
/// refuses, gets the stored credential back and leaves the record untouched.
#[test]
fn finish_on_a_complete_purchase_returns_the_stored_credential_whatever_the_answer() {
    let env = Env::new("finish-ignores-answer");
    env.confirm(91);
    env.confirm(92);
    let issuer = env.issuer();
    let client = env.client();
    let challenge = issuer.challenge(NOW).unwrap();
    let (signed_a, signed_b) = (env.signed(91), env.signed(92));
    let request_a = client
        .begin(&signed_a, issuer.configuration(), &challenge)
        .unwrap();
    let request_b = client
        .begin(&signed_b, issuer.configuration(), &challenge)
        .unwrap();
    let answer_a = issuer
        .handle(&caller(), &signed_a, &request_a, NOW)
        .unwrap();
    let answer_b = issuer
        .handle(&caller(), &signed_b, &request_b, NOW)
        .unwrap();

    // While pending, an answer to another request does not finish the purchase.
    assert!(matches!(
        client.finish(&[92; 16], &answer_a, &env.config),
        Err(ClientError::Guac(_))
    ));
    assert_eq!(
        client.record(&[92; 16]).unwrap().unwrap().stage,
        ClientStage::Pending
    );

    let first = client.finish(&[91; 16], &answer_a, &env.config).unwrap();
    let path = env
        .client_dir
        .join("records")
        .join(format!("{}.json", hex::encode([91u8; 16])));
    let on_disk = std::fs::read(&path).unwrap();
    // Complete: the same answer and an unrelated one both get the stored credential.
    for answer in [&answer_a, &answer_b] {
        let again = client.finish(&[91; 16], answer, &env.config).unwrap();
        assert_eq!(*again.to_storage_bytes(), *first.to_storage_bytes());
        assert_eq!(std::fs::read(&path).unwrap(), on_disk);
    }
    // Purchase 92 still finishes with its own answer.
    assert_eq!(
        client
            .finish(&[92; 16], &answer_b, &env.config)
            .unwrap()
            .balance(),
        CREDITS
    );
}
