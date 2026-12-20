//! Mock-confirmed payment → real guac Moderator: zero-balance issuance, then one top-up of the
//! invoiced credits → real guac client credential.
//!
//! Crashes are simulated: the provider returns at the crash point, the test drops it and opens
//! the store again, as a restarted process would. No process is killed. Everything is
//! written under `CARGO_TARGET_TMPDIR`, each test in a new directory, and nothing is deleted.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

use ed25519_zebra::SigningKey;
use guac::protocol::{CredentialNullifier, CredentialPresentation};
use guac::url::Url;
use guac::vole_mole::act::ISSUE_KEY_BYTES;
use guac::{Credential, EndorsementPolicy, Moderator, ModeratorConfig};
use paid_services_mole::client::{ClientError, ClientStage, CreditClient};
use paid_services_mole::mapping::{self, Expected, MappingError};
use paid_services_mole::payment::{MockPaymentSource, PaymentStatus};
use paid_services_mole::provider::{
    create_moderator_key, create_moderator_key_with, load_moderator, moderator_from_secret,
    presentation_digest, CallerContext, CrashPoint, CreditIssuer, Fault, IssueError, KeyFault,
    KeyFileError, ProviderSettings, RESULT_RETENTION_SECONDS,
};
use paid_services_mole::store::{SaveFault, StoreError};
use paid_services_types::codec::{self, Invoice, Network, Terms};

/// The start of a 30-second guac challenge window.
const NOW: u64 = 1_800_000_000;
const ISSUER_SEED: [u8; 32] = [7; 32];
const MODERATOR_SECRET: [u8; ISSUE_KEY_BYTES] = [3; ISSUE_KEY_BYTES];
const OTHER_MODERATOR_SECRET: [u8; ISSUE_KEY_BYTES] = [4; ISSUE_KEY_BYTES];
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

fn moderator_from(secret: &[u8; ISSUE_KEY_BYTES]) -> Moderator {
    moderator_from_secret(secret, &endpoint(), CONTEXT.to_vec()).unwrap()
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

fn invoice(purchase: u8, credits: u64, config: &ModeratorConfig) -> Invoice {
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
    config: ModeratorConfig,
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

    /// Step 1 on `client`: begin, issue, finish the zero-balance credential.
    fn issue_zero(&self, issuer: &Issuer, client: &CreditClient, purchase: u8) {
        let signed = self.signed(purchase);
        let request = client.begin(&signed, issuer.configuration()).unwrap();
        let response = issuer.issue(&caller(), &signed, &request, NOW).unwrap();
        client
            .finish_issuance(&[purchase; 16], &response, &self.config)
            .unwrap();
    }

    /// Steps 1 and 2 on `client`: the presentation for the purchase's top-up challenge made at
    /// `now`.
    fn presented(
        &self,
        issuer: &Issuer,
        client: &CreditClient,
        purchase: u8,
        now: u64,
    ) -> CredentialPresentation {
        self.issue_zero(issuer, client, purchase);
        let challenge = issuer
            .challenge(&caller(), &self.signed(purchase), now)
            .unwrap();
        client
            .present(&[purchase; 16], &challenge, &self.config)
            .unwrap()
    }

    /// A zero-balance credential outside the client store.
    fn loose_credential(&self, issuer: &Issuer, purchase: u8) -> Credential {
        let (request, pending) = self.config.request_credential().unwrap();
        let response = issuer
            .issue(&caller(), &self.signed(purchase), &request, NOW)
            .unwrap();
        pending.finalize(&response).unwrap()
    }

    /// A second, independent presentation for the same purchase's challenge.
    fn other_presentation(&self, issuer: &Issuer, purchase: u8) -> CredentialPresentation {
        let challenge = issuer
            .challenge(&caller(), &self.signed(purchase), NOW)
            .unwrap();
        self.loose_credential(issuer, purchase)
            .present(&challenge)
            .unwrap()
            .presentation()
            .clone()
    }
}

fn record_name(purchase: u8) -> String {
    hex::encode([purchase; 16])
}

fn nullifier_of(hex_nullifier: &str) -> CredentialNullifier {
    hex::decode(hex_nullifier).unwrap().try_into().unwrap()
}

#[test]
fn a_confirmed_purchase_tops_up_a_credential_with_the_invoiced_credits() {
    let env = Env::new("happy");
    env.confirm(1);
    let issuer = env.issuer();
    let client = env.client();
    let signed = env.signed(1);
    let request = client.begin(&signed, issuer.configuration()).unwrap();
    assert_eq!(
        client.record(&[1; 16]).unwrap().unwrap().stage,
        ClientStage::Issuing
    );
    let response = issuer.issue(&caller(), &signed, &request, NOW).unwrap();
    // Issuance records nothing on the provider.
    assert_eq!(issuer.record(&[1; 16]).unwrap(), None);
    client
        .finish_issuance(&[1; 16], &response, &env.config)
        .unwrap();
    assert_eq!(
        client.record(&[1; 16]).unwrap().unwrap().stage,
        ClientStage::Issued
    );
    let challenge = issuer.challenge(&caller(), &signed, NOW).unwrap();
    assert_eq!((challenge.spend(), challenge.max_top_up()), (0, CREDITS));
    let presentation = client.present(&[1; 16], &challenge, &env.config).unwrap();
    let update = issuer
        .top_up(&caller(), &signed, &presentation, NOW)
        .unwrap();
    let credential = client.finish(&[1; 16], &update, &env.config).unwrap();
    assert_eq!(credential.balance(), CREDITS);

    let record = issuer.record(&[1; 16]).unwrap().unwrap();
    assert_eq!(record.credits, CREDITS);
    assert_eq!(record.moderator_key_id, hex::encode(env.config.key_id()));
    assert_eq!(
        record.presentation_digest,
        hex::encode(presentation_digest(&presentation))
    );
    assert_eq!(record.update, hex::encode(update.to_bytes()));
    let claim = issuer
        .nullifier_record(&nullifier_of(&record.nullifier))
        .unwrap()
        .unwrap();
    assert_eq!(claim.purchase_id, record_name(1));
    assert_eq!(
        client.record(&[1; 16]).unwrap().unwrap().stage,
        ClientStage::Complete
    );
    let stored = client.credential(&[1; 16], &env.config).unwrap().unwrap();
    assert_eq!(stored.balance(), CREDITS);
    // finish on a complete purchase returns the stored credential.
    assert_eq!(
        client
            .finish(&[1; 16], &update, &env.config)
            .unwrap()
            .balance(),
        CREDITS
    );
    // No new zero-balance credential for a topped-up purchase.
    assert!(matches!(
        issuer.issue(&caller(), &signed, &request, NOW),
        Err(IssueError::AlreadyToppedUp)
    ));
}

#[test]
fn only_an_explicitly_confirmed_payment_of_the_invoiced_amount_authorises() {
    let env = Env::new("unpaid");
    let issuer = env.issuer();
    let client = env.client();
    let signed = env.signed(2);
    let request = client.begin(&signed, issuer.configuration()).unwrap();

    let refuse = |expect: &dyn Fn(&IssueError) -> bool| {
        let err = issuer.issue(&caller(), &signed, &request, NOW).unwrap_err();
        assert!(expect(&err), "{err}");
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
    let response = issuer.issue(&caller(), &signed, &request, NOW).unwrap();
    client
        .finish_issuance(&[2; 16], &response, &env.config)
        .unwrap();
    let challenge = issuer.challenge(&caller(), &signed, NOW).unwrap();
    let presentation = client.present(&[2; 16], &challenge, &env.config).unwrap();
    // The payment is checked again at the top-up while the purchase has no record.
    env.payments.mark_pending([2; 16]);
    assert!(matches!(
        issuer.top_up(&caller(), &signed, &presentation, NOW),
        Err(IssueError::NotPaid(PaymentStatus::Pending))
    ));
    assert_eq!(issuer.record(&[2; 16]).unwrap(), None, "nothing recorded");
    env.confirm(2);
    let update = issuer
        .top_up(&caller(), &signed, &presentation, NOW)
        .unwrap();
    assert_eq!(
        client
            .finish(&[2; 16], &update, &env.config)
            .unwrap()
            .balance(),
        CREDITS
    );
    // Once recorded, the record is the authorisation.
    env.payments.mark_pending([2; 16]);
    assert_eq!(
        issuer
            .top_up(&caller(), &signed, &presentation, NOW)
            .unwrap()
            .to_bytes(),
        update.to_bytes()
    );
}

#[test]
fn the_same_presentation_again_gets_the_same_stored_bytes_even_after_its_window() {
    let env = Env::new("repeat");
    env.confirm(4);
    let issuer = env.issuer();
    let client = env.client();
    let signed = env.signed(4);
    let presentation = env.presented(&issuer, &client, 4, NOW);
    let first = issuer
        .top_up(&caller(), &signed, &presentation, NOW)
        .unwrap();
    let record = issuer.record(&[4; 16]).unwrap().unwrap();
    // The first answer is lost; the client resends its stored presentation, an hour later.
    let (stored_invoice, resent) = client.pending_presentation(&[4; 16], &env.config).unwrap();
    assert_eq!(stored_invoice, signed);
    assert_eq!(resent, presentation);
    let second = issuer
        .top_up(&caller(), &signed, &resent, NOW + 3_600)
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
fn another_presentation_or_invoice_for_a_topped_up_purchase_is_refused() {
    let env = Env::new("other");
    env.confirm(5);
    let signed = env.signed(5);
    let issuer = env.issuer();
    let client = env.client();
    let presentation = env.presented(&issuer, &client, 5, NOW);
    issuer
        .top_up(&caller(), &signed, &presentation, NOW)
        .unwrap();
    let record = issuer.record(&[5; 16]).unwrap().unwrap();
    // A fresh zero-balance credential can no longer be issued for it, so make the other
    // presentation from one issued before the top-up.
    let env2 = Env::new("other-2");
    env2.confirm(5);
    let issuer2 = env2.issuer();
    let other = env2.other_presentation(&issuer2, 5);
    drop(issuer2);
    assert!(matches!(
        issuer.top_up(&caller(), &signed, &other, NOW),
        Err(IssueError::PresentationMismatch)
    ));
    assert_eq!(issuer.record(&[5; 16]).unwrap().unwrap(), record);

    // Another signed invoice for the same purchase id.
    let mut changed = invoice(5, CREDITS, &env.config);
    changed.offer_id = "credits-40-b".into();
    assert!(matches!(
        issuer.top_up(&caller(), &sign(&changed), &presentation, NOW),
        Err(IssueError::InvoiceMismatch)
    ));
}

#[test]
fn concurrent_different_presentations_top_up_exactly_one() {
    let env = Env::new("concurrent-different");
    env.confirm(6);
    let signed = env.signed(6);
    let issuer = env.issuer();
    let presentations: Vec<_> = (0..6).map(|_| env.other_presentation(&issuer, 6)).collect();
    let results: Vec<_> = std::thread::scope(|s| {
        let handles: Vec<_> = presentations
            .iter()
            .map(|p| s.spawn(|| issuer.top_up(&caller(), &signed, p, NOW)))
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let ok = results.iter().filter(|r| r.is_ok()).count();
    let mismatch = results
        .iter()
        .filter(|r| matches!(r, Err(IssueError::PresentationMismatch)))
        .count();
    assert_eq!((ok, mismatch), (1, presentations.len() - 1), "{results:?}");
    let record = issuer.record(&[6; 16]).unwrap().unwrap();
    let winner = results.iter().position(|r| r.is_ok()).unwrap();
    assert_eq!(
        record.presentation_digest,
        hex::encode(presentation_digest(&presentations[winner]))
    );
}

#[test]
fn concurrent_copies_of_one_presentation_all_get_the_same_bytes() {
    let env = Env::new("concurrent-same");
    env.confirm(7);
    let signed = env.signed(7);
    let issuer = env.issuer();
    let presentation = env.other_presentation(&issuer, 7);
    let results: Vec<_> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..4)
            .map(|_| {
                s.spawn(|| {
                    issuer
                        .top_up(&caller(), &signed, &presentation, NOW)
                        .unwrap()
                })
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    for r in &results {
        assert_eq!(r.to_bytes(), results[0].to_bytes());
    }
}

#[test]
fn crash_after_the_nullifier_claim_before_the_record() {
    let env = Env::new("crash-nullifier");
    env.confirm(8);
    let signed = env.signed(8);
    let client = env.client();
    let issuer = env.issuer();
    let presentation = env.presented(&issuer, &client, 8, NOW);
    let fault = Fault {
        crash: Some(CrashPoint::AfterNullifier),
        ..Fault::default()
    };
    assert!(matches!(
        issuer.top_up_with(&caller(), &signed, &presentation, NOW, fault),
        Err(IssueError::SimulatedCrash(CrashPoint::AfterNullifier))
    ));
    drop(issuer);

    // Restart. No record, no answer released; the claim names this purchase.
    let issuer = env.issuer();
    assert_eq!(issuer.record(&[8; 16]).unwrap(), None);
    let (_, resent) = client.pending_presentation(&[8; 16], &env.config).unwrap();
    let update = issuer
        .top_up(&caller(), &signed, &resent, NOW + 10)
        .unwrap();
    let record = issuer.record(&[8; 16]).unwrap().unwrap();
    assert_eq!(record.update, hex::encode(update.to_bytes()));
    assert_eq!(
        issuer
            .nullifier_record(&nullifier_of(&record.nullifier))
            .unwrap()
            .unwrap()
            .purchase_id,
        record_name(8)
    );
    assert_eq!(
        client
            .finish(&[8; 16], &update, &env.config)
            .unwrap()
            .balance(),
        CREDITS
    );
}

#[test]
fn crash_after_the_record_is_saved_loses_only_the_reply() {
    let env = Env::new("crash-record");
    env.confirm(9);
    let signed = env.signed(9);
    let client = env.client();
    let issuer = env.issuer();
    let presentation = env.presented(&issuer, &client, 9, NOW);
    let fault = Fault {
        crash: Some(CrashPoint::AfterRecord),
        ..Fault::default()
    };
    assert!(matches!(
        issuer.top_up_with(&caller(), &signed, &presentation, NOW, fault),
        Err(IssueError::SimulatedCrash(CrashPoint::AfterRecord))
    ));
    drop(issuer);

    let issuer = env.issuer();
    let record = issuer.record(&[9; 16]).unwrap().unwrap();
    let (_, resent) = client.pending_presentation(&[9; 16], &env.config).unwrap();
    // Past the challenge window: the stored answer does not need the presentation verified.
    let update = issuer
        .top_up(&caller(), &signed, &resent, NOW + 600)
        .unwrap();
    assert_eq!(hex::encode(update.to_bytes()), record.update);
    assert_eq!(issuer.record(&[9; 16]).unwrap().unwrap(), record);
    assert_eq!(
        client
            .finish(&[9; 16], &update, &env.config)
            .unwrap()
            .balance(),
        CREDITS
    );
}

/// Each save fault at the nullifier claim, then the next call on the same provider and after a
/// reopen.
#[test]
fn nullifier_save_faults_follow_the_commit_point() {
    let cases = [
        (SaveFault::BeforeRename, false, false),
        (SaveFault::RenameFails, false, true),
        (SaveFault::RenameFailsAfterReplacing, true, true),
        (SaveFault::AfterRename, true, false),
    ];
    for (i, (fault, claim_visible, unsettled)) in cases.into_iter().enumerate() {
        let env = Env::new(&format!("nullifier-fault-{i}"));
        let purchase = 10 + i as u8;
        env.confirm(purchase);
        let signed = env.signed(purchase);
        let client = env.client();
        let issuer = env.issuer();
        let presentation = env.presented(&issuer, &client, purchase, NOW);
        let err = issuer
            .top_up_with(
                &caller(),
                &signed,
                &presentation,
                NOW,
                Fault {
                    nullifier_save: Some(fault),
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
        assert_eq!(issuer.record(&[purchase; 16]).unwrap(), None, "{fault:?}");
        let claims = std::fs::read_dir(env.provider_dir.join("records"))
            .unwrap()
            .filter(|e| {
                let name = e.as_ref().unwrap().file_name();
                let name = name.to_string_lossy();
                name.starts_with("nullifier-") && name.ends_with(".json")
            })
            .count();
        assert_eq!(claims == 1, claim_visible, "{fault:?}");

        let issuer = if unsettled {
            // Nothing more is saved until the store is opened again.
            assert!(matches!(
                issuer.top_up(&caller(), &signed, &presentation, NOW),
                Err(IssueError::Store(StoreError::Unsettled))
            ));
            drop(issuer);
            env.issuer()
        } else {
            issuer
        };
        let update = issuer
            .top_up(&caller(), &signed, &presentation, NOW + 1)
            .unwrap();
        assert_eq!(
            client
                .finish(&[purchase; 16], &update, &env.config)
                .unwrap()
                .balance(),
            CREDITS,
            "{fault:?}"
        );
    }
}

/// Each save fault at the purchase record: no answer is released until the record is
/// durable. A record that landed is answered from (even by a provider whose store refuses
/// saves until reopened), never made again.
#[test]
fn record_save_faults_release_nothing_until_the_answer_is_durable() {
    let cases = [
        (SaveFault::BeforeRename, false, false),
        (SaveFault::RenameFails, false, true),
        (SaveFault::RenameFailsAfterReplacing, true, true),
        (SaveFault::AfterRename, true, false),
    ];
    for (i, (fault, record_visible, unsettled)) in cases.into_iter().enumerate() {
        let env = Env::new(&format!("record-fault-{i}"));
        let purchase = 20 + i as u8;
        env.confirm(purchase);
        let signed = env.signed(purchase);
        let client = env.client();
        let issuer = env.issuer();
        let presentation = env.presented(&issuer, &client, purchase, NOW);
        let err = issuer
            .top_up_with(
                &caller(),
                &signed,
                &presentation,
                NOW,
                Fault {
                    record_save: Some(fault),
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

        let issuer = match (unsettled, record_visible) {
            (true, false) => {
                // The top-up needs a save, which waits for a reopen.
                assert!(matches!(
                    issuer.top_up(&caller(), &signed, &presentation, NOW + 1),
                    Err(IssueError::Store(StoreError::Unsettled))
                ));
                drop(issuer);
                env.issuer()
            }
            (true, true) => {
                // The landed record is answered from without a save.
                let update = issuer
                    .top_up(&caller(), &signed, &presentation, NOW + 1)
                    .unwrap();
                assert_eq!(
                    hex::encode(update.to_bytes()),
                    record.as_ref().unwrap().update,
                    "{fault:?}"
                );
                drop(issuer);
                env.issuer()
            }
            _ => issuer,
        };
        let update = issuer
            .top_up(&caller(), &signed, &presentation, NOW + 1)
            .unwrap();
        if let Some(stored) = &record {
            assert_eq!(hex::encode(update.to_bytes()), stored.update, "{fault:?}");
        }
        assert_eq!(
            client
                .finish(&[purchase; 16], &update, &env.config)
                .unwrap()
                .balance(),
            CREDITS,
            "{fault:?}"
        );
    }
}

#[test]
fn a_restarted_client_resumes_the_same_request_and_presentation() {
    let env = Env::new("client-restart");
    env.confirm(30);
    let issuer = env.issuer();
    let signed = env.signed(30);

    // Crash before sending the request.
    let client = env.client();
    let request = client.begin(&signed, issuer.configuration()).unwrap();
    drop(client);
    let client = env.client();
    let (stored_invoice, resent) = client.pending_issuance(&[30; 16]).unwrap();
    assert_eq!(stored_invoice, signed);
    assert_eq!(resent.to_bytes(), request.to_bytes());
    assert!(matches!(
        client.begin(&signed, issuer.configuration()),
        Err(ClientError::AlreadyStarted)
    ));
    let response = issuer.issue(&caller(), &signed, &resent, NOW).unwrap();
    client
        .finish_issuance(&[30; 16], &response, &env.config)
        .unwrap();
    // A second finish_issuance does not look at its answer.
    client
        .finish_issuance(&[30; 16], &response, &env.config)
        .unwrap();

    // Crash after sending the presentation; the provider restarts too.
    let challenge = issuer.challenge(&caller(), &signed, NOW).unwrap();
    let presentation = client.present(&[30; 16], &challenge, &env.config).unwrap();
    let lost = issuer
        .top_up(&caller(), &signed, &presentation, NOW)
        .unwrap();
    drop(client);
    drop(issuer);
    let client = env.client();
    let issuer = env.issuer();
    let (_, resent) = client.pending_presentation(&[30; 16], &env.config).unwrap();
    assert_eq!(resent, presentation);
    let update = issuer
        .top_up(&caller(), &signed, &resent, NOW + 60)
        .unwrap();
    assert_eq!(lost.to_bytes(), update.to_bytes());
    assert_eq!(
        client
            .finish(&[30; 16], &update, &env.config)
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

    // begin: nothing saved, so no request leaves and none is stored.
    assert!(matches!(
        client.begin_with(
            &signed,
            issuer.configuration(),
            Some(SaveFault::BeforeRename)
        ),
        Err(ClientError::Store(StoreError::NotSaved { .. }))
    ));
    assert_eq!(client.record(&[32; 16]).unwrap(), None);
    let request = client.begin(&signed, issuer.configuration()).unwrap();
    let response = issuer.issue(&caller(), &signed, &request, NOW).unwrap();

    // finish_issuance: not stored, the purchase stays issuing, and a retry finishes it.
    assert!(matches!(
        client.finish_issuance_with(
            &[32; 16],
            &response,
            &env.config,
            Some(SaveFault::BeforeRename)
        ),
        Err(ClientError::Store(StoreError::NotSaved { .. }))
    ));
    assert_eq!(
        client.record(&[32; 16]).unwrap().unwrap().stage,
        ClientStage::Issuing
    );
    client
        .finish_issuance(&[32; 16], &response, &env.config)
        .unwrap();

    // present: nothing saved, so the presentation does not leave; the purchase stays issued.
    let challenge = issuer.challenge(&caller(), &signed, NOW).unwrap();
    assert!(matches!(
        client.present_with(
            &[32; 16],
            &challenge,
            &env.config,
            Some(SaveFault::BeforeRename)
        ),
        Err(ClientError::Store(StoreError::NotSaved { .. }))
    ));
    assert_eq!(
        client.record(&[32; 16]).unwrap().unwrap().stage,
        ClientStage::Issued
    );
    let presentation = client.present(&[32; 16], &challenge, &env.config).unwrap();

    // restart: nothing saved, so no new request leaves; the purchase stays presenting with no
    // retired attempt.
    assert!(matches!(
        client.restart_with(&[32; 16], &env.config, Some(SaveFault::BeforeRename)),
        Err(ClientError::Store(StoreError::NotSaved { .. }))
    ));
    let record = client.record(&[32; 16]).unwrap().unwrap();
    assert_eq!(
        (record.stage, record.retired.len()),
        (ClientStage::Presenting, 0)
    );
    let update = issuer
        .top_up(&caller(), &signed, &presentation, NOW)
        .unwrap();

    // finish: not stored, the purchase stays presenting, and a retry completes it.
    assert!(matches!(
        client.finish_with(
            &[32; 16],
            &update,
            &env.config,
            Some(SaveFault::BeforeRename)
        ),
        Err(ClientError::Store(StoreError::NotSaved { .. }))
    ));
    assert_eq!(
        client.record(&[32; 16]).unwrap().unwrap().stage,
        ClientStage::Presenting
    );
    assert_eq!(
        client
            .finish(&[32; 16], &update, &env.config)
            .unwrap()
            .balance(),
        CREDITS
    );
}

#[test]
fn presentations_for_another_purchase_amount_or_a_tampered_one_never_top_up() {
    let env = Env::new("bad-presentations");
    env.confirm(40);
    env.confirm(42);
    let issuer = env.issuer();
    let signed = env.signed(40);

    // Presented against another purchase's challenge (another binding).
    let for_42 = env.other_presentation(&issuer, 42);
    assert!(matches!(
        issuer.top_up(&caller(), &signed, &for_42, NOW),
        Err(IssueError::Moderator(_))
    ));
    // Presented against a challenge for other credits under this purchase's own binding, so
    // only the amount differs.
    let offer = mapping::check_invoice(&signed, &client_expected(), &env.config).unwrap();
    let same_binding = moderator_from(&MODERATOR_SECRET)
        .challenge(0, CREDITS + 1, &mapping::top_up_binding(&offer), NOW)
        .unwrap();
    let for_more = env
        .loose_credential(&issuer, 40)
        .present(&same_binding)
        .unwrap()
        .presentation()
        .clone();
    assert!(matches!(
        issuer.top_up(&caller(), &signed, &for_more, NOW),
        Err(IssueError::Moderator(_))
    ));
    // Presented against the challenge of another invoice for this purchase id (other credits).
    let mut more = invoice(40, CREDITS + 1, &env.config);
    more.offer_id = "credits-41".into();
    let more_challenge = issuer.challenge(&caller(), &sign(&more), NOW).unwrap();
    assert_eq!(more_challenge.max_top_up(), CREDITS + 1);
    let for_other_invoice = env
        .loose_credential(&issuer, 40)
        .present(&more_challenge)
        .unwrap()
        .presentation()
        .clone();
    assert!(matches!(
        issuer.top_up(&caller(), &signed, &for_other_invoice, NOW),
        Err(IssueError::Moderator(_))
    ));
    // A tampered presentation.
    let good = env.other_presentation(&issuer, 40);
    let mut bytes = good.to_bytes();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    if let Ok(tampered) = CredentialPresentation::from_bytes(&bytes) {
        assert!(matches!(
            issuer.top_up(&caller(), &signed, &tampered, NOW),
            Err(IssueError::Moderator(_))
        ));
    }
    assert_eq!(issuer.record(&[40; 16]).unwrap(), None);
    assert_eq!(
        std::fs::read_dir(env.provider_dir.join("records"))
            .unwrap()
            .count(),
        0,
        "refused presentations leave no claim"
    );

    issuer.top_up(&caller(), &signed, &good, NOW).unwrap();
    assert!(issuer.record(&[40; 16]).unwrap().is_some());
}

#[test]
fn the_client_refuses_a_challenge_for_other_amounts() {
    let env = Env::new("client-challenge");
    env.confirm(43);
    let issuer = env.issuer();
    let client = env.client();
    env.issue_zero(&issuer, &client, 43);
    let mut more = invoice(43, CREDITS + 1, &env.config);
    more.offer_id = "credits-41".into();
    let wrong = issuer.challenge(&caller(), &sign(&more), NOW).unwrap();
    assert!(matches!(
        client.present(&[43; 16], &wrong, &env.config),
        Err(ClientError::WrongChallenge { max_top_up, credits, .. })
            if max_top_up == CREDITS + 1 && credits == CREDITS
    ));
    let spend = moderator_from(&MODERATOR_SECRET)
        .challenge(1, CREDITS, b"anything", NOW)
        .unwrap();
    assert!(matches!(
        client.present(&[43; 16], &spend, &env.config),
        Err(ClientError::WrongChallenge { spend: 1, .. })
    ));
    assert_eq!(
        client.record(&[43; 16]).unwrap().unwrap().stage,
        ClientStage::Issued
    );
}

/// One zero-balance credential, presented once per purchase: the nullifier is the same, so
/// only the first purchase is topped up.
#[test]
fn one_credential_cannot_be_topped_up_for_two_purchases() {
    let env = Env::new("nullifier-reuse");
    env.confirm(44);
    env.confirm(45);
    let issuer = env.issuer();
    let credential = env.loose_credential(&issuer, 44);
    let copy = Credential::from_storage_bytes(&credential.to_storage_bytes(), &env.config).unwrap();
    let challenge_44 = issuer.challenge(&caller(), &env.signed(44), NOW).unwrap();
    let challenge_45 = issuer.challenge(&caller(), &env.signed(45), NOW).unwrap();
    let p44 = credential
        .present(&challenge_44)
        .unwrap()
        .presentation()
        .clone();
    let p45 = copy.present(&challenge_45).unwrap().presentation().clone();

    issuer
        .top_up(&caller(), &env.signed(44), &p44, NOW)
        .unwrap();
    assert!(matches!(
        issuer.top_up(&caller(), &env.signed(45), &p45, NOW),
        Err(IssueError::NullifierUsed)
    ));
    assert_eq!(issuer.record(&[45; 16]).unwrap(), None);
}

/// A presentation that reaches the provider after its challenge window is refused with nothing
/// recorded; the client starts the purchase again and completes it.
#[test]
fn a_late_presentation_is_refused_and_a_restarted_purchase_completes() {
    let env = Env::new("late");
    env.confirm(46);
    let issuer = env.issuer();
    let client = env.client();
    let signed = env.signed(46);
    // Challenge in the last second of a window, presented 31 s later.
    let presentation = env.presented(&issuer, &client, 46, NOW + 29);
    assert!(matches!(
        issuer.top_up(&caller(), &signed, &presentation, NOW + 60),
        Err(IssueError::Moderator(_))
    ));
    assert_eq!(issuer.record(&[46; 16]).unwrap(), None);
    assert_eq!(
        std::fs::read_dir(env.provider_dir.join("records"))
            .unwrap()
            .count(),
        0
    );

    let request = client.restart(&[46; 16], &env.config).unwrap();
    let record = client.record(&[46; 16]).unwrap().unwrap();
    assert_eq!(
        (record.stage, record.retired.len()),
        (ClientStage::Issuing, 1)
    );
    let response = issuer
        .issue(&caller(), &signed, &request, NOW + 60)
        .unwrap();
    client
        .finish_issuance(&[46; 16], &response, &env.config)
        .unwrap();
    let challenge = issuer.challenge(&caller(), &signed, NOW + 60).unwrap();
    let presentation = client.present(&[46; 16], &challenge, &env.config).unwrap();
    let update = issuer
        .top_up(&caller(), &signed, &presentation, NOW + 61)
        .unwrap();
    assert_eq!(
        client
            .finish(&[46; 16], &update, &env.config)
            .unwrap()
            .balance(),
        CREDITS
    );
    assert!(client
        .record(&[46; 16])
        .unwrap()
        .unwrap()
        .retired
        .is_empty());
}

/// The client restarted although the provider had taken its presentation (the answer was
/// lost): the new attempt is refused, the retired presentation still gets the stored answer,
/// and finish completes the purchase from it.
#[test]
fn a_retired_presentation_still_completes_the_purchase() {
    let env = Env::new("retired");
    env.confirm(47);
    let issuer = env.issuer();
    let client = env.client();
    let signed = env.signed(47);
    let presentation = env.presented(&issuer, &client, 47, NOW);
    issuer
        .top_up(&caller(), &signed, &presentation, NOW)
        .unwrap();

    let request = client.restart(&[47; 16], &env.config).unwrap();
    assert!(matches!(
        issuer.issue(&caller(), &signed, &request, NOW),
        Err(IssueError::AlreadyToppedUp)
    ));
    let retired = client
        .retired_presentations(&[47; 16], &env.config)
        .unwrap();
    assert_eq!(retired, vec![presentation]);
    let update = issuer
        .top_up(&caller(), &signed, &retired[0], NOW + 600)
        .unwrap();
    assert_eq!(
        client
            .finish(&[47; 16], &update, &env.config)
            .unwrap()
            .balance(),
        CREDITS
    );
    assert_eq!(
        client.record(&[47; 16]).unwrap().unwrap().stage,
        ClientStage::Complete
    );
}

#[test]
fn invoices_that_name_another_moderator_issuer_client_or_terms_are_refused() {
    let env = Env::new("mapping");
    env.confirm(41);
    let issuer = env.issuer();
    let client = env.client();
    let (request, _) = env.config.request_credential().unwrap();
    let other_config = moderator_from(&OTHER_MODERATOR_SECRET)
        .configuration()
        .clone();
    let other_context =
        moderator_from_secret(&MODERATOR_SECRET, &endpoint(), b"another context".to_vec())
            .unwrap()
            .configuration()
            .clone();

    let both = |inv: Vec<u8>, expect: &dyn Fn(&MappingError) -> bool| {
        match issuer.issue(&caller(), &inv, &request, NOW) {
            Err(IssueError::Invoice(e)) => assert!(expect(&e), "provider: {e}"),
            other => panic!("provider: {other:?}"),
        }
        match issuer.challenge(&caller(), &inv, NOW) {
            Err(IssueError::Invoice(e)) => assert!(expect(&e), "challenge: {e}"),
            other => panic!("challenge: {:?}", other.map(|_| ())),
        }
        match client.begin(&inv, &env.config) {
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
        client.begin(&sign(&someone_else), &env.config),
        Err(ClientError::Invoice(MappingError::Field {
            field: "client_node_id"
        }))
    ));
    assert_eq!(issuer.record(&[41; 16]).unwrap(), None);
    assert_eq!(client.record(&[41; 16]).unwrap(), None);
}

/// Moderators this prototype does not run are refused on both sides.
#[test]
fn a_moderator_with_a_non_zero_balance_is_refused() {
    let env = Env::new("non-zero");
    let paying = Moderator::from_secret(
        &MODERATOR_SECRET,
        endpoint().as_str(),
        CONTEXT.to_vec(),
        CREDITS,
        EndorsementPolicy::NotRequired,
        RESULT_RETENTION_SECONDS,
    )
    .unwrap();
    let config = paying.configuration().clone();
    assert!(matches!(
        CreditIssuer::open(
            &env.provider_dir,
            paying,
            settings(),
            Arc::clone(&env.payments)
        ),
        Err(IssueError::Configuration(_))
    ));
    assert!(matches!(
        env.client()
            .begin(&sign(&invoice(48, CREDITS, &config)), &config),
        Err(ClientError::Configuration(_))
    ));
}

#[test]
fn a_changed_or_missing_moderator_key_is_an_explicit_error() {
    let env = Env::new("key-change");
    env.confirm(50);
    let issuer = env.issuer();
    let client = env.client();
    let signed = env.signed(50);
    let presentation = env.presented(&issuer, &client, 50, NOW);
    let update = issuer
        .top_up(&caller(), &signed, &presentation, NOW)
        .unwrap();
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
        client.finish(&[50; 16], &update, &other_config),
        Err(ClientError::ModeratorKeyChanged { .. })
    ));
    assert_eq!(
        client
            .finish(&[50; 16], &update, &env.config)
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
    assert_eq!(made.configuration().initial_balance(), 0);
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
    std::fs::write(&short, [1u8; ISSUE_KEY_BYTES - 1]).unwrap();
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
    env.confirm(1);
    let presentation = env.other_presentation(&again, 1);
    std::fs::rename(
        env.provider_dir.join("records"),
        env.provider_dir.join("records.moved"),
    )
    .unwrap();
    assert!(matches!(
        again.record(&[1; 16]),
        Err(IssueError::Store(StoreError::Missing(_)))
    ));
    assert!(matches!(
        again.top_up(&caller(), &env.signed(1), &presentation, NOW),
        Err(IssueError::Store(StoreError::Missing(_)))
    ));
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
    let presentation = env.presented(&issuer, &client, 60, NOW);
    let update = issuer
        .top_up(&caller(), &signed, &presentation, NOW)
        .unwrap();

    // A provider record that names another Moderator key.
    let name = record_name(60);
    let provider_record = env
        .provider_dir
        .join("records")
        .join(format!("{name}.json"));
    let text = std::fs::read_to_string(&provider_record).unwrap();
    let key = hex::encode(env.config.key_id());
    std::fs::write(&provider_record, text.replace(&key, &"ab".repeat(32))).unwrap();
    assert!(matches!(
        issuer.top_up(&caller(), &signed, &presentation, NOW),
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
        client.finish(&[60; 16], &update, &env.config),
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
    let stranger = CallerContext::from_authenticated_transport([0xee; 32]);
    let request = client.begin(&signed, issuer.configuration()).unwrap();
    assert!(matches!(
        issuer.issue(&stranger, &signed, &request, NOW),
        Err(IssueError::CallerMismatch)
    ));
    assert!(matches!(
        issuer.challenge(&stranger, &signed, NOW),
        Err(IssueError::CallerMismatch)
    ));
    let response = issuer.issue(&caller(), &signed, &request, NOW).unwrap();
    client
        .finish_issuance(&[70; 16], &response, &env.config)
        .unwrap();
    let challenge = issuer.challenge(&caller(), &signed, NOW).unwrap();
    let presentation = client.present(&[70; 16], &challenge, &env.config).unwrap();

    // A paid purchase, a valid presentation, the wrong caller: refused, nothing recorded.
    assert!(matches!(
        issuer.top_up(&stranger, &signed, &presentation, NOW),
        Err(IssueError::CallerMismatch)
    ));
    assert_eq!(issuer.record(&[70; 16]).unwrap(), None);

    // The named client gets it; the stranger still gets nothing, not even the stored answer.
    let update = issuer
        .top_up(&caller(), &signed, &presentation, NOW)
        .unwrap();
    let record = issuer.record(&[70; 16]).unwrap().unwrap();
    assert!(matches!(
        issuer.top_up(&stranger, &signed, &presentation, NOW),
        Err(IssueError::CallerMismatch)
    ));
    assert_eq!(issuer.record(&[70; 16]).unwrap().unwrap(), record);
    assert_eq!(
        client
            .finish(&[70; 16], &update, &env.config)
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
    let name = record_name(80);

    // A stale temporary file with wide bits does not pass them on.
    let stale = env
        .client_dir
        .join("records")
        .join(format!("{name}.json.tmp"));
    std::fs::write(&stale, b"stale").unwrap();
    chmod(&stale, 0o644);
    let presentation = env.presented(&issuer, &client, 80, NOW);
    let update = issuer
        .top_up(&caller(), &signed, &presentation, NOW)
        .unwrap();
    assert_eq!(
        client
            .finish(&[80; 16], &update, &env.config)
            .unwrap()
            .balance(),
        CREDITS
    );
    // A save stopped before its rename leaves a private temporary file.
    assert!(client
        .begin_with(
            &env.signed(81),
            issuer.configuration(),
            Some(SaveFault::BeforeRename)
        )
        .is_err());
    let left = env
        .client_dir
        .join("records")
        .join(format!("{}.json.tmp", record_name(81)));

    let claim = issuer.record(&[80; 16]).unwrap().unwrap().nullifier;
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
    assert_eq!(
        mode(
            &env.provider_dir
                .join("records")
                .join(format!("nullifier-{claim}.json"))
        ),
        0o600
    );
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
    let presentation = env.presented(&issuer, &client, 90, NOW);
    let update = issuer
        .top_up(&caller(), &signed, &presentation, NOW)
        .unwrap();

    // The rename lands and the directory sync fails: complete on disk, not known durable.
    assert!(is_not_durable(&client.finish_with(
        &[90; 16],
        &update,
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
        &update,
        &env.config
    )));
    assert!(is_not_durable(&client.credential(&[90; 16], &env.config)));
    // Nor after a restart.
    drop(client);
    let client = env.client();
    assert!(is_not_durable(&client.credential(&[90; 16], &env.config)));
    assert!(is_not_durable(&client.finish(
        &[90; 16],
        &update,
        &env.config
    )));

    // Once the sync succeeds, both hand out the stored credential, and the record is as it was.
    chmod(&records, 0o700);
    let from_finish = client.finish(&[90; 16], &update, &env.config).unwrap();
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
/// look at the answer it is given. An answer to another presentation, which a presenting
/// purchase refuses, gets the stored credential back and leaves the record untouched.
#[test]
fn finish_on_a_complete_purchase_returns_the_stored_credential_whatever_the_answer() {
    let env = Env::new("finish-ignores-answer");
    env.confirm(91);
    env.confirm(92);
    let issuer = env.issuer();
    let client = env.client();
    let p91 = env.presented(&issuer, &client, 91, NOW);
    let p92 = env.presented(&issuer, &client, 92, NOW);
    let answer_91 = issuer
        .top_up(&caller(), &env.signed(91), &p91, NOW)
        .unwrap();
    let answer_92 = issuer
        .top_up(&caller(), &env.signed(92), &p92, NOW)
        .unwrap();

    // While presenting, an answer to another presentation does not finish the purchase.
    assert!(matches!(
        client.finish(&[92; 16], &answer_91, &env.config),
        Err(ClientError::Guac(_))
    ));
    assert_eq!(
        client.record(&[92; 16]).unwrap().unwrap().stage,
        ClientStage::Presenting
    );

    let first = client.finish(&[91; 16], &answer_91, &env.config).unwrap();
    let path = env
        .client_dir
        .join("records")
        .join(format!("{}.json", record_name(91)));
    let on_disk = std::fs::read(&path).unwrap();
    // Complete: the same answer and an unrelated one both get the stored credential.
    for answer in [&answer_91, &answer_92] {
        let again = client.finish(&[91; 16], answer, &env.config).unwrap();
        assert_eq!(*again.to_storage_bytes(), *first.to_storage_bytes());
        assert_eq!(std::fs::read(&path).unwrap(), on_disk);
    }
    // Purchase 92 still finishes with its own answer.
    assert_eq!(
        client
            .finish(&[92; 16], &answer_92, &env.config)
            .unwrap()
            .balance(),
        CREDITS
    );
}

/// Old stores are refused, not read: version 1 records came from the older guac.
#[test]
fn a_version_1_store_is_refused() {
    let env = Env::new("v1-store");
    for (dir, role) in [(&env.provider_dir, "provider"), (&env.client_dir, "client")] {
        let marker = dir.join("store.json");
        let text = std::fs::read_to_string(&marker).unwrap();
        let edited = text.replace("\"format\": 2", "\"format\": 1");
        assert_ne!(edited, text, "{role}");
        std::fs::write(&marker, edited).unwrap();
    }
    assert!(matches!(
        CreditIssuer::open(
            &env.provider_dir,
            moderator_from(&MODERATOR_SECRET),
            settings(),
            Arc::clone(&env.payments)
        ),
        Err(IssueError::Record { .. })
    ));
    assert!(matches!(
        CreditClient::open(&env.client_dir, client_expected()),
        Err(ClientError::Record { .. })
    ));
}

/// Documented behaviour: the provider cannot see a presented balance. A credential topped up
/// for one purchase, presented for a second paid purchase, holds both amounts; each purchase
/// added its invoiced credits once.
#[test]
fn a_topped_up_credential_presented_for_a_second_purchase_holds_both_amounts() {
    let env = Env::new("second-purchase");
    env.confirm(93);
    env.confirm(94);
    let issuer = env.issuer();
    let client = env.client();
    let p93 = env.presented(&issuer, &client, 93, NOW);
    let update = issuer
        .top_up(&caller(), &env.signed(93), &p93, NOW)
        .unwrap();
    let credential = client.finish(&[93; 16], &update, &env.config).unwrap();
    assert_eq!(credential.balance(), CREDITS);

    let challenge = issuer.challenge(&caller(), &env.signed(94), NOW).unwrap();
    let pending = credential.present(&challenge).unwrap();
    let presentation = pending.presentation().clone();
    let update = issuer
        .top_up(&caller(), &env.signed(94), &presentation, NOW)
        .unwrap();
    match pending.finalize(&update).unwrap() {
        guac::CredentialOutcome::Replaced(c) => assert_eq!(c.balance(), 2 * CREDITS),
        guac::CredentialOutcome::Consumed => panic!("consumed"),
    }
    // Purchase 93 is not topped up again by it.
    assert!(matches!(
        issuer.top_up(&caller(), &env.signed(93), &presentation, NOW),
        Err(IssueError::PresentationMismatch)
    ));
}

/// guac accepts a presentation in its challenge's window and the next one: a challenge made in
/// the last second of a window verifies 2 s later (next window) and one made at a window's
/// start verifies 59 s later (still the next window).
#[test]
fn a_presentation_is_accepted_in_the_window_after_its_challenge() {
    let env = Env::new("next-window");
    env.confirm(95);
    env.confirm(96);
    let issuer = env.issuer();
    let client = env.client();
    let p95 = env.presented(&issuer, &client, 95, NOW + 29);
    let update = issuer
        .top_up(&caller(), &env.signed(95), &p95, NOW + 31)
        .unwrap();
    assert_eq!(
        client
            .finish(&[95; 16], &update, &env.config)
            .unwrap()
            .balance(),
        CREDITS
    );
    let p96 = env.presented(&issuer, &client, 96, NOW);
    let update = issuer
        .top_up(&caller(), &env.signed(96), &p96, NOW + 59)
        .unwrap();
    assert_eq!(
        client
            .finish(&[96; 16], &update, &env.config)
            .unwrap()
            .balance(),
        CREDITS
    );
}
