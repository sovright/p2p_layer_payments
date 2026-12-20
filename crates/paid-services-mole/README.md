# paid-services-mole (experimental prototype)

> **MOCK PAYMENT + REAL PQ CREDITS. CONTROLLED LOCAL EXPERIMENT ONLY.**
> - A purchase that a *mock* payment source confirms authorises one top-up, by the invoiced
>   credits, of a credential by a real guac post-quantum (VOLE-ACT) Moderator, and the real
>   guac client finishes the credential.
> - Nothing observes a chain, opens a wallet or moves ZEC.
> - The provider trusts the caller's stated NodeId. Nothing authenticates it.

This crate is its own Cargo workspace, outside the root workspace, **for now**. That placement
is not a settled decision (see "Dependencies").

## What is real and what is not

| Part | Here |
|---|---|
| Invoice and its issuer signature | real `paid-services-types` code (prototype format) |
| Payment confirmation | **mock**: `MockPaymentSource` reports what it was told |
| VOLE-ACT issuance, presentation and top-up | real guac `Moderator` (`prepare_issuance`, `challenge`, `verify`, `refund`) and client types (`PendingIssuance`, `Credential`, `PendingPresentation`) |
| Caller identity | **stated by the caller** (`CallerContext`), not authenticated |
| Transport, P2P | none: the caller passes bytes between the two sides |
| Anchor endorsements | none: the Moderator runs under `EndorsementPolicy::NotRequired` |
| Spending the credits | not touched |

Out of scope:
- real payment observer, wallet, ZEC transfer;
- Anchor, catalogue;
- Zakura P2P, transport authentication, production service;
- encryption or key management for stored secrets.

## Flow

Upstream guac issues every credential with the Moderator's fixed `initial_balance`. This crate
runs its Moderator with `initial_balance` 0 and moves the invoiced credits in with one
zero-spend top-up, so one Moderator serves invoices of any size.

1. **Invoice.** The provider publishes its Moderator configuration. The issuer signs an invoice:
   - service kind `mole.pq.credits/2`;
   - terms `Quota { units: credits }`;
   - `service_params` = version byte ‖ Moderator `key_id` ‖ SHA-256(endpoint, context);
   - `client_node_id` = the buyer.
2. **Zero-balance credential.** The client checks the invoice against the configuration and its own NodeId, builds an issuance request and **saves it with guac's pending issuance state** before handing it out (`CreditClient::begin`). The provider (`CreditIssuer::issue`) refuses a caller the invoice does not name, refuses a purchase already topped up (`AlreadyToppedUp`), checks the payment and answers. It records nothing: a zero-balance credential is worth nothing. The client finishes it, checks that its balance is 0 and stores it (`finish_issuance`).
3. **Challenge.** `CreditIssuer::challenge` returns a guac challenge for spend 0 and top-up = the invoiced credits, bound to `domain ‖ invoice digest` (`mapping::top_up_binding`). guac accepts the presentation in the challenge's 30-second window and the next one, so the client has between 30 and 60 seconds.
4. **Top-up.** The client checks the challenge (spend 0, top-up = its credits), presents the zero-balance credential and **saves the pending presentation** before handing the presentation out (`CreditClient::present`). The provider (`CreditIssuer::top_up`):
   - refuses a caller the invoice does not name;
   - checks the payment (while the purchase has no record);
   - verifies the presentation against this purchase's spend, top-up and binding, before saving anything;
   - claims the presentation's nullifier for this purchase (`nullifier-<hex>` record);
   - computes the top-up (`Moderator::refund`), saves the purchase record with the answer, and only then releases it.
5. **Credential.** The client finishes the topped-up credential, checks that its balance equals the invoiced credits and stores it (`CreditClient::finish`). On a purchase already complete, `finish` does not look at the answer it is given: it returns the stored credential (after syncing its record) and changes nothing, whatever answer is passed.

**A late presentation.** If the presentation reaches the provider after its challenge window, guac refuses it and nothing is recorded. The client calls `CreditClient::restart`, which starts a new issuance for the purchase. The refused presentation is kept as a retired attempt: if the provider did take it after all (the answer was lost), `retired_presentations` gives it back to resend, and `finish` completes the purchase from its stored answer.

## Authorisation boundary: the caller context

- **The rule.** The invoice names its buyer (`client_node_id`), as in the sidecar prototype. `CreditIssuer::issue`, `challenge` and `top_up` take the caller's NodeId as a `CallerContext` and refuse an invoice for another NodeId (`CallerMismatch`). This happens before any record is read or written, and it also holds for a purchase already topped up: another caller never receives the stored answer.
- **Where the NodeId comes from.** `CallerContext::from_authenticated_transport(node_id)` is the caller's statement that its transport authenticated this NodeId. In Zakura that would be the TLS-authenticated P2P session; in the sidecar prototype, the mock node's configured NodeId stands in for it.
- **What it is not.** This crate proves nothing about that NodeId. It is **not P2P authentication**, adds no cryptography and models no transport.
- **Consequence.** Without a transport that really authenticates the peer, anyone who can reach the provider can claim the buyer's NodeId and take the purchase's top-up first. Using the crate without a trusted caller context is therefore **only a controlled local experiment**.

## Secret client state

- **What is secret.** Client records hold guac's pending issuance state, the zero-balance credential, pending presentations (current and retired) and the finished credential. They are written as hex inside JSON. **Hex is an encoding, not encryption**: anyone who can read the file has the secret.
- **What is enforced (Unix only).** Other local users are kept out by permissions:
  - directories are created 0700 and files 0600, whatever the umask;
  - each temporary file is set to 0600 before it is written, so a stale one cannot pass wider bits on through the rename;
  - opening a store refuses a root, records directory or lock file that group or other users can access, and every record read refuses such a file (`StoreError::Permissions`);
  - `load_moderator` refuses a key file that group or other users can access.
- **Not covered:**
  - the owner and ACLs are not checked;
  - root and backups can read everything;
  - copies made in memory during serialisation are not zeroised;
  - on other platforms none of this is enforced.

## The provider records

Issuance and challenges record nothing. A top-up writes two kinds of JSON file:
- **nullifier claim** `nullifier-<hex>`: the presentation's nullifier and the purchase it was claimed for. Written first, after the presentation verified.
- **purchase record** `<purchase id>`: invoice digest, credits, Moderator key id, presentation digest, nullifier and the answer (`CredentialUpdate`). Written in one save; the answer is released only once it is durable.

| On a later top-up call (same caller) | Result |
|---|---|
| same presentation, purchase recorded | the stored answer, byte for byte, even after the challenge window |
| another presentation, purchase recorded | `PresentationMismatch`; the record is unchanged |
| another signed invoice for the purchase | `InvoiceMismatch` |
| a presentation whose nullifier another purchase claimed | `NullifierUsed`; nothing recorded |
| same presentation, claim saved but no purchase record (crash) | verified and answered again, then recorded |
| record or store made under another Moderator key | `ModeratorKeyChanged`; nothing is answered under the new key |

- The payment source is asked while the purchase has no record. After that, the record is the authorisation.
- A presentation that guac refuses (another purchase's binding, other credits, outside its window, tampered) claims nothing and records nothing.
- A presented credential's nullifier is claimed once, so one credential is topped up for at most one purchase. A top-up gives a new credential with a new nullifier.
- **The provider cannot see the presented balance.** The client presents its zero-balance credential, but any valid credential of this Moderator verifies under the spend-0 challenge: a credential topped up for one purchase can be presented for a second paid purchase and then holds both amounts. Each paid purchase still adds exactly its invoiced credits, once.
- A purchase with a nullifier claim but no record was never answered, so answering it again does not rely on the top-up being deterministic.

## Commit point and errors

Records are written as temp file → fsync → rename → directory fsync, as the sidecar's state file is. **The rename is the commit point.**

| Error | Meaning | What happens |
|---|---|---|
| `NotSaved` | stopped before the rename | record unchanged; nothing released; retry is safe |
| `RenameFailed` | the rename errored; outcome **unknown** | nothing undone; the store refuses every save (`Unsettled`) until reopened and the file read back |
| `NotDurable` | renamed, directory sync failed | the file holds the new record; nothing released; every record is synced again before an answer is released from it (refusals may read it unsynced; they release nothing) |

Other rules:
- **A missing store is an error.** `open` refuses a directory without its lock file or marker and never starts an empty store. Opening creates nothing, not even the lock file (only `create_store` makes it), so a directory that is not a store is left as it was. A records directory that goes away is reported, not read as "no record".
- **One opener.** The store holds an exclusive lock file. Within the process, one purchase decision runs at a time. So reading a nullifier claim and then saving one is not raced by another writer.
- **Key loss.** `load_moderator` reports a missing key file and never makes a new key in its place. `create_moderator_key` refuses to overwrite.
- **Key file.** `create_moderator_key` writes the whole key to a new temporary file next to the key path (`NAME.tmp.PID.N`, mode 0600) and syncs it, then hard-links it to the key path. The link is the commit point: it fails if the path exists, so a key made by someone else is never replaced, and a reader finds no file or the whole key. Before the link: `NotPublished`, nothing at the path. Path taken: `AlreadyExists`, that file untouched. Other link error: `PublishUnknown`. After the link (removing the temporary name or syncing the directory failed): `NotDurable`, the key is in place. Only the call's own temporary file is removed; a crash can leave one behind, and it is never read as the key. Needs a filesystem with hard links.

## What the tests show, and under which assumptions

The 32 tests show this: **with the provider records intact, one purchase got at most one released top-up, for one presentation, of exactly the invoiced credits.** That held for:
- unpaid, pending, underpaid and overpaid purchases;
- repeats of the same presentation (also after its window), other presentations and concurrent presentations;
- presentations for another purchase, for other credits under the same invoice binding, for another invoice, or tampered;
- one credential presented for two purchases;
- a presentation that arrives after its window, then a client restart; and a retired presentation that the provider had taken;
- the wrong caller;
- the four injected save faults at the nullifier claim, the four at the purchase record, and the two simulated crash points;
- a client save fault before the rename at `begin`, `finish_issuance`, `present`, `restart` and `finish`, and client and provider restarts;
- acceptance in the window after the challenge's.

Others cover narrower points: the client hands out a stored credential only once its record is synced; opening a store writes nothing; the Moderator key file is published whole or not at all and never over another; `finish` on a complete purchase ignores the answer it is given; a Moderator with a non-zero balance and a version 1 store are refused; a credential topped up for one purchase and presented for a second holds both amounts.

That holds only under these assumptions:
- **Caller.** The `CallerContext` is trustworthy (see above).
- **One process.** One process holds the store lock; one provider store per Moderator key, with no other node issuing for the same purchases.
- **Filesystem.** `rename` is atomic and `fsync` means what it says. Not tested: power loss, torn writes, a failing disk.
- **Untouched records.** Nobody deletes, restores or edits record files. A restored backup that predates a purchase record or a nullifier claim would let another presentation take the purchase, or a credential be topped up twice.
- **Simulated crashes.** The provider returns at the crash point and the test opens the store again; no process is killed.
- **Moderator key.** The key is unchanged and secret.
- **Crypto not assessed.** The guac / vole-mole cryptography is taken as given.

So these tests are **not evidence of general security or crash safety**. The `ensure_durable` failure is tested only by making the records directory impossible to open for the sync (read permission removed). An `fsync` that itself fails (for example EIO) is not injected.

## Dependencies

- **Pins.**
  - `guac` = git `cloudflareresearch/guac` rev `e0f26ee06e3183fa54cd77aa6a44b5d4ce10a869` (upstream `main`).
  - guac pins `vole-mole` to `Moderation-of-unLinkable-Endorsements/vole-mole-rs` rev `a231d6a1c5dac53c810ebe82d7c993138b028a43`. That commit is not on vole-mole-rs `main`.
  - Both declare Apache-2.0 and both repositories have a LICENSE file.
- **Own lock.** This crate has its own workspace and `Cargo.lock`, like guac's `fuzz/`. The lock was seeded from the root lock, so shared crates keep the root's versions.

What the new dependencies bring, measured against the root lock (2026-12-20):

| Effect | Measured |
|---|---|
| New packages | 50 (48 crates.io, 2 git) |
| Git sources | guac, vole-mole. The root `deny.toml` has `unknown-git = "deny"` and an empty `allow-git` |
| Second versions | 10 crates: base64, block-buffer, const-oid, cpufeatures, crypto-common, digest, getrandom, rand_core, sha2, syn. The root has `multiple-versions = "deny"` |
| Local cargo-vet store | no audit or exemption was added |

- **Not re-measured** for this pin: audit coverage from the imported audit sets, and the declared licences of the crates.io packages. **cargo-vet and cargo-deny were not run**, so neither verdict is known.
- **No compliance claim.** Nothing here claims that this crate meets the root dependency policy. The policy is unchanged and no audits or exemptions were added.

## Root CI does not run this crate

- The root workspace members are only `paid-services-{mock,relay,sidecar,testdata,types}` (`cargo metadata --no-deps` at the root).
- Every CI job runs at the repository root, as `cargo … --workspace` or `cargo vet check`, with no `working-directory`.
- A root `cargo test --workspace --locked` runs no test binary of this crate.

So CI results on this branch say nothing about this crate. Run it by hand.

## Reproducible checks (CI untouched)

From a checkout of this branch:

```
cd crates/paid-services-mole
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps
cargo test --locked
cargo +1.97 check --locked --all-targets        # MSRV, needs the 1.97 toolchain
```

- `--locked` builds exactly the lock's versions and git SHAs.
- The first run fetches the two git dependencies from GitHub. No path override or `[patch]` is needed or used.
- The tests write only under `CARGO_TARGET_TMPDIR`, in new directories, and never delete anything.

## Other limits

- No security review. guac and vole-mole are unaudited.
- **Payment and deadlines.** Payment is checked only until the purchase is recorded; what a reorg does to a recorded purchase is not decided. The invoice deadline is not checked (no chain).
- **Zero-balance issuance.** A paid invoice lets its named caller get any number of zero-balance credentials until the purchase is topped up. Each costs the provider one issuance (9.9 ms mean, release build, n=20, measured on the dev server); there is no rate limit.
- **Window.** The client has between 30 and 60 seconds (guac's challenge window and the next) to present. A late presentation needs a new issuance (`restart`).
- **Key change.** A Moderator key change leaves recorded purchases failing with an explicit error. There is no migration.
- **Spending.** Nullifier claims live only in this crate's store. A spend path under the same Moderator key added later must use the same nullifier set, or one credential could be both spent and topped up.
- **Scale.** All top-ups in a process are serialised. There is no shared store across nodes and no retention; nullifier claims are kept for ever.
- **Format.** Record format 2 replaces format 1 (the older guac); version 1 stores are refused, not migrated. The compatibility policy is not decided.
