# paid-services-mole (experimental prototype)

> **MOCK PAYMENT + REAL PQ ISSUANCE. CONTROLLED LOCAL EXPERIMENT ONLY.**
> - A purchase that a *mock* payment source confirms authorises a credential issuance by a
>   real guac post-quantum Moderator, and a real guac PQ Client finishes the credential.
> - Nothing observes a chain, opens a wallet or moves ZEC.
> - The provider trusts the caller's stated NodeId. Nothing authenticates it.

This crate is its own Cargo workspace, outside the root workspace, **for now**. That placement
is not a settled decision (see "Dependencies").

## What is real and what is not

| Part | Here |
|---|---|
| Invoice and its issuer signature | real `paid-services-types` code (prototype format) |
| Payment confirmation | **mock**: `MockPaymentSource` reports what it was told |
| VOLE-ACT issuance and credential | real guac `PqModerator::prepare_issuance` and `PqClient` |
| Caller identity | **stated by the caller** (`CallerContext`), not authenticated |
| Transport, P2P | none: the caller passes bytes between the two sides |
| Anchor endorsements | none: the Moderator runs under `PqEndorsementPolicy::NotRequired` |
| Presentation / spend | not touched |

Out of scope:
- real payment observer, wallet, ZEC transfer;
- Anchor, catalogue;
- Zakura P2P, transport authentication, production service;
- encryption or key management for stored secrets.

## Flow

1. **Invoice.** The provider publishes its Moderator configuration. The issuer signs an invoice:
   - service kind `mole.pq.credits/1`;
   - terms `Quota { units: credits }`;
   - `service_params` = version byte ‖ Moderator `key_id` ‖ SHA-256(endpoint, context);
   - `client_node_id` = the buyer.
2. **Client request.** The client checks the invoice against the configuration and its own NodeId, builds the request, and **saves the request and guac's pending issuance state** before it hands the request out (`CreditClient::begin`).
3. **Provider answer.** The provider is called with a `CallerContext`, the signed invoice and the request (`CreditIssuer::handle`). It:
   - refuses a caller the invoice does not name;
   - checks the payment;
   - verifies the request;
   - saves the record as `bound` to the request digest, saves the answer as `issued`, and only then releases it.
4. **Credential.** The client finishes the credential, checks that its balance equals the invoiced credits, and stores it (`CreditClient::finish`). On a purchase already complete, `finish` does not look at the answer it is given: it returns the stored credential (after syncing its record) and changes nothing, whatever answer is passed.

## Authorisation boundary: the caller context

- **The rule.** The invoice names its buyer (`client_node_id`), as in the sidecar prototype. `CreditIssuer::handle` takes the caller's NodeId as a `CallerContext` and refuses an invoice for another NodeId (`CallerMismatch`). This happens before any record is read or written, and it also holds for a purchase already issued: another caller never receives the stored answer.
- **Where the NodeId comes from.** `CallerContext::from_authenticated_transport(node_id)` is the caller's statement that its transport authenticated this NodeId. In Zakura that would be the TLS-authenticated P2P session; in the sidecar prototype, the mock node's configured NodeId stands in for it.
- **What it is not.** This crate proves nothing about that NodeId. It is **not P2P authentication**, adds no cryptography and models no transport.
- **Consequence.** Without a transport that really authenticates the peer, anyone who can reach the provider can claim the buyer's NodeId and bind the purchase first. Using the crate without a trusted caller context is therefore **only a controlled local experiment**.

## Secret client state

- **What is secret.** Client records hold guac's pending issuance state and the finished credential. They are written as hex inside JSON. **Hex is an encoding, not encryption**: anyone who can read the file has the secret.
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

## The provider record

One JSON file per purchase: `paid → bound(request_digest) → issued(response)`.

| On a later call (same caller) | Result |
|---|---|
| same request, `issued` | the stored answer, byte for byte |
| same request, `bound` (no answer was ever released) | verified and answered again, then stored as `issued` |
| another request | `RequestMismatch`; the record is unchanged |
| another signed invoice for the purchase | `InvoiceMismatch` |
| record or store made under another Moderator key | `ModeratorKeyChanged`; nothing is answered under the new key |

- The payment source is asked only before the purchase is bound. After that, the record is the authorisation.
- A request that guac refuses (invalid proof, other credit amount) never binds a purchase.
- An answer is released only once its `issued` record is durable. A `bound` purchase was never answered, so answering it again does not rely on the VOLE-ACT answer being deterministic. A test records that it is deterministic, for one request and key.

## Commit point and errors

Records are written as temp file → fsync → rename → directory fsync, as the sidecar's state file is. **The rename is the commit point.**

| Error | Meaning | What happens |
|---|---|---|
| `NotSaved` | stopped before the rename | record unchanged; nothing released; retry is safe |
| `RenameFailed` | the rename errored; outcome **unknown** | nothing undone; the store refuses every save (`Unsettled`) until reopened and the file read back |
| `NotDurable` | renamed, directory sync failed | the file holds the new record; nothing released; every record is synced again before it is acted on |

Other rules:
- **A missing store is an error.** `open` refuses a directory without its lock file or marker and never starts an empty store. Opening creates nothing, not even the lock file (only `create_store` makes it), so a directory that is not a store is left as it was. A records directory that goes away is reported, not read as "no record".
- **One opener.** The store holds an exclusive lock file. Within the process, one purchase decision runs at a time.
- **Key loss.** `load_moderator` reports a missing key file and never makes a new key in its place. `create_moderator_key` refuses to overwrite.
- **Key file.** `create_moderator_key` writes the whole key to a new temporary file next to the key path (`NAME.tmp.PID.N`, mode 0600) and syncs it, then hard-links it to the key path. The link is the commit point: it fails if the path exists, so a key made by someone else is never replaced, and a reader finds no file or the whole key. Before the link: `NotPublished`, nothing at the path. Path taken: `AlreadyExists`, that file untouched. Other link error: `PublishUnknown`. After the link (removing the temporary name or syncing the directory failed): `NotDurable`, the key is in place. Only the call's own temporary file is removed; a crash can leave one behind, and it is never read as the key. Needs a filesystem with hard links.

## What the tests show, and under which assumptions

The 25 tests show this: **with the provider record intact, one purchase got at most one released answer, for one request.** That held for:
- unpaid, pending, underpaid and overpaid purchases;
- repeats of the same request, other requests and concurrent requests;
- the wrong caller;
- the four injected save faults and the two simulated crash points;
- client and provider restarts.

Five of them, added after the first review, cover narrower points: the client hands out a stored credential only once its record is synced; opening a store writes nothing; the Moderator key file is published whole or not at all and never over another; `finish` on a complete purchase ignores the answer it is given.

That holds only under these assumptions:
- **Caller.** The `CallerContext` is trustworthy (see above).
- **One process.** One process holds the store lock; one provider store per Moderator key, with no other node issuing for the same purchases.
- **Filesystem.** `rename` is atomic and `fsync` means what it says. Not tested: power loss, torn writes, a failing disk.
- **Untouched records.** Nobody deletes, restores or edits record files. A restored backup that predates a `bound` record would let another request bind the purchase.
- **Simulated crashes.** The provider returns at the crash point and the test opens the store again; no process is killed.
- **Moderator key.** The key is unchanged and secret.
- **Crypto not assessed.** The guac / vole_in_rust cryptography is taken as given.

So these tests are **not evidence of general security or crash safety**. The `ensure_durable` failure is tested only by making the records directory impossible to open for the sync (read permission removed). An `fsync` that itself fails (for example EIO) is not injected.

## Dependencies

- **Pins.**
  - `guac` = git `sovright/guac` rev `d7d6c8e44c0df0a5c76415c6b3d467137c265cbf` (PR #1 head, not merged).
  - guac pins `vole_in_rust` to `91585686bb1fb947dd2ee566eb57a0abc873c2db` (PR #1 head, not merged).
  - If either PR lands under other SHAs, the pins move.
- **Own lock.** This crate has its own workspace and `Cargo.lock`, like guac's `fuzz/`. The lock was seeded from the root lock, so shared crates keep the root's versions.

What the new dependencies bring, measured against the root lock and the root `deny.toml` / `qa/supply-chain` policy:

| Effect | Measured |
|---|---|
| New packages | 75 (71 crates.io, 4 git) |
| Git sources | guac, vole-in-rust, act-rs, ihat-rs. The root `deny.toml` has `unknown-git = "deny"` and an empty `allow-git` |
| Second versions | 14 crates: base64, block-buffer, const-oid, cpufeatures, crypto-common, der, digest, getrandom, pkcs8, rand_core, sha2, signature, spki, syn. The root has `multiple-versions = "deny"` |
| Local cargo-vet store | no audit or exemption for any of the 75 |
| Imported audit sets (rough, see below) | of the 71 crates.io packages: 12 full audit of that version, 4 delta audit ending at it, 18 only a publisher trust entry, 26 audited at other versions only, 11 in none. The 4 git packages cannot be covered by crates.io audits |
| Licences | every package *declares* at least one licence from the root allow list. vole-in-rust declares BSD-3-Clause, but its repository has no LICENSE file |

- **How the rough figures were made.** They match crate name and version against the 9 audit files the root `config.toml` imports, fetched on 2026-12-05. Criteria, delta chains and publisher identities are not checked. **cargo-vet and cargo-deny were not run** (not installed), so neither verdict is known.
- **Licences.** A declared licence is not a licence file, and neither is an audit.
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
- The first run fetches the four git dependencies from GitHub. No path override or `[patch]` is needed or used.
- The tests write only under `CARGO_TARGET_TMPDIR`, in new directories, and never delete anything.

## Other limits

- No security review. guac's PQ path and vole_in_rust are unaudited.
- **Payment and deadlines.** Payment is checked only before binding; what a reorg does to a bound purchase is not decided. The invoice deadline is not checked (no chain).
- **Key change.** A Moderator key change leaves purchases bound under the old key failing with an explicit error. There is no migration.
- **Scale.** All issuance in a process is serialised. There is no shared store across nodes and no retention.
- **Format.** Record format 1 is a new persisted format; its compatibility policy is not decided.
