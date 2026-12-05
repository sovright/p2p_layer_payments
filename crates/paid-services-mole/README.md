# paid-services-mole (prototype)

> **MOCK PAYMENT + REAL PQ ISSUANCE.** A purchase that a *mock* payment source confirms
> authorises one credential issuance by a real guac post-quantum Moderator, and a real guac
> PQ Client finishes the credential. Nothing observes a chain, opens a wallet or moves ZEC.

## What is real and what is not

| Part | Here |
|---|---|
| Invoice and its issuer signature | real `paid-services-types` code (prototype format) |
| Payment confirmation | **mock**: `MockPaymentSource` reports what it was told |
| VOLE-ACT issuance and credential | real guac `PqModerator::prepare_issuance` and `PqClient` |
| Transport, P2P, client authentication | none: the caller passes bytes between the two sides |
| Anchor endorsements | none: the Moderator runs under `PqEndorsementPolicy::NotRequired` |
| Presentation / spend | not touched |

Out of scope: real payment observer, wallet, ZEC transfer, Anchor, catalogue, Zakura P2P,
production service.

## Flow

1. The provider publishes its Moderator configuration. The issuer signs an invoice with
   service kind `mole.pq.credits/1`, terms `Quota { units: credits }` and `service_params` =
   version byte ‖ Moderator `key_id` ‖ SHA-256(endpoint, context).
2. The client checks the invoice against the configuration (`mapping::check_invoice`),
   builds the request and **saves the request and guac's pending issuance state** before it
   hands the request out (`CreditClient::begin`).
3. The provider checks the invoice and the payment, verifies the request, saves the record
   as `bound` to the request digest, saves the answer as `issued`, and only then releases it
   (`CreditIssuer::handle`).
4. The client finishes the credential, checks that its balance equals the invoiced credits,
   and stores it (`CreditClient::finish`).

## The provider record

One JSON file per purchase: `paid → bound(request_digest) → issued(response)`.

| On a later call | Result |
|---|---|
| same request, `issued` | the stored answer, byte for byte |
| same request, `bound` (no answer was ever released) | verified and answered again, then stored as `issued` |
| another request | `RequestMismatch`; the record is unchanged |
| another signed invoice for the purchase | `InvoiceMismatch` |
| record or store made under another Moderator key | `ModeratorKeyChanged`; nothing is answered under the new key |

- The payment source is asked only before the purchase is bound. After that, the record is
  the authorisation.
- A request that guac refuses (invalid proof, other credit amount) never binds a purchase.
- An answer is released only once its `issued` record is durable. A `bound` purchase was
  never answered, so answering it again does not rely on the VOLE-ACT answer being
  deterministic (a test records that it is, for one request and key).

## Commit point and errors

Records are written as temp file → fsync → rename → directory fsync, as the sidecar's state
file is. **The rename is the commit point.**

| Error | Meaning | What happens |
|---|---|---|
| `NotSaved` | stopped before the rename | record unchanged; nothing released; retry is safe |
| `RenameFailed` | the rename errored; outcome **unknown** | nothing undone; the store refuses every save (`Unsettled`) until reopened and the file read back |
| `NotDurable` | renamed, directory sync failed | the file holds the new record; nothing released; every record is synced again before it is acted on |

Other rules:
- **A missing store is an error.** `open` refuses a directory without its marker and never
  starts an empty store. A records directory that goes away is reported, not read as "no
  record".
- **One opener.** The store holds an exclusive lock file. Within the process, one purchase
  decision runs at a time.
- **Key loss.** `load_moderator` reports a missing key file and never makes a new key in its
  place. `create_moderator_key` refuses to overwrite.

## Crash and restart (tested by simulation)

A simulated crash returns at the crash point; the test drops the provider and opens the
store again. No process is killed, and torn writes or power loss are not exercised.

| Point | After restart |
|---|---|
| provider: after `bound`, before `issued` | same request answered and stored; another request refused |
| provider: after `issued`, before the reply | the stored answer |
| client: after `begin`, before sending | `pending_request` returns the same request; `begin` refuses a second one |
| client: after sending, before `finish` | the same request again gets the same answer |

## Dependencies

- `guac` = git `sovright/guac` rev `d7d6c8e44c0df0a5c76415c6b3d467137c265cbf` (PR #1 head, not
  merged). guac pins `vole_in_rust` to `91585686bb1fb947dd2ee566eb57a0abc873c2db` (PR #1 head,
  not merged). If either PR lands under other SHAs, the pins move.
- **Own workspace and `Cargo.lock`**, like guac's `fuzz/`. The lock was seeded from the root
  lock, so shared crates keep the root's versions. It adds 75 packages besides this crate, including 4 git
  sources (guac, vole-in-rust, act-rs, ihat-rs) and second versions of 14 crates.
- Not a root workspace member because the root `deny.toml` denies git sources and duplicate
  versions, and the cargo-vet store covers none of the new crates. That policy is not changed
  here and no exemptions are added. **So the root CI does not build or test this crate**, and
  `cargo deny` / `cargo vet` were not run for it.
- Licenses: every package declares at least one license from the root allow list. vole-in-rust
  declares BSD-3-Clause, but its repository has no LICENSE file.

## Limits

- No security review. guac's PQ path and vole_in_rust are unaudited.
- The provider does not check the client's NodeId (no authenticated peer). Whoever first sends
  a valid request with the signed invoice binds the purchase.
- Payment is checked only before binding; what a reorg does to a bound purchase is not
  decided. The invoice deadline is not checked (no chain).
- A Moderator key change leaves purchases bound under the old key failing with an explicit
  error. There is no migration.
- Client records hold secret state as hex in JSON (mode 0600 on Unix); copies made during
  serialisation are not zeroised.
- The fsync failure path of `ensure_durable` cannot be injected and is not tested.
- One process per store, and all issuance in a process is serialised. No shared store
  across nodes, no retention.
- Record format 1 is a new persisted format; its compatibility policy is not decided.

## Run

```
cd crates/paid-services-mole
cargo test --locked
```
