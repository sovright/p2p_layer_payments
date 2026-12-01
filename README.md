# p2p_layer_payments

Prototypes for paying for services over Zakura's P2P layer, for example paying in ZEC for access to a provider's stream.

This is early prototype work. Nothing here moves real funds.

## paid-services sidecar (prototype, simulation only)

> **SIMULATION ONLY.** This sidecar talks to a **mock node** and a **mock issuer**.
> - It opens no wallet and starts no payment.
> - It holds no seed, spending key, viewing key or wallet credential.
> - It talks to no real Zakura node.
>
> **Do not open a payment request it prints in a wallet, and do not scan its QR code with one.**
>
> **Wallet expiry support is not solved.** No wallet examined can set a transaction's `nExpiryHeight` from a payment request. This prototype does not work around that.

The sidecar sits between a user's own Zcash wallet and their Zakura node and buys paid services for the node. The purchase lifecycle is the same for every service:
1. an issuer-signed invoice;
2. a ZIP 321 payment request, as a URI and a terminal QR code;
3. the provider's status;
4. an issuer-signed grant;
5. the redeem step.

What differs per service is handled by a small adapter. There are two: the relay block stream, and a mock one-shot service that answers one grant with fixed test data. The second exists only to check that the core is not tied to the relay stream.

### What it is and is not

- **The `paidsvc_*` methods are proposed RPC contracts, not existing Zakura RPCs.** The mock node implements them so the sidecar can be exercised end to end:
  - `paidsvc_requestinvoice`
  - `paidsvc_getgrant`
  - `paidsvc_installgrant`
  - `paidsvc_redeemgrant`
- **A signed grant is the trusted issuer's access authorization, not on-chain proof of payment.** The sidecar takes access decisions only from issuer-signed objects that verify against its pinned issuer key. It never derives a grant or a payment from any of these:
  - a local txid;
  - a user statement;
  - the node's chain RPC.
- **A mock grant install is not stream consumption.** There is no P2P service here, no capability bit or stream kind, and no ZIP 316 Revision 2 support.
- **No catalogue or discovery yet.** The user names the service kind and offer. Signed provider advertisements and a catalogue RPC are planned for a later PR.
- **The one-shot test-data service is a mock.** No real service sits behind `mock.testdata.oneshot/1`, and its payload is a constant.
- **The mock node's client identity is a configured value.** It stands in for the TLS-proven NodeId of a real P2P session. A `NotFound` for another NodeId tests the mock contract only, not real P2P authentication.
- **All mock values are test data, not proposals:** heights, prices, confirmation counts, deadline margins and offers.
- **Mock destinations are synthetic testnet unified addresses.** Their Orchard receiver deliberately holds an invalid point encoding, so no wallet should be able to pay them. This was not tested against a wallet.

### Commands

```
paid-services-sidecar --config FILE buy SERVICE_KIND OFFER_ID  # new purchase, or continue the open one for that offer
paid-services-sidecar --config FILE status [PURCHASE]          # ask the provider (through the node) for the status
paid-services-sidecar --config FILE resume                     # finish what a lost answer or a restart left open
paid-services-sidecar --config FILE show PURCHASE              # show a still-pending payment request again
paid-services-sidecar --config FILE release PURCHASE --accept-second-payment-risk
                                                               # free the offer of a purchase the provider answers NotFound for
```

The mock side:

```
paid-services-mock node --dir NEW_DIR [--port PORT] [--serve-secs SECS]
paid-services-mock control --config FILE pay PURCHASE_ID [--amount ZAT] [--expiry HEIGHT]
paid-services-mock control --config FILE mine BLOCKS
paid-services-mock control --config FILE drop-next METHOD
paid-services-mock control --config FILE tamper MODE
```

#### Demo

```
cargo build --workspace
target/debug/paid-services-mock node --dir /tmp/psb-demo-1 --serve-secs 600 &
target/debug/paid-services-sidecar --config /tmp/psb-demo-1/sidecar.json buy zakura.relay.blockstream/1 relay-10
target/debug/paid-services-mock control --config /tmp/psb-demo-1/sidecar.json pay <purchase_id>
target/debug/paid-services-mock control --config /tmp/psb-demo-1/sidecar.json mine 2
target/debug/paid-services-sidecar --config /tmp/psb-demo-1/sidecar.json status
```

`paid-services-mock node` refuses to overwrite an existing cookie or config, so each demo uses a new directory.

### The contract

**Invoice and grant.** Both are prototype byte formats, signed by the issuer with Ed25519 in separate domains (`paid-services/prototype/v2/invoice` and `.../grant`), so neither can be replayed as the other. Both name:
- the network, the issuer key, the provider NodeId and the client NodeId;
- a versioned `service_kind`, such as `zakura.relay.blockstream/1`;
- the `offer_id` it was bought under;
- the `purchase_id`.

The invoice adds the amount, a shielded destination, a memo, the deadline height, the confirmation count, typed **terms** and `service_params`.

The grant adds a grant id, the **entitlement** that matches the terms, and the same `service_params`.

| Terms | Entitlement |
|---|---|
| `HeightWindow { blocks }` | `HeightWindow { start_height, end_height }`, with `end - start = blocks` |
| `Quota { units }` | `Quota { units }` |
| `OneShot` | `OneShot` |

**Service params and adapters.** `service_params` are opaque to the core and limited to 1,024 bytes. Only the service's adapter reads and validates them.

An adapter (`ServiceAdapter` in `paid-services-types`) does these things:
- checks which terms its service sells;
- checks the service's params;
- says how a grant is redeemed;
- for a service redeemed with the provider, checks the output the provider returns.

The relay adapter (`paid-services-relay`):
- sells height windows only;
- its params carry the session allowance;
- its grants are redeemed by installing them on the user's node (`paidsvc_installgrant`), which presents them to the provider.

The one-shot test-data adapter (`paid-services-testdata`):
- sells `OneShot` only, with a one-byte params version;
- its grants are redeemed with the provider through the node (`paidsvc_redeemgrant`), never installed on the node;
- it accepts an output only if it names the redeemed grant's id and carries 1 to 256 bytes of payload.

**Reusing a grant.** The two redemptions differ in what a second attempt means:
- **Install on the node (relay):** installing the same bytes again changes nothing. The purchase stays open until the provider reports it expired, and `resume` installs the same grant again.
- **Redeem with the provider (one-shot):** the grant is the idempotency key. The first redemption uses the grant up. Presenting the same grant again, after a lost answer or a restart, gets the same output and uses nothing more. Once the sidecar has stored a checked output, the purchase is finished, and buying the offer again starts a new purchase. Another client's grant, and a grant of a service redeemed on the node, are refused with code 4. This is the proposed contract, implemented by the mock provider only.
  - **The output is stored durably.** The provider stores it before it answers, and answers every later redemption of that grant from what it stored, also after its own restart. A service whose output would differ on a second run therefore still answers the same.
  - **The mock keeps its redemptions in memory**, so it meets this only while it runs.
  - **A refusal the sidecar can confirm closes the purchase.** Code 4 from `paidsvc_redeemgrant` is the provider's refusal of that grant. The sidecar treats it as final, and closes the purchase in `grant_refused`, only after two checks:
    - the grant still matches the node's NodeId, read again for the check, and the configuration;
    - `paidsvc_getgrant` still reports the same grant as issued.
  - **Otherwise the purchase stays open with its grant**, for example after the node's identity changed, or when a provider lost its records.
  - **A refused purchase keeps its ids, invoice and grant.** Buying the offer again starts a new purchase that needs its own payment. Every `buy` that shows that purchase's payment request says so.
  - **Every other redeem error leaves the outcome unknown**, and `resume` presents the same grant again.

The sidecar refuses a service kind it has no adapter for before sending any request.

**RPC methods.** The parameter and result types are serde structs in `paid-services-types/src/rpc.rs`, each documented in the style of zakura-rpc's `RpcServer` trait. All four methods would be Admin methods: loopback only, cookie-authenticated, and off unless enabled. The client NodeId is never a parameter.

**Who signs, and how a node learns the issuer key.** The issuer signs invoices and grants and decides on payments; the observer watches the provider's receiving wallet. Both run on the provider's side, outside the provider's node process. The provider's node relays invoice and grant requests to them over a local, operator-only interface.

In this prototype the buyer pins the provider NodeId and the issuer key together in its config. The plan for the next PR is for the provider to advertise its offers with the issuer key, signed by the provider node's identity. The buyer then checks that the signing key hashes to the provider's NodeId, and pinning becomes an optional trust list.

### What the sidecar checks

**Invoice** (signature checked against the pinned key):
- network, issuer key, provider NodeId;
- client NodeId equals the node's own NodeId (`getminermeshinfo.node_id`);
- the service kind and offer requested, and the `purchase_id` of the answer;
- a nonzero amount within the purchase limit, and valid terms;
- a shielded destination on the configured network;
- the service adapter's own checks.

**Payment request:**
- The sidecar builds `zcash:<address>?amount=<ZEC>[&memo=<base64url>]` itself: one payment, no `req-` parameters. It shows it as a URI and as a terminal QR code.
- It then reads the request back with `zakura-zip321` and compares address, network, amount and memo with the invoice. This checks the sidecar's own output only; it is not evidence that any wallet accepts the request.

**When a request is offered:** only while both hold:
- the provider still reports the purchase as `Pending`, which means it has seen no payment;
- the offer window is open: `tip + 1 + expiry_delta + offer_margin_blocks <= deadline`.

`expiry_delta` comes from an explicit wallet expiry profile (`wallet_expiry_profile` in the config, see `crates/paid-services-types/src/expiry.rs`). The only profile, `librustzcash-default`, was read from the source of zecd 0.10.0, Vizor v0.0.66 and Zodl's librustzcash:
- the target height plus 40 blocks before NU7;
- plus 120 blocks from NU7.

It was not tested against a running wallet. `offer_margin_blocks` is a configured value, not a recommendation.

The window is a heuristic. It limits when a request is shown, but it cannot stop a user from paying later, so a late payment can still miss the deadline rule. A test shows exactly that.

Otherwise the request is withheld. The local height is only ever used to withhold, never to grant.

**Statuses** of `paidsvc_getgrant`:

| Status | Meaning |
|---|---|
| `Pending` | No payment seen. |
| `PaymentSeen` | A payment still short of its confirmations. |
| `Underpaid` | A payment below the invoice amount. |
| `NeedsReconciliation` | A payment that breaks the deadline rule. |
| `Issued` | A grant was issued. |
| `Expired` | The purchase or its grant expired. |
| `NotFound` | Unknown, or bound to another client. |

`PaymentSeen` and every status other than `Pending` withhold the request. What should happen to money that misses the rule is open: see [`docs/missed-payments-proposal.md`](docs/missed-payments-proposal.md), a proposal that nothing implements.

An `Expired` answer without a grant closes the purchase: its stage becomes `expired`, and the next `buy` of that offer starts a new purchase. `status` closes it, and so do `buy`, `show` and `resume` when they get that answer before showing the request. The command that closes it starts no new purchase itself.

A `NotFound` answer is not final, and it does not show that the invoice was unpaid. The provider may have lost its records, the node's NodeId may have changed, or the node may reach another provider. The purchase stays as it is and keeps its offer. `status` says so when the invoice's NodeId differs from the node's; once the node's identity is restored, the purchase is followed again. `release PURCHASE --accept-second-payment-risk` frees the offer, and only by that explicit choice:
- It is refused with exit code 8, and nothing changed, unless all of these hold: the purchase is invoiced and has no grant; its stored invoice is bound to the NodeId the node reports now and still passes the receipt checks against the current configuration, the purchase limit included; and the provider answers NotFound to a `paidsvc_getgrant` that the release sends itself. Nothing changes either when the flag is missing (exit 2, checked before the state is opened), when the stored invoice no longer verifies (exit 6), when the node does not answer (exit 5) or when no purchase matches (exit 7). The provider's answer is not evidence of non-payment.
- It deletes nothing, requests no invoice and starts no payment. The record keeps every id, its invoice, its stage and its grant field. Its last status becomes `NotFound`, and its note is replaced by one that also keeps the earlier status and note.
- Only the provider's current answer is consulted. A purchase the provider currently reports as `Underpaid` or `NeedsReconciliation` is never released: the provider holds that record and has seen a payment. A status recorded earlier is not consulted, and `status` overwrites it with each new answer.
- **What the flag accepts.** By passing `--accept-second-payment-risk` the user accepts that the invoice may have been paid, so a new purchase of the offer may be an additional payment; that the release rests only on the provider's current NotFound, so a status this sidecar recorded earlier, such as `Issued`, `Underpaid` or `PaymentSeen`, neither stops it nor shows in the new purchase's warning (right after the release, the released purchase's note keeps the earlier status and note; a later status answer may replace that note); and that the release settles nothing with the provider. It accepts nothing about another NodeId: a release under another NodeId is refused.
- The released purchase's payment request is never shown again. `status` and `resume` still follow it. A grant that arrives later is checked against the invoice and this node and, if it passes, installed like any grant. From then on the purchase holds its offer again, and another invoiced purchase of the offer is no longer offered.
- A new purchase of the offer takes an explicit `buy`. While released purchases of the offer are still invoiced, its payment request comes with a warning that names all of them and says that paying it may be an additional payment.
- A new invoice whose purchase_id an open purchase already has is rejected, since a provider that lost its records may hand out an id again. A new `buy` then asks for another invoice.

**Grant:** checked like the invoice, plus three things:
- the service kind, offer, `purchase_id` and `service_params` match the invoice;
- the entitlement matches the terms;
- the adapter's own checks pass.

A second, different grant for the same purchase is refused, and the first is kept.

**State:**
- One JSON file (format 2). The `request_id` is written before the invoice request goes out.
- Every write goes to a synced temporary file, which is then renamed over the state file. The rename is the commit point, and a failed write says which side of it it stopped on. Before the rename: the state file was not replaced. The rename itself failed: whether the file was replaced is not known, so nothing is undone, and the same process saves nothing more until the state is opened again, which reads what the file holds. After the rename, when syncing the directory: the file holds the new state, but it may not survive a crash. All three exit with code 4. Only `release` undoes its change in memory, and only when nothing was written. Other commands stop with the error and keep their change in memory, so a library caller should open the state again rather than go on with the same bridge. A state file named without a directory, such as a bare `state.json`, skips the directory sync. This was reasoned for a local file system; network file systems were not assessed.
- A lock file stops a second process on the same state.
- A corrupt or inconsistent state file is refused and left untouched.
- **Older sidecars cannot read every file.** A sidecar from before the `grant_refused` stage refuses a state file that holds such a purchase, and a sidecar from before `release` refuses one that holds a released purchase. It treats the file as corrupt and leaves it untouched, and the refusal covers every purchase in that file. A file without a released purchase is written as before. The format number stays 2; whether to raise it is open.

### Proposed contract error codes

These are prototype values, defined in `crates/paid-services-types/src/contract.rs` and shared by the sidecar and the mock node. They are not Zakura error codes.

| Code | Name | Effect on a `paidsvc_requestinvoice` purchase |
|---|---|---|
| 1 | `Disabled` | Kept. Paid services are off in the node's config. |
| 2 | `ProviderUnreachable` | Kept. The provider may or may not have recorded the request. |
| 3 | `Rejected` | Final. The provider refused the request, for example with `RequestConflict` or `UnknownService`. |
| 4 | `InvalidGrant` | `paidsvc_installgrant`: the node refused the grant. `paidsvc_redeemgrant`: the provider refused it; see reusing a grant for when the sidecar treats that as final. |
| 9 | mock control | Mock node only: its control methods, and an answer the mock cannot build (an encoding failure, or a mock tip too high for an invoice deadline). For `paidsvc_requestinvoice` it is not final: the purchase stays `requested` with its request_id, and `resume` or the next `buy` retries the same request. A mock tip that is too high stays too high, so that retry gets code 9 again. |

For `paidsvc_requestinvoice`, only code 3 ends a purchase. Every other error answer leaves the purchase in `requested` with its request_id, and so does a missing answer. That covers codes the sidecar does not recognise and standard JSON-RPC codes. `resume`, or the next `buy` for the same offer, retries the same request. A new request_id is never created for it.

A malformed answer is kept for retry the same way: a missing field or bad hex. The provider may already hold an invoice for that request_id. An invoice that fails its signature or a check is rejected.

Zakura answers handler errors with HTTP 200 (`zakura-rpc/src/server/http.rs:180` at Zakura `cb148173`), so a code 3 rejection reaches the sidecar in a 200 answer. Other HTTP statuses are transport-level problems, and the sidecar keeps the purchase on them.

### Known limits and open integration points

- **The deadline rule cannot be guaranteed before payment by a user's own wallet.** ZIP 321 has no expiry field. The offer window only narrows when a request is shown. ZIP 316 Revision 2 address expiry is an option whose wallet support still has to be verified. It is not implemented here. What happens to money that misses the rule is still undecided.
- **`Pending` does not mean "not paid".** It means the provider has seen no payment yet. A payment that was just broadcast may not have been seen. Showing the QR code or link again cannot prevent a second payment: `show` only warns.
- **A mock grant install is not stream consumption.** `paidsvc_installgrant` on the mock node only records the grant. No node receives or consumes a paid stream.
- **No wallet result reaches the sidecar.** QR and deep-link wallets return nothing to the caller, so the sidecar cannot detect a lost wallet answer.
- **Some refusals keep a purchase open.**
  - A code 4 the sidecar cannot confirm keeps a one-shot purchase open, and so does every refusal on the install path, where the node checks the grant against its own configuration.
  - Purchases at `Underpaid` or `NeedsReconciliation` before a grant stay as they are, and so does one at `NotFound` unless the user releases it: nothing in the contract makes those final.
  - A `granted` purchase asks the provider for its status only to confirm a code 4.
- **What happens to the payment of a `grant_refused` purchase is open.** The issuer granted the purchase, and the provider then refused the grant, so no access was given. `docs/missed-payments-proposal.md` does not cover this case.
- **The sidecar cannot see a provider that breaks the redeem contract.** A provider that used a grant and then answered code 4 would still pass both checks, and the purchase would close as `grant_refused`.
- **One-shot grants have no deadline.** A `OneShot` entitlement carries no expiry height, and the mock expires only height-window grants. A one-shot purchase whose provider never answers stays open, and `resume` keeps presenting the same grant. A real one-shot service will need a deadline. Where it would live is open: putting it in the grant would change the signed grant format, and none is added here.
- **`release` settles nothing.** It does not refund, does not prove that an invoice was unpaid, and asks the provider nothing beyond one `paidsvc_getgrant`. If the released invoice was paid, a new purchase of the offer is a second payment. Refunds and reconciliation are outside the sidecar.
- **Some purchases answered `NotFound` keep their offer blocked.** `release` refuses an invoice bound to another NodeId than the node's current one, since the provider answers NotFound to another NodeId whatever the purchase's state. If the node's identity cannot be restored, that offer stays blocked. A redeemed purchase whose service keeps it open after redemption, such as the relay stream, is not covered either: when the provider answers NotFound, it keeps its offer until the provider reports it expired.
- **The real node side does not exist yet:** the four RPCs, the P2P services, grant persistence in the node, and capability allocation.
- **Not in this PR:** a catalogue of signed provider offers, and spending caps per service kind. Only the per-purchase limit exists.

### Layout

The workspace mirrors Zakura's `crates/` layout, so it can move into that tree later.

| Crate | What it holds |
|---|---|
| `crates/paid-services-types` | Sync-only, no I/O. The signed invoice and grant codec, the checks, the adapter trait, the RPC types, the contract error codes, the ZIP 321 code, the wallet expiry profile and the sidecar config type. |
| `crates/paid-services-relay` | No I/O. The relay stream's service kind, parameters and adapter. |
| `crates/paid-services-testdata` | No I/O. The mock one-shot service's kind, parameters, output format and adapter. Test data only. |
| `crates/paid-services-sidecar` | The `paid-services-sidecar` CLI, the durable state file and the node RPC client. |
| `crates/paid-services-mock` | The mock node and issuer, and the `paid-services-mock` CLI. Used only by tests and the demo. |

Workspace settings follow zakura-core/zakura (main `cb148173`):
- `edition = "2021"`, `rust-version = "1.97"`;
- `license = "MIT OR Apache-2.0"`;
- `[workspace.lints]` copied from Zakura, so `unsafe_code` is denied and `missing_docs`, `print_stdout`, `print_stderr` and `unwrap_in_result` warn.

Dependencies are Zakura's, at Zakura's versions:
- `ed25519-zebra` 4.2 for the issuer signatures;
- Zakura's forks `zakura-address` and `zakura-protocol` 5.4.0, renamed to `zcash_address` and `zcash_protocol` as Zakura does;
- `serde`, `serde_json`, `thiserror`, `hex`, `base64`, `rand_core` 0.6, and `clap` 4 without default features.

Two dependencies are not in Zakura's tree:
- `zakura-zip321` 5.4.0, Zakura's own fork of the ZIP 321 parser from zakura-core/common. It is built on the same forked address crates.
- `qrcode` 0.13, without default features, for the terminal QR code.

Every other crates.io dependency is locked to the exact version in Zakura's `Cargo.lock` (main `ea3cc765`). That also keeps the tree to a single `syn`.

The loopback JSON-RPC client and the mock server use `std`; there is no async runtime or HTTP framework.

### Build and test

```
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo fmt --all -- --check
```

Tests write only under `target/tmp`, each in a new directory, and delete nothing.

The CI workflow (`.github/workflows/ci.yml`) runs fmt, clippy, the workspace tests, an MSRV check and the supply-chain checks:
- **cargo-deny:** `cargo deny --workspace check bans licenses sources`, with Zakura's policy in `deny.toml`.
- **cargo-deny advisories:** `cargo deny --workspace check advisories`, as its own step, as in Zakura's CI. One advisory is ignored: RUSTSEC-2026-0620, in curve25519-dalek's AVX-512 backend, which this repository's stable builds do not compile and which has no compatible fix yet. `deny.toml` gives the reason and when to remove it.
- **cargo-vet:** `cargo vet check --store-path ./qa/supply-chain/`. It imports the same audits as Zakura, plus Zakura's own audits.

The cargo-vet exemptions follow the maintainer's decision on PR 1. There are no trust entries.
- **`zakura-address` and `zakura-protocol` 5.4.0:** Zakura's own exemptions, copied verbatim. Zakura records both as pending direct review, not as audits.
- **`qrcode` 0.13.0:** exempted for the simulation only. The only imported audit is Google's, at `safe-to-run`. `qrcode` needs a real audit, or a newer audited version, before the sidecar takes real payments, because the QR code is what the wallet pays.
- **`zakura-zip321` 5.4.0:** covered by an audit in `qa/supply-chain/audits.toml`, not an exemption. The audit is attributed to the maintainer's dependency review on PR 1, with the maintainer's agreement. Its `src/lib.rs` is byte-for-byte `zip321` 0.9.0 from ECC; only the manifest differs. The audit rests on that source equality. It is not a line-by-line security review, and the zcash audit set's trust in the upstream publishers is not an independent audit of `zip321` 0.9.0.

The supply-chain checks have not been run locally; CI runs them.

### License

Licensed under either of Apache License, Version 2.0 (`LICENSE-APACHE`) or MIT license (`LICENSE-MIT`), at your option.
