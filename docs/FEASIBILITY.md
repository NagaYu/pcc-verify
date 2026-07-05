# Feasibility Study (Phase 0)

**Date:** 2026-07-05
**Verdict: FULL verification is feasible.** The exported Apple Intelligence Report contains
complete per-node attestation bundles — including software measurements and a full
transparency-log Merkle inclusion proof — and Apple's transparency log is publicly reachable
over documented, unauthenticated researcher endpoints. Both halves of the premise hold, so
pcc-verify is built in the "full verification" shape, with the honest boundaries documented
below (not every request entry is verifiable, and some properties are unverifiable post-hoc
by design).

This document records what was actually found, how it was verified, and why the project took
this shape, so future contributors can re-check every claim.

---

## Question 1 — What does the exported Apple Intelligence Report contain?

### Export mechanics

- Settings (iOS/iPadOS) or System Settings (macOS) → Privacy & Security → **Apple
  Intelligence Report**. Report duration: **15 minutes** (default), **7 days**, or **Off**.
  The duration only controls the trailing capture window; the export can legitimately be
  empty if no requests occurred since the setting changed.
- **Export Activity** saves a JSON file named `Apple_Intelligence_Report.json`.
- Source: [Apple Support — Apple Intelligence and privacy on Mac](https://support.apple.com/guide/mac-help/apple-intelligence-and-privacy-mchlfc0d4779/mac);
  same flow on iOS. Apple's legal page notes the report covers "requests sent off your
  device and processed by Private Cloud Compute, including requests originating from
  watchOS."

### Schema (primary sources; verified against Apple-published fixtures)

Two top-level keys. The authoritative definitions are Apple's own: the
[PCC Security Guide appendix](https://security.apple.com/documentation/private-cloud-compute/appendix_appleintelligencereport)
and the `AppleIntelligenceReport` Codable structs in
`srd_tools/vre/pccvre/Extensions/CloudAttestation.swift` of
[apple/security-pcc](https://github.com/apple/security-pcc) (inspected at commit
`e3b4584d`, "Private Cloud Compute 2026-05-15").

**`modelRequests[]`** — every Apple Intelligence request, local or cloud:

| Field | Type | Notes |
|---|---|---|
| `timestamp` | number | epoch seconds, fractional |
| `identifier` | string | request identifier |
| `prompt`, `response` | string | may contain sensitive user content |
| `model`, `modelVersion` | string | e.g. `com.apple.fm.language.instruct_server_v1.text_summarizer` (`instruct_server_v2.*` on current OS) |
| `clientIdentifier` | string | e.g. `com.apple.WritingTools.xpc.WritingToolsViewService` |
| `executionEnvironment` | string | `"OnDevice"` or `"PrivateCloudCompute"` |

Real-world exports have been observed to carry additional fields not in Apple's struct
(e.g. `useCase`); the parser must tolerate unknown fields.

**`privateCloudComputeRequests[]`** — one entry per PCC request:

| Field | Type | Notes |
|---|---|---|
| `timestamp` | number | epoch seconds |
| `requestId` | string | UUID |
| `pipelineKind` | string | consistently `"tie-cloudboard-apple-com"` |
| `pipelineParameters` | string | stringified JSON: `model`, `adapter`, `apple-featureid`, token-count buckets |
| `nodes` | array | the PCC nodes involved (worst case 4: 2 prefetched + 2 just-in-time attestations) |

**`nodes[]`** elements:

| Field | Type | Notes |
|---|---|---|
| `node` | string | base64, 32-byte node identifier |
| `nodeState` | string, optional | `"Validated"` observed |
| `attestationBundle` | string | **may be the empty string** — only some nodes carry a captured bundle |
| `requestExecutionLogFinalized` | bool | present in fixtures, absent from Apple's Codable struct |
| `proxiedBy` | string, optional | base64 id of the Trusted Proxy node (transitive-trust requests) |

### The pivotal answer: yes, the export is cryptographically cross-referenceable

Each non-empty `attestationBundle` is a complete PCC attestation bundle. Verified directly
against Apple's published fixture
(`srd_tools/vre/Tests/Fixtures/Apple_Intelligence_Report_Luckier.json`), a bundle contains:

- `sepAttestation` — DER-encoded SEP attestation blob
- `apTicket` — DER-encoded AP Image4 manifest
- `sealedHashes` — the SealedHashLedger: per-slot cryptex measurements
  (`hashAlg: "HASH_ALG_SHA384"`, entries with `digest` + `cryptex.image4Manifest`)
- `provisioningCertificateChain` — the node's DCIK certificate chain
- `appData`, `keyExpiration`
- `transparencyProofs.proofs.inclusionProof` — a **full transparency-log Merkle inclusion
  proof**: `logType: "AT_LOG"`, `slh` (signed log head: `object`, plus `signature` with
  `signature`, `signingKeySPKIHash`, `algorithm: "ECDSA_SHA256"`),
  `hashesOfPeersInPathToRoot` (12 hashes in the fixture), `nodeBytes` (the leaf itself),
  `nodePosition`, `nodeType: "ATL_NODE"`

In other words: the export carries, per node, both the software **measurements** and the
**proof that those measurements' release is in Apple's public transparency log** — exactly
the cross-referenceable identifier this project needed to exist. Documented behavior, per
Apple: "attestations is an array of attestation bundles from PCC nodes that received the
Data Encryption Key"
([appendix](https://security.apple.com/documentation/private-cloud-compute/appendix_appleintelligencereport)),
published so researchers can "inspect the attestations being returned to their devices"
([Attested Request Handling](https://security.apple.com/documentation/private-cloud-compute/requesthandling)).

### One format, two bundle encodings

- **Pre-26.4 OS releases:** `attestationBundle` is embedded JSON (keys as listed above).
- **macOS/iOS/iPadOS 26.4 and later:** `attestationBundle` is **Base64-encoded Protobuf**
  of the same content
  ([release notes](https://security.apple.com/documentation/private-cloud-compute/releasenotes)).
  Verified firsthand: the fixture `Apple_Intelligence_Report_Luckier_E.json` bundle decodes
  as a 17,230-byte protobuf message. The message schema (`AttestationBundle`) is documented
  in the
  [Attestation Bundle appendix](https://security.apple.com/documentation/private-cloud-compute/appendix_attestationbundle):
  `sep_attestation = 1`, `ap_ticket = 2`, `sealed_hashes = 3`,
  `provisioning_certificate_chain = 4`, `app_data = 5`, `key_expiration = 6`,
  `transparency_proofs = 8`, plus macOS-only `local_policy = 9` and `sfr_manifest = 10`.

**Consequence:** the parser must handle both encodings, detected per-bundle (try JSON,
fall back to base64 protobuf — the same strategy Apple's own parser uses).

---

## Question 2 — How is the transparency log actually accessed?

### Public, unauthenticated researcher endpoints exist — and were live-probed

Apple documents "the protocol for communication with the transparency log service" in the
[Transparency Log appendix](https://security.apple.com/documentation/private-cloud-compute/appendix_transparencylog),
explicitly for researcher auditing. The access flow, confirmed both in Apple's client code
(`srd_tools/vre/pccvre/TransparencyLog/`) and by live probes from an ordinary
(non-Apple-entitled) machine on 2026-07-04:

1. **Bootstrap:** `GET https://init-kt-prod.ess.apple.com/init/getBag?ix=3&p=atresearch`
   returns a signed plist "KT init bag". No client certificate; production requests set no
   special identity (`useIdentity == false` for production in Apple's client; the
   `x-internal` header is for Apple-internal environments only).
2. **The bag maps service keys to endpoint URLs.** Live values obtained:
   - `at-researcher-list-trees` → `https://kttcc-prod.ess.apple.com:443/at_researcher/list_trees`
   - `at-researcher-log-head` → `.../at_researcher/log_head`
   - `at-researcher-log-leaves` → `.../at_researcher/log_leaves`
   - `at-researcher-log-inclusion-proof` → `.../at_researcher/log_inclusion_proof`
   - `at-researcher-consistency-proof` → `.../at_researcher/consistency_proof`
   - `at-researcher-public-keys` → `.../at_researcher/public_keys`
3. **Requests/responses are Protobuf over HTTPS** (`content-type: application/protobuf`),
   protocol version V3, application `privateCloudCompute` (enum value 5), log type `atLog`.
   Live probe results: `list_trees` returned HTTP 200 with a 357-byte protobuf containing
   the PCC application tree metadata and a DER-encoded ECDSA P-256 public key; `log_head`
   returned HTTP 200 with a 187-byte protobuf. (Naive `log_leaves` / `log_inclusion_proof`
   probes returned status-only replies — correct request-message construction is build
   work, not an access barrier.)

### Log data structures (documented)

- Three-level Merkle structure: **Top-Level Tree → Per-Application Tree → Application Tree**
  (PCC application id 5). SHA-256 throughout; log heads signed with ECDSA_SHA256.
- Leaves are `ChangeLogNodeV2` wrapping a TLS 1.3 presentation-language struct:
  `ATLeafData { version, type, description, dataHash, expiryMs, extensions }`, with
  `ATLeafType`: `RELEASE(1)`, `KEYBUNDLE_TGT(3)`, `KEYBUNDLE_OTT(4)`, `KEYBUNDLE_OHTTP(5)`,
  `TEST_MARKER(100)`.
- A **release**'s `dataHash` commits to the SHA-256 digest of the ASN.1 DER serialization of
  the canonicalized release (AP ticket + cryptex Image4 manifests — see
  [Release Transparency](https://security.apple.com/documentation/private-cloud-compute/releasetransparency)).
- Release leaves **expire** (~14 days) and in-use releases are republished with new expiry,
  so the same release digest legitimately appears multiple times.
- Release leaf metadata carries `PrivateCloudCompute_ReleaseMetadata` protobuf including the
  CDN URLs of the actual binaries — the log is also the index for binary transparency.
- No mirror of log data exists in the GitHub repo (no tags, releases, or data branches —
  confirmed empty via the GitHub API); the log is only obtainable live.

### Apple's own tooling already proves the exact workflow

`pccvre` (in `srd_tools`) implements precisely what pcc-verify proposes, end-to-end:

- `pccvre transparency-log audit` — replays the full log from the researcher endpoints into
  local Merkle-tree checkpoints.
- `pccvre transparency-log verify-inclusion --request-index N --attestation-index M
  Apple_Intelligence_Report.json` — parses the user's exported report, verifies the embedded
  inclusion proof against the audited log copy, recomputes the Release digest from the
  bundle's tickets, and compares it to the leaf's `dataHash`
  ([Inspecting Releases](https://security.apple.com/documentation/private-cloud-compute/inspectingreleases)
  shows sample output: "Successfully verified inclusion proof ✅").
- `pccvre attestation parse --input-format apple-intelligence-report ...`, plus
  `canonicalize` and `verify` subcommands.

So the report-to-log cross-reference is not a speculative construction — it is an
Apple-supported, Apple-implemented workflow. What does **not** exist is a portable,
open-source, non-macOS-bound implementation usable by anyone without agreeing to Apple's
restrictive license — which is the niche pcc-verify fills. (Prior third-party art found:
report *viewers* such as `viticci/fm-viewer`, which parse and visualize the export but do
no cryptographic verification.)

---

## The license constraint (read verbatim, taken seriously)

`apple/security-pcc` ships under the **"PRIVATE CLOUD COMPUTE SOURCE CODE INTERNAL USE
LICENSE AGREEMENT"** — not an OSI license. Key terms (quoted from `LICENSE` at commit
`e3b4584d`):

> "Apple grants you, for a period of ninety (90) days from the date you download the Apple
> Software, a limited, non-exclusive, non-sublicensable license … to download, install,
> compile and run the Apple Software internally within your organization only on a single
> Apple-branded computer you own or control, for the sole purpose of verifying the security
> and privacy characteristics of Apple Private Cloud Compute. … You may not, directly or
> indirectly, redistribute the Apple Software or any portions thereof."

"Apple Software" is defined to include the software, tools, **data, files, frameworks,
libraries, documentation, logs and other Apple-created materials** in the repo.
Consequences for pcc-verify, all binding on contributors:

1. **No vendoring, porting, or copying** of any `security-pcc` code — including the
   `.proto` files and the report **fixture files**. Test fixtures in this repo must be
   synthesized by us to match the documented schema, never copied from Apple's repo.
2. pcc-verify is a **clean-room reimplementation from Apple's published documentation**
   (the PCC Security Guide at security.apple.com, which publicly documents the report
   schema, the attestation bundle wire format, and the transparency-log protocol precisely
   so that external researchers can verify PCC). Protocol facts — field names, numbers,
   endpoints, algorithms — are implemented from those documents and cited in code comments.
3. The `security-pcc` repository is treated as **reference documentation for
   behavior-checking during development** (per its stated "sole purpose of verifying the
   security and privacy characteristics of Apple Private Cloud Compute"), not as a source
   of code.
4. pcc-verify's own original code is MIT; the LICENSE file carries a note clarifying that
   no Apple-licensed material is included.

---

## What pcc-verify can honestly verify — and what it cannot

### Per-request verification the tool will perform

For each `privateCloudComputeRequests[]` entry, per node with a non-empty bundle:

1. **Parse** the bundle (JSON or base64-protobuf encoding).
2. **Inclusion-proof verification (offline):** recompute the Merkle root from `nodeBytes` +
   `hashesOfPeersInPathToRoot` + `nodePosition`; verify the signed log head's ECDSA_SHA256
   signature against the log's public keys (fetched from `at-researcher-public-keys`,
   cross-checked against the proof's `signingKeySPKIHash`).
3. **Measurement binding:** parse `ATLeafData` from `nodeBytes`, extract `dataHash`, and
   recompute the Release digest from the bundle's own `apTicket` + `sealedHashes` cryptex
   manifests (per the documented canonicalization); the two must match for the bundle's
   measurements to actually be the logged release. Also check the leaf `expiryMs` against
   the request timestamp.
4. **Live log cross-check (network, Apple endpoints only, optional/offline-skippable):**
   fetch the current log head and consistency data and confirm the log head the device
   trusted is consistent with the publicly served log — an independent vantage point that
   contributes to exactly the split-view detection Apple's design anticipates
   ("Independent parties can verify that devices have the same view of the log as their own
   audit tooling" — Release Transparency chapter).

### Honest verdict categories (driven by what the data actually supports)

- `verified` — proof valid, measurements bind to the logged release, log head checks out.
- `proof-invalid` — a check failed; reported with the specific failing step (this is the
  red-flag case and must never be smoothed over).
- `not-verifiable` — the node entry has an **empty `attestationBundle`** (real and common:
  Apple's own fixtures include such nodes) or is otherwise missing the needed data.
- `on-device` — `modelRequests` entries with `executionEnvironment: "OnDevice"`: nothing
  left the device; there is nothing to verify against a cloud log, and the tool says so
  rather than implying a pass.

### Out of scope for a post-hoc, report-based tool (stated plainly in the README)

- **The report itself is unsigned JSON** produced by the very device stack being examined.
  pcc-verify verifies Apple's log commitment against what the device recorded; it cannot
  prove the device recorded truthfully or completely.
- **Runtime properties are unobservable post-hoc:** OHTTP relay IP concealment, stateless
  deletion of user data, per-request key release (DEK/REK), single-use token behavior.
  Those are Apple claims verifiable only via the VRE / source review, not from the export.
- **Full SEP-attestation semantic validation** (register policy evaluation, DCACA
  certificate chain pinning to an Apple root) is not in v0.1.0: no standalone published
  DCACA root anchor was found outside Apple's OS frameworks (the on-device `Transparency`
  framework that performs proof verification is weak-linked and *not* in the open repo).
  The bundle's certificate chain is surfaced, not judged. May be revisited later.
- **Nodes recorded via Trusted Proxy** (`proxiedBy`): interestingly, Apple's on-device
  daemon does *not* fully verify proxied compute-node attestations (a code comment in
  Thimble reads "we don't verify proxied attestations"); when such bundles appear in the
  report, pcc-verify verifies them independently — a genuine value-add. A `verified`
  result for such a node carries an explicit note (in `verify.py`'s summary text, surfaced
  in JSON output and verbose/Markdown reports) that this is pcc-verify's own independent
  check, not a re-confirmation of something the device itself verified.

---

## Why the "full verification" shape (and not partial / interpretation-only)

The brief's test for the full shape: *the report contains a cross-referenceable identifier,
and the transparency log is accessible enough to check it programmatically.* Both are
confirmed:

1. Cross-referenceable identifier: **yes** — complete attestation bundles with measurements
   and inclusion proofs (verified against Apple's own fixtures, documented in Apple's own
   appendix).
2. Programmatic log access: **yes** — documented, unauthenticated researcher endpoints,
   live-probed successfully from a non-entitled machine.

The "partial" flavor survives *inside* the tool as honest per-entry verdicts (`not-verifiable`
for empty bundles, `on-device` for local requests) rather than as a project-level
downgrade. Interpretation-only was not needed.

## Known build risks (tracked, none shape-threatening)

1. **Request-message construction** for `log_leaves` / `log_inclusion_proof` /
   `consistency_proof` (naive probes got status-only replies). Mitigation: the protocol
   messages are documented in the Transparency Log appendix; iterate against the live
   service. Worst case, inclusion proofs still verify fully offline (steps 2–3 above), and
   the live check degrades to log-head fetch + consistency, which already worked.
2. **Release-digest canonicalization in pure Python** (ASN.1 DER over canonicalized Image4
   tickets) — the deepest cryptographic step; must match Apple's documented procedure
   exactly. Verified against known-good fixture data during development (on a licensed
   single machine, without copying that data into the repo).
3. **Protobuf without Apple's .proto files** — message definitions are re-authored from the
   published appendix documentation (field numbers/types are documented protocol facts).
4. **Schema drift** — the 26.4 encoding change proves Apple will evolve the format; the
   parser is defensive, versions its assumptions, and cites the doc revision it implements.
5. **Signed-log-head byte format** — the exact signed structure (`slh.object`) needs
   careful treatment during implementation; documented in the appendix protocol section.

## Confirmed during implementation (2026-07-05)

Building the verifier settled the open algorithmic details empirically, each
validated against Apple-published attestation-bundle data (locally, per the
`security-pcc` license; none of that data is in this repository):

1. **Merkle scheme**: exactly RFC 9162 — leaf hash `SHA-256(0x00 || nodeBytes)`
   over the full `ChangeLogNodeV2` protobuf bytes, interior nodes
   `SHA-256(0x01 || left || right)`, `nodePosition` as 0-based leaf index,
   `LogHead.logSize` as tree size. Recomputed roots match `logHeadHash` from
   real signed log heads.
2. **Ticket canonicalization**: the `uniq` property's value is an OCTET STRING
   of concatenated 4-character tag codes (observed: `BNCH CEPO ECID snon srvn
   tstp uniq` — the list includes `uniq` itself). Every property
   `SEQUENCE { IA5String name-in-list, value }` has its value replaced with
   ASN.1 NULL. Crucially, the canonical ticket keeps only the manifest *body*
   (top-level SEQUENCE elements up to and including the first SET): the
   per-node signature and certificates are dropped — necessary, since they
   differ across nodes running identical software. With this rule, recomputed
   `Release` digests match the `dataHash` in real log leaves for both proxy
   and compute nodes.
3. **Signed log head**: the ECDSA-P256/SHA-256 signature is over the raw
   `SignedObject.object` bytes (the serialized `LogHead`). Verified with the
   production log public key served by the live `list_trees` researcher
   endpoint, whose SHA-256(SPKI) equals the `signingKeySPKIHash` in real
   bundles.
4. **Live researcher API**: requests are `POST` with
   `Content-Type: application/protobuf`; the earlier "2-byte responses" were
   simply `status: OK` replies to under-specified requests (missing
   `treeId`/range fields). `LogHeadRequest{version=1,treeId=2,revision=4
   (int64, -1=latest),requestUuid=5}` and
   `ListTreesRequest{version=1,requestUuid=2}` work unauthenticated in
   production; `ListTreesResponse` trees carry the root-signing public key
   (DER SPKI) directly.
5. **Cryptex selection for `Release`**: cryptex Image4 manifests are taken
   from sealed-hash slot `5C210D03-972B-433A-AEF7-E68A0249915B` (the SSR
   register documented in the Attestation Bundle appendix); salt and
   secure-config entries are not tickets; canonical tickets form a *set*
   (duplicates collapse; DER SET OF ordering).

## Research method and epistemic status

Research was performed 2026-07-04/05 via parallel web-research agents (five angles: report
format, transparency-log access, `security-pcc` repo + license, prior art, on-device
verification semantics) with an adversarial verification pass. Rate limits truncated part
of the adversarial pass (disclosed here for honesty); to compensate, every load-bearing
claim above was then **verified firsthand** on this machine: Apple's fixtures parsed
directly from a local clone of `security-pcc` at commit `e3b4584d`, the license read in
full, the endpoint constants grepped from Apple's client source, and the production
transparency-log endpoints probed live (KT init bag + `list_trees` + `log_head`, HTTP 200,
`application/protobuf`, 2026-07-04). Claims that could not be established are listed as
such above rather than assumed.

## Primary sources

- PCC Security Guide: [Verifiable Transparency](https://security.apple.com/documentation/private-cloud-compute/verifiabletransparency) ·
  [Release Transparency](https://security.apple.com/documentation/private-cloud-compute/releasetransparency) ·
  [Attested Request Handling](https://security.apple.com/documentation/private-cloud-compute/requesthandling) ·
  [Inspecting Releases](https://security.apple.com/documentation/private-cloud-compute/inspectingreleases) ·
  [Appendix: Apple Intelligence Report](https://security.apple.com/documentation/private-cloud-compute/appendix_appleintelligencereport) ·
  [Appendix: Attestation Bundle](https://security.apple.com/documentation/private-cloud-compute/appendix_attestationbundle) ·
  [Appendix: Transparency Log](https://security.apple.com/documentation/private-cloud-compute/appendix_transparencylog) ·
  [Release Notes](https://security.apple.com/documentation/private-cloud-compute/releasenotes)
- [apple/security-pcc](https://github.com/apple/security-pcc) (commit `e3b4584d`,
  2026-05-15) — reference only, per its license; notably
  `srd_tools/vre/pccvre/TransparencyLog/` and
  `srd_tools/vre/pccvre/Extensions/CloudAttestation.swift`
- Apple Security Research blog: [Private Cloud Compute](https://security.apple.com/blog/private-cloud-compute/) ·
  [Security research on PCC](https://security.apple.com/blog/pcc-security-research/)
- [Apple Support — Apple Intelligence and privacy on Mac](https://support.apple.com/guide/mac-help/apple-intelligence-and-privacy-mchlfc0d4779/mac)
- Secondary: [Eclectic Light Co on the report](https://eclecticlight.co/2024/10/29/check-writing-tools-using-air/),
  [Daring Fireball how-to](https://daringfireball.net/linked/2025/03/15/how-to-generate-a-report-of-apple-intelligence-requests-sent-to-private-cloud-compute),
  [viticci/fm-viewer](https://github.com/viticci/fm-viewer) (prior-art viewer, no verification)
