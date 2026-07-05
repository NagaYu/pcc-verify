# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
adheres to [Semantic Versioning](https://semver.org/).

## [0.1.0] - 2026-07-05

Initial release — full verification shape (see `docs/FEASIBILITY.md`).

### Added

- Parser for the exported Apple Intelligence Report, covering both
  attestation-bundle encodings: embedded JSON (before OS 26.4) and
  Base64-encoded Protobuf (macOS/iOS/iPadOS 26.4 and later).
- Per-node cryptographic verification: Merkle inclusion-proof recomputation,
  release-digest recomputation from the bundle's own Image4 tickets
  (canonicalization per Apple's published scheme), signed-log-head ECDSA
  verification against Apple's published log keys, leaf-expiry check, and an
  online log-continuity check.
- Client for Apple's public transparency-log researcher endpoints (KT init
  bag discovery; list-trees, log-head, public-keys), restricted by an
  Apple-hosts allowlist. `--offline` disables all network access; `--keys` /
  `--save-keys` support pinned keys for fully offline verification.
- Honest verdict taxonomy: `verified`, `proof-invalid`, `incomplete`,
  `not-verifiable`, `unsupported` — plus on-device requests reported as
  having nothing to verify.
- Terminal, JSON, and Markdown output.
- `docs/FEASIBILITY.md`: the phase-0 research this design rests on.
