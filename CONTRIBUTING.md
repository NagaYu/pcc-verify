# Contributing to pcc-verify

Thanks for helping make Apple's PCC transparency commitment independently
checkable. Two rules below are non-negotiable; everything else is ordinary
open-source hygiene.

## Rule 1: no Apple-licensed material in this repository

Apple's `apple/security-pcc` repository (code, protobuf files, **test
fixtures**, docs inside the repo) is under Apple's "PRIVATE CLOUD COMPUTE
SOURCE CODE INTERNAL USE LICENSE AGREEMENT", which prohibits redistributing
any portion of it. Therefore:

- Never copy code, `.proto` definitions, fixture reports, or any other file
  from `security-pcc` into this repository — not even snippets in tests.
- Implement protocol behavior from Apple's *published documentation* (the
  [PCC Security Guide](https://security.apple.com/documentation/private-cloud-compute/))
  and cite the specific page in a comment.
- Test fixtures are synthesized in `tests/conftest.py` to match the documented
  formats. Real exported reports from your own device are fine for local
  testing but must not be committed (they may contain your prompts; see
  `.gitignore`).

## Rule 2: never fabricate a verdict

A `verified` verdict must mean every material check actually ran and passed.
If a check cannot run, the verdict is `incomplete` (or `not-verifiable` /
`unsupported`), with the reason stated. PRs that make the tool claim more
certainty than the checks establish will not be merged, however nice the UX.

## Development

```sh
uv sync            # install (Python >= 3.10)
uv run pytest      # unit tests — fully offline, synthetic fixtures
uv run ruff check src tests
uv run ruff format src tests
uv run mypy
```

### Network tests

Tests marked `network` talk to Apple's live transparency-log researcher
endpoints and are **deselected by default** (`addopts = -m 'not network'`).
Run them with:

```sh
uv run pytest -m network
```

They require internet access, may be rate-limited by Apple, and can break if
Apple evolves the researcher API — a failure here is a signal to investigate,
not necessarily a bug in your change. Core cross-referencing logic must stay
testable offline against the synthetic fixtures.

### Where things live

| Module | Responsibility |
|---|---|
| `report_parser.py` | Exported-report parsing, both bundle encodings |
| `verify.py` | Checks and verdicts (Merkle, release digest, signatures, expiry) |
| `transparency_log.py` | Live researcher-endpoint client (the only networking) |
| `format.py` | Terminal / JSON / Markdown output |
| `_protobuf.py`, `_der.py`, `_image4.py`, `_merkle.py` | Internal codecs, no Apple code |

### Validating against real data

The strongest validation is running the tool on a real export from your own
device (Settings → Privacy & Security → Apple Intelligence Report → Export
Activity — set the duration to 7 days first, or the export will likely be
empty). If verification fails on a real report, please open an issue with the
check name and detail text — but **do not attach the report itself** unless
you have reviewed it; it can contain your prompts and responses.
