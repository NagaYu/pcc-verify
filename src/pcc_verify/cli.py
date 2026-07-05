"""Command-line interface.

Usage:
    pcc-verify Apple_Intelligence_Report.json
    pcc-verify report.json --offline
    pcc-verify report.json --json out.json --markdown out.md --verbose
    pcc-verify report.json --save-keys keys.json      # pin keys for offline use
    pcc-verify report.json --offline --keys keys.json

Exit codes: 0 = completed (whatever the verdicts), 1 = at least one
``proof-invalid`` verdict, 2 = could not run (bad input, network failure).
"""

from __future__ import annotations

import argparse
import base64
import json
import sys
from pathlib import Path

from . import __version__
from . import format as output_format
from .report_parser import ReportParseError, parse_report_file
from .transparency_log import TransparencyLogClient, TransparencyLogError
from .verify import NodeVerdict, TrustedKeys, verify_report

__all__ = ["main"]


def _load_keys_file(path: Path) -> TrustedKeys:
    """Load pinned log public keys: JSON list of base64 DER SPKIs."""
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, list):
        raise ValueError("keys file must be a JSON list of base64 SPKIs")
    return TrustedKeys([base64.b64decode(item) for item in data])


def _save_keys_file(path: Path, keys: TrustedKeys) -> None:
    path.write_text(
        json.dumps([base64.b64encode(s).decode() for s in keys.spkis], indent=2) + "\n",
        encoding="utf-8",
    )


def _merge_keys(existing: TrustedKeys | None, fetched: TrustedKeys) -> TrustedKeys:
    if existing is None or len(existing) == 0:
        return fetched
    return TrustedKeys(existing.spkis + fetched.spkis)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="pcc-verify",
        description=(
            "Check the Private Cloud Compute requests in your exported Apple "
            "Intelligence Report against Apple's public transparency log. Your report "
            "never leaves this machine; the only network access is to Apple's "
            "transparency-log endpoints (disable even that with --offline)."
        ),
    )
    parser.add_argument("report", help="path to the exported Apple_Intelligence_Report.json")
    parser.add_argument(
        "--offline",
        action="store_true",
        help="make no network requests at all (signature and continuity checks are "
        "skipped unless --keys is given)",
    )
    parser.add_argument(
        "--keys",
        type=Path,
        metavar="FILE",
        help="pinned log public keys (JSON list of base64 DER SPKIs) for offline "
        "signature verification; create one with --save-keys",
    )
    parser.add_argument(
        "--save-keys",
        type=Path,
        metavar="FILE",
        help="after fetching Apple's current log keys, save them for later --keys use",
    )
    parser.add_argument("--json", type=Path, metavar="FILE", help="write JSON results")
    parser.add_argument("--markdown", type=Path, metavar="FILE", help="write Markdown results")
    parser.add_argument(
        "-v", "--verbose", action="store_true", help="show per-request check details"
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    args = parser.parse_args(argv)

    if args.offline and args.save_keys:
        print(
            "error: --save-keys fetches Apple's current log keys over the network, "
            "which --offline disables; drop one of the two flags",
            file=sys.stderr,
        )
        return 2

    try:
        report = parse_report_file(args.report)
    except ReportParseError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    keys: TrustedKeys | None = None
    current_log_heads = None
    if args.keys:
        try:
            keys = _load_keys_file(args.keys)
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            print(f"error: cannot load --keys file: {exc}", file=sys.stderr)
            return 2

    live_keys_fetched = False
    live_log_reachable = False
    if not args.offline:
        client = TransparencyLogClient()
        try:
            fetched = TrustedKeys(client.public_key_spkis())
            keys = _merge_keys(keys, fetched)
            live_keys_fetched = True
        except TransparencyLogError as exc:
            print(
                f"warning: could not fetch live log public keys ({exc}); "
                "signature checks will rely only on any --keys file provided",
                file=sys.stderr,
            )
        try:
            current_log_heads = client.current_pcc_log_heads()
            live_log_reachable = True
        except TransparencyLogError as exc:
            print(
                f"warning: could not fetch the live transparency log ({exc}); "
                "log-continuity checks will be skipped",
                file=sys.stderr,
            )
        if args.save_keys:
            if keys is not None and len(keys) > 0:
                try:
                    _save_keys_file(args.save_keys, keys)
                except OSError as exc:
                    print(f"warning: could not save keys: {exc}", file=sys.stderr)
            else:
                print(
                    "warning: --save-keys requested but no keys were available to save",
                    file=sys.stderr,
                )

    # "online" reflects whether ANY live network step actually informed this run —
    # a partial fetch (e.g. keys fetched but log heads unreachable) must never be
    # reported as "offline", since that would understate what was actually checked.
    online = live_keys_fetched or live_log_reachable
    result = verify_report(report, keys, current_log_heads, online=online)

    print(output_format.to_terminal(result, verbose=args.verbose))
    if args.json:
        try:
            args.json.write_text(output_format.dumps_json(result) + "\n", encoding="utf-8")
        except OSError as exc:
            print(f"error: cannot write {args.json}: {exc}", file=sys.stderr)
            return 2
    if args.markdown:
        try:
            args.markdown.write_text(output_format.to_markdown(result) + "\n", encoding="utf-8")
        except OSError as exc:
            print(f"error: cannot write {args.markdown}: {exc}", file=sys.stderr)
            return 2

    counts = result.counts()
    if counts[NodeVerdict.PROOF_INVALID.value]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
