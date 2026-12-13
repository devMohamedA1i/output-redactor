"""CLI for agent-output-redactor."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .core import StreamingRedactor


def build_parser():
    p = argparse.ArgumentParser(
        prog="agent-output-redactor", description="Stream-redact PII and secrets reversibly."
    )
    p.add_argument("input", nargs="?", default="-", help="text file, or - for stdin")
    p.add_argument("--holdback", type=int, default=64)
    p.add_argument("--chunk-size", type=int, default=4096)
    p.add_argument("--vault", type=Path, help="write vault JSON here")
    p.add_argument("--restore", action="store_true", help="restore tokens using --vault")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        text = (
            sys.stdin.read() if args.input == "-" else Path(args.input).read_text(encoding="utf-8")
        )
        if args.restore:
            vault = json.loads(Path(args.vault).read_text(encoding="utf-8")) if args.vault else {}
            out = text
            for token, original in sorted(vault.items(), key=lambda item: -len(item[0])):
                out = out.replace(token, original)
            sys.stdout.write(out)
            return 0
        redactor = StreamingRedactor(args.holdback)
        parts = []
        for start in range(0, len(text), max(1, args.chunk_size)):
            parts.append(redactor.feed(text[start : start + args.chunk_size]))
        parts.append(redactor.flush())
        sys.stdout.write("".join(parts))
        if args.vault:
            args.vault.write_text(json.dumps(redactor.vault, indent=2), encoding="utf-8")
        return 0
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
