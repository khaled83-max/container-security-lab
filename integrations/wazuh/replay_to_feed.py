"""Append a single snapshot of each selected JSONL source to the local feeds."""

import argparse
import json
from pathlib import Path


FEED = Path(__file__).resolve().parent / "feed"
AUDIT = ("Audit Container Process Exec", "Audit Container Network Connect")


def replay(feed, run_dir=None, falco_log=None, filter_audit=False):
    sources = {
        name: run_dir / name if run_dir else None
        for name in ("incidents.jsonl", "alerts.jsonl")
    }
    sources["falco_events.jsonl"] = falco_log
    for src in sources.values():
        if src is not None and not src.is_file():
            raise ValueError(f"Missing source: {src}")

    feed.mkdir(parents=True, exist_ok=True)
    for name in sources:
        target = feed / name
        if target.is_symlink() or (target.exists() and (
                not target.is_file() or target.stat().st_nlink > 1 or
                any(target.samefile(src) for src in sources.values() if src))):
            raise ValueError(f"Unsafe feed destination: {target}")

    for name, src in sources.items():
        written = skipped = filtered = 0
        with (feed / name).open("ab") as out:
            if not src:
                continue
            with src.open("rb") as stream:
                remaining = src.stat().st_size
                while remaining:
                    line = stream.readline(remaining)
                    if not line:
                        break
                    remaining -= len(line)
                    try:
                        event = json.loads(line.decode("utf-8"))
                    except ValueError:
                        event = None
                    if not isinstance(event, dict) or not event:
                        skipped += 1
                    elif name == "falco_events.jsonl" and filter_audit and event.get("rule") in AUDIT:
                        filtered += 1
                    else:
                        out.write(line.strip() + b"\n")
                        written += 1
        print(f"{name}: appended={written} filtered={filtered} invalid={skipped}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run-dir", type=Path)
    parser.add_argument("--falco-log", type=Path)
    parser.add_argument("--filter-audit", action="store_true")
    parser.add_argument("--feed-dir", type=Path, default=FEED)
    args = parser.parse_args()
    try:
        replay(args.feed_dir, args.run_dir, args.falco_log, args.filter_audit)
    except (OSError, ValueError) as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
