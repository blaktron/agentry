#!/usr/bin/env python3
"""The runner page's exit-class table is the CLI's own table.

  exit-classes.py [--source PATH_OR_URL]           check, exit 1 when they differ
  exit-classes.py --write [--source PATH_OR_URL]   rewrite the table in the page
  exit-classes.py --self-test                      the check fails when it should

The CLI keeps one table of what a run's exit code means and prints it in
`agentry run --help`, the report of a failed run and the result envelope. It
publishes the same table as exit-classes.json, which this reads from the
CLI's development branch unless --source names another file. Stdlib only.
"""
import argparse
import json
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

PAGE = Path(__file__).resolve().parents[2] / "docs/runner.md"
SOURCE = "https://raw.githubusercontent.com/blaktron/agentry-cli/dev/pkg/runner/receipt/exit-classes.json"
BEGIN = "<!-- exit-classes: generated from the CLI's exit-classes.json by scripts/docs/exit-classes.py; do not edit -->"
END = "<!-- /exit-classes -->"


def read_source(source: str) -> str:
    if not source.startswith("https://"):
        return Path(source).read_text(encoding="utf-8")
    for attempt in range(5):
        try:
            with urllib.request.urlopen(source, timeout=20) as r:
                return r.read().decode("utf-8")
        except (urllib.error.URLError, TimeoutError) as e:
            if attempt == 4:
                raise SystemExit(f"exit-classes: could not read {source}: {e}")
            time.sleep(2 ** attempt)
    raise AssertionError("unreachable")


def table(raw: str) -> str:
    rows = ["| Code | `exitClass` | What it means | Does the same run again help? |", "|---|---|---|---|"]
    for c in json.loads(raw)["exitClasses"]:
        if c["code"] == 0:
            again = "—"
        else:
            again = "often" if c["retryLikelyHelps"] else "no"
        rows.append(f"| `{c['code']}` | `{c['name']}` | {c['meaning']} | {again} |")
    return "\n".join(rows)


def with_table(page: str, body: str) -> str:
    if page.count(BEGIN) != 1 or page.count(END) != 1:
        raise SystemExit(f"exit-classes: {PAGE.name} must hold the two markers once each")
    head, rest = page.split(BEGIN)
    _, tail = rest.split(END)
    return f"{head}{BEGIN}\n\n{body}\n\n{END}{tail}"


def self_test() -> int:
    one = {"code": 14, "name": "harness", "meaning": "the harness failed", "retryLikelyHelps": True}
    page = with_table(f"before\n{BEGIN}{END}\nafter\n", table(json.dumps({"exitClasses": [one]})))
    cases = {
        "the same table": (one, True),
        "another meaning": ({**one, "meaning": "something else"}, False),
        "another retry hint": ({**one, "retryLikelyHelps": False}, False),
        "another name": ({**one, "name": "model"}, False),
    }
    bad = [name for name, (c, same) in cases.items() if (with_table(page, table(json.dumps({"exitClasses": [c]}))) == page) != same]
    if not (page.startswith("before\n") and page.endswith("\nafter\n")):
        bad.append("the text around the table")
    for name in bad:
        print(f"exit-classes self-test: wrong on {name}")
    print("exit-classes self-test: " + ("FAILED" if bad else "PASSED"))
    return 1 if bad else 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--source", default=SOURCE)
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    if args.self_test:
        return self_test()
    page = PAGE.read_text(encoding="utf-8")
    want = with_table(page, table(read_source(args.source)))
    if want == page:
        print("exit-classes: docs/runner.md holds the CLI's table")
        return 0
    if args.write:
        PAGE.write_text(want, encoding="utf-8")
        print("exit-classes: rewrote the table in docs/runner.md")
        return 0
    print("exit-classes: the table in docs/runner.md differs from the CLI's; run scripts/docs/exit-classes.py --write and read what changed")
    return 1


if __name__ == "__main__":
    sys.exit(main())
