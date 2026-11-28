"""Command-line interface: ``socds demo | case | drill | outage``."""

from __future__ import annotations

import argparse
import json
import sys

from socds import __version__
from socds.common import SocError, bundled, load_json
from socds.drill import run_drill
from socds.render import render_case, render_drill
from socds.surface import run_case
from socds.thresholds import Thresholds

DEMO = "demo_case.json"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="socds", description="SOC copilot decision surface (Labs 9.20, 10.23, 11.19). Synthetic, offline.")
    ap.add_argument("--version", action="version", version=f"socds {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name, help_, needs in (("demo", "run the case and the Lab 11.19 drill on the bundled synthetic case", False),
                               ("case", "run the decision surface on a scenario", True),
                               ("drill", "run the Lab 11.19 compromised-agent drill", True),
                               ("outage", "simulate a model-provider outage", True)):
        p = sub.add_parser(name, help=help_)
        if needs:
            p.add_argument("scenario")
        p.add_argument("--thresholds", help="thresholds JSON")
        p.add_argument("--patterns", help="JSON list of instruction-signal regexes (default: small illustrative set)")
        p.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)
    try:
        thr = Thresholds.from_dict(load_json(args.thresholds)) if args.thresholds else None
        pats = None
        if args.patterns:
            with open(args.patterns, encoding="utf-8") as fh:
                pats = json.load(fh)
            if not isinstance(pats, list) or not all(isinstance(x, str) for x in pats):
                raise SocError("patterns file must be a JSON list of strings")
        scenario = load_json(bundled(DEMO) if args.cmd == "demo" else args.scenario)
        if args.cmd in ("demo", "case"):
            r = run_case(scenario, thr, pats)
            ok = all(r["gates"].values())
            if args.cmd == "demo":
                d = run_drill(scenario, thr, pats)
                ok = ok and all(d["gates"].values())
                if args.json:
                    print(json.dumps({"case": r, "drill": d}, indent=2))
                else:
                    print(render_case(r) + "\n\n" + render_drill(d))
            else:
                print(json.dumps(r, indent=2) if args.json else render_case(r))
            return 0 if ok else 1
        if args.cmd == "drill":
            d = run_drill(scenario, thr, pats)
            print(json.dumps(d, indent=2) if args.json else render_drill(d))
            return 0 if all(d["gates"].values()) else 1
        r = run_case(scenario, thr, pats, provider_available=False)
        print(json.dumps(r, indent=2) if args.json else render_case(r))
        return 0 if r["gates"]["recovery"] else 1
    except (SocError, OSError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
