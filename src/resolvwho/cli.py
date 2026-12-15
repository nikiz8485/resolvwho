import argparse
import json
import sys

from . import __version__, probe, report, route

COMMANDS = ("status", "route", "snapshot")


def _parser():
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--facts", metavar="FILE", help="use a snapshot instead of probing the live system")
    common.add_argument("--root", default="/", help=argparse.SUPPRESS)
    p = argparse.ArgumentParser(prog="resolvwho", description="Explain who owns DNS on this Linux host.")
    p.add_argument("--version", action="version", version="resolvwho " + __version__)
    sub = p.add_subparsers(dest="cmd")
    s = sub.add_parser("status", parents=[common], help="owner summary and findings (default)")
    s.add_argument("--json", action="store_true")
    s.add_argument("--fail-on", choices=("error", "warn"), default="warn")
    r = sub.add_parser("route", parents=[common], help="explain where a domain would be sent")
    r.add_argument("domain")
    r.add_argument("--json", action="store_true")
    r.add_argument("--query", action="store_true", help="send a real A query to each candidate server")
    n = sub.add_parser("snapshot", parents=[common], help="write Facts as JSON")
    n.add_argument("--redact", action="store_true", help="replace IPs and domain labels")
    n.add_argument("-o", "--output", metavar="FILE")
    return p


def _facts(args):
    if args.facts:
        with open(args.facts, encoding="utf-8") as fh:
            f = json.load(fh)
        if not isinstance(f, dict):
            raise ValueError("facts file must contain a JSON object")
        return f
    return probe.collect(args.root)


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or (argv[0] not in COMMANDS and argv[0] not in ("-h", "--help", "--version")):
        argv.insert(0, "status")
    args = _parser().parse_args(argv)
    try:
        f = _facts(args)
        if args.cmd == "snapshot":
            out = report.dumps(probe.redact(f) if args.redact else f) + "\n"
            if args.output:
                with open(args.output, "w", encoding="utf-8") as fh:
                    fh.write(out)
            else:
                sys.stdout.write(out)
            return 0
        if args.cmd == "route":
            res = route.explain(f, args.domain)
            if args.query:
                route.run_queries(res)
            print(report.dumps(res) if args.json else report.render_route(res))
            return 0
        if args.json:
            print(report.dumps(report.status_dict(f)))
        else:
            print(report.render_status(f))
        sev = {x.severity for x in report.analysis(f)["findings"]}
        bad = {"error"} if args.fail_on == "error" else {"error", "warn"}
        return 1 if sev & bad else 0
    except (OSError, ValueError, KeyError, TypeError) as e:
        print("resolvwho: error: %s" % e, file=sys.stderr)
        return 2
