import copy
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(os.path.dirname(HERE), "src")
if SRC not in sys.path:
    sys.path.insert(0, SRC)

from resolvwho import probe  # noqa: E402

FIXTURES = os.path.join(HERE, "fixtures")
NAMES = ["ubuntu-resolved-stub", "nm-overwrites", "tailscale-split",
         "wireguard-catchall", "wsl-generated", "plain-static"]


def fixture_runner(name):
    def run(args):
        p = os.path.join(FIXTURES, name, "cmds", "_".join(args) + ".txt")
        try:
            with open(p, encoding="utf-8") as f:
                return f.read()
        except OSError:
            return None
    return run


def fixture_facts(name):
    return probe.collect(os.path.join(FIXTURES, name, "root"), fixture_runner(name))


def snapshot_path(name):
    return os.path.join(FIXTURES, name, "facts.json")


def variant(name, **changes):
    """Copy of a fixture's facts with dotted-path overrides, e.g. {"resolved.active": False}."""
    f = copy.deepcopy(fixture_facts(name))
    for path, val in changes.items():
        parts = path.split("__")
        d = f
        for p in parts[:-1]:
            d = d[p]
        d[parts[-1]] = val
    return f


if __name__ == "__main__":  # regenerate committed snapshots
    for n in NAMES:
        with open(snapshot_path(n), "w", encoding="utf-8") as fh:
            fh.write(json.dumps(fixture_facts(n), indent=2) + "\n")
