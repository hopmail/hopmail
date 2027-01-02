#!/usr/bin/env bash
# The crates stay layered: each one depends only on crates in strictly lower layers.
#
# A crate says where it stands in its own Cargo.toml:
#
#   [package.metadata.hopmail]
#   layer = 3                      # or "any" (may use everything; nothing uses it),
#                                  # or "standalone" (uses no crate here, even in tests)
#   used-by = ["hopmail-server"]   # optional: the only crates, "any" aside, that may depend on it
#
# Development and build dependencies count like any other. A published crate never depends on an
# unpublished one.
#
#   scripts/layers.sh               check this workspace
#   scripts/layers.sh --self-test   check the rules themselves, on small graphs
set -euo pipefail
cd "$(dirname "$0")/.."

python3 -I - "$@" <<'PY'
import json, subprocess, sys


def problems(packages):
    """What's wrong with the workspace's packages, as `cargo metadata` gives them."""
    out = []
    layers, users = {}, {}
    for p in packages:
        name, own = p["name"], (p.get("metadata") or {}).get("hopmail") or {}
        layer = own.get("layer")
        if layer not in ("any", "standalone") and (type(layer) is not int or layer < 0):
            out.append(f"{name}: no layer in [package.metadata.hopmail]")
            layer = None
        layers[name], users[name] = layer, own.get("used-by")
        out += [f"{name}: unknown key `{k}` in [package.metadata.hopmail]" for k in own.keys() - {"layer", "used-by"}]
    published = {p["name"]: p.get("publish") != [] for p in packages}

    for name, used_by in users.items():
        out += [f"{name}: `used-by` names `{u}`, which isn't a crate here" for u in used_by or [] if u not in layers]
    for p in packages:
        name, mine = p["name"], layers[p["name"]]
        for dep in sorted({d["name"] for d in p["dependencies"] if d.get("path")}):
            edge = f"{name} -> {dep}"
            if dep not in layers:
                out.append(f"{edge}: not a crate of this workspace")
                continue
            theirs = layers[dep]
            if published[name] and not published[dep]:
                out.append(f"{edge}: a published crate depends on an unpublished one")
            if mine is None or theirs is None:
                continue
            if mine == "standalone":
                out.append(f"{edge}: {name} is standalone")
            elif theirs == "any":
                out.append(f"{edge}: nothing may depend on {dep}")
            elif mine == "any":
                continue
            elif theirs == "standalone":
                out.append(f"{edge}: {dep} is standalone")
            elif theirs >= mine:
                out.append(f"{edge}: layer {mine} depends on layer {theirs}, which isn't lower")
            elif users[dep] is not None and name not in users[dep]:
                out.append(f"{edge}: only {', '.join(users[dep])} may depend on {dep}")
    return out


def self_test():
    def crate(name, layer, deps=(), publish=(), used_by=None, kind=None):
        own = {"layer": layer} | ({"used-by": used_by} if used_by is not None else {})
        return {
            "name": name,
            "publish": None if publish is None else list(publish),
            "metadata": {"hopmail": own},
            "dependencies": [{"name": d, "path": f"/{d}", "kind": kind} for d in deps]
            + [{"name": "serde", "kind": None}],
        }

    low, mid = crate("low", 0, publish=None), crate("mid", 1, ["low"], used_by=["top"])
    good = [low, mid, crate("top", 2, ["low", "mid"]), crate("alone", "standalone"), crate("tests", "any", ["top", "mid", "alone"])]
    cases = [
        ("a layered graph", good, []),
        ("sideways", [low, crate("a", 1), crate("b", 1, ["a"])], ["b -> a: layer 1 depends on layer 1"]),
        ("upward", [crate("low", 0, ["a"]), crate("a", 1)], ["low -> a: layer 0 depends on layer 1"]),
        ("upward in tests only", [crate("low", 0, ["a"], kind="dev"), crate("a", 1)], ["low -> a: layer 0 depends on layer 1"]),
        ("published on unpublished", [crate("a", 0), crate("b", 1, ["a"], publish=None)], ["b -> a: a published crate"]),
        ("not among its users", [low, mid, crate("top", 2), crate("other", 2, ["mid"])], ["other -> mid: only top"]),
        ("a user that doesn't exist", [crate("a", 0, used_by=["gone"])], ["a: `used-by` names `gone`"]),
        ("standalone with a dependency", [low, crate("alone", "standalone", ["low"], kind="dev")], ["alone -> low: alone is standalone"]),
        ("a dependency on a standalone crate", [crate("alone", "standalone"), crate("a", 1, ["alone"])], ["a -> alone: alone is standalone"]),
        ("a dependency on the tests", [crate("tests", "any"), crate("a", 1, ["tests"])], ["a -> tests: nothing may"]),
        ("no layer", [{"name": "a", "publish": [], "metadata": None, "dependencies": []}], ["a: no layer"]),
        ("a misspelt layer", [crate("a", "3")], ["a: no layer"]),
    ]
    bad = 0
    for what, packages, want in cases:
        got = problems(packages)
        if len(got) != len(want) or not all(g.startswith(w) for g, w in zip(got, want)):
            print(f"layers: self-test `{what}`: wanted {want}, got {got}")
            bad += 1
    print(f"layers: {len(cases) - bad} of {len(cases)} self-tests passed")
    return bad


if sys.argv[1:] == ["--self-test"]:
    sys.exit(1 if self_test() else 0)
if sys.argv[1:]:
    sys.exit("usage: scripts/layers.sh [--self-test]")

packages = json.loads(subprocess.check_output(
    ["cargo", "metadata", "--format-version", "1", "--locked", "--no-deps"]))["packages"]
found = problems(packages)
for line in found:
    print(f"layers: {line}")
if found:
    sys.exit(1)
print(f"layers: {len(packages)} crates, all layered")
PY
