#!/usr/bin/env bash
# The standards in references/, pinned by references/<area>.pkl.
#   (no argument)  fetch what's missing, then check everything
#   --check        offline: every vendored file matches its sha256, and no file is unpinned
#   --outdated     online: report specs that something newer has replaced or updated
set -euo pipefail
cd "$(dirname "$0")/.."

mode="${1:-fetch}"
manifests=()
for f in references/*.pkl; do [[ "$f" == references/Spec.pkl ]] || manifests+=("$f"); done
json="$(pkl eval --module-output-separator ',' "${manifests[@]}")"

MODE="$mode" python3 -I - <<PY
import concurrent.futures as cf, hashlib, json, os, pathlib, re, sys, urllib.request
import xml.etree.ElementTree as ET

mode = os.environ["MODE"]
root = pathlib.Path("references")
areas = json.loads(r'''[$json]''')
specs = {}
problems = []
for a in areas:
    for sid, s in a["specs"].items():
        if sid in specs:
            problems.append(f"{sid}: pinned in two areas")
        specs[sid] = s

def get(url):
    req = urllib.request.Request(url, headers={"User-Agent": "spec-pin/1"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.read()

if mode == "--outdated":
    ns = {"r": "https://www.rfc-editor.org/rfc-index"}
    index = ET.fromstring(get("https://www.rfc-editor.org/rfc-index.xml"))
    rfcs = {e.find("r:doc-id", ns).text: e for e in index.findall("r:rfc-entry", ns)}
    def rel(e, kind):
        return {"rfc" + x.text[3:].lstrip("0") for x in e.findall(f"r:{kind}/r:doc-id", ns)}
    def draft(sid):
        name, rev = sid.rsplit("-", 1)
        o = json.loads(get(f"https://datatracker.ietf.org/api/v1/doc/document/?name={name}&format=json"))["objects"][0]
        out = [] if o["rev"] == rev else [f"{sid}: now at -{o['rev']}"]
        if any(st.rstrip("/").endswith("/state/3") for st in o["states"]):
            out.append(f"{sid}: published as an RFC")
        return out
    news = []
    for sid, s in specs.items():
        if m := re.fullmatch(r"rfc(\d+)", sid):
            e = rfcs[f"RFC{int(m[1]):04d}"]
            by = rel(e, "obsoleted-by")
            if by and not s["keptBecause"]:
                news.append(f"{sid}: obsoleted by {', '.join(sorted(by))}")
            if new := rel(e, "updated-by") - set(s["updatedBy"]):
                news.append(f"{sid}: also updated by {', '.join(sorted(new))}")
    with cf.ThreadPoolExecutor(6) as pool:
        for out in pool.map(draft, [s for s in specs if s.startswith("draft-")]):
            news += out
    print("\n".join(news) or "references: nothing newer")
    sys.exit(0)

if mode == "fetch":
    def fetch(s):
        path = root / s["file"]
        if path.exists():
            return
        data = get(s["source"])
        if hashlib.sha256(data).hexdigest() != s["sha256"]:
            problems.append(f"{s['source']}: what's served no longer matches its sha256")
            return
        path.parent.mkdir(exist_ok=True)
        path.write_bytes(data)
    with cf.ThreadPoolExecutor(8) as pool:
        list(pool.map(fetch, [s for s in specs.values() if s["file"]]))
elif mode != "--check":
    sys.exit(f"references: unknown argument {mode}")

pinned = set()
for sid, s in specs.items():
    if not s["file"]:
        continue
    path = root / s["file"]
    pinned.add(path)
    if not path.is_file():
        problems.append(f"{path}: missing; run \`mise run references\`")
    elif hashlib.sha256(path.read_bytes()).hexdigest() != s["sha256"]:
        problems.append(f"{path}: doesn't match its sha256")
for path in root.rglob("*"):
    if path.is_file() and path not in pinned and path.suffix != ".pkl" and path.name != "NOTICE":
        problems.append(f"{path}: not pinned by any manifest")
print("\n".join(problems) or f"references: {len(specs)} specs, {len(pinned)} vendored, all match")
sys.exit(1 if problems else 0)
PY
