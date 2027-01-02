#!/usr/bin/env bash
# The design docs hold together: links and anchors resolve, ids are defined once and exist when
# cited, pages stay short, every diagram and badge is used, and every spec named is pinned.
set -euo pipefail
cd "$(dirname "$0")/.."

python3 -I - <<'PY'
import collections, pathlib, re, sys

LIMIT = 120
docs = pathlib.Path("docs")
pages = sorted(docs.rglob("*.md"))
tops = [pathlib.Path(p) for p in ("README.md", "AGENTS.md", "SECURITY.md", "CONTRIBUTING.md")]
bad = []

manifests = "\n".join(p.read_text() for p in pathlib.Path("references").glob("*.pkl"))
by_source = {u: i for i, u in re.findall(r'^  \["([^"]+)"\] \{.*?source = "([^"]+)"', manifests, flags=re.M | re.S)}
level = dict(re.findall(r'^  \["([^"]+)"\] \{.*?level = "(\w+)"', manifests, flags=re.M | re.S))

def prose(text):
    return re.sub(r"```.*?```", "", text, flags=re.S)

def anchors(path):
    out = set(re.findall(r'<a id="([^"]+)"', path.read_text()))
    for h in re.findall(r"^#+ (.+)$", prose(path.read_text()), flags=re.M):
        h = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", h).lower()
        out.add(re.sub(r"[^\w\- ]", "", h).strip().replace(" ", "-"))
    return out

defined, cited, linked, named = collections.defaultdict(list), [], set(), set()
for page in pages + tops:
    text = page.read_text()
    body = prose(text)
    if page in pages and (n := text.count("\n")) > LIMIT:
        bad.append(f"{page}: {n} lines, over {LIMIT}")
    targets = re.findall(r"\]\(([^)\s]+)\)", body) + re.findall(r'(?:src|srcset|href)="([^"]+)"', body)
    for t in targets:
        if re.match(r"[a-z]+:", t):
            named.add(by_source.get(t))
            continue
        path, _, anchor = t.partition("#")
        dest = (page.parent / path).resolve() if path else page.resolve()
        if not dest.exists():
            bad.append(f"{page}: broken link {t}")
            continue
        linked.add(dest)
        if anchor and dest.suffix == ".md" and anchor not in anchors(dest):
            bad.append(f"{page}: no such heading {t}")
    if page in pages:
        for i in re.findall(r"\*\*([A-Z]{3}\.\d+)\*\*", body):
            defined[i].append(page)
        cited += [(page, i) for i in re.findall(r"\b([A-Z]{3}\.\d+)\b", body)]
    for m in re.finditer(r"\bRFCs? ?(\d{3,5}(?:(?:, | and |/)\d{3,5}\b)*)", body):
        for num in re.findall(r"\d+", m[1]):
            named.add(f"rfc{num}")
            if f"rfc{num}" not in level:
                bad.append(f"{page}: RFC {num} isn't pinned in references/")

prefixes = {i[:3] for i in defined}
for i, where in defined.items():
    if len(where) > 1:
        bad.append(f"{i}: defined {len(where)} times ({', '.join(map(str, where))})")
for page, i in cited:
    if i not in defined and i[:3] in prefixes:
        bad.append(f"{page}: {i} is cited but not defined")
for f in [*docs.glob("diagrams/*.svg"), *docs.glob("badges/*.svg")]:
    if f.resolve() not in linked:
        bad.append(f"{f}: no page shows it")
for f in linked:
    if f.is_relative_to(pathlib.Path("references").resolve()):
        named.add(f.stem)
for sid, lv in sorted(level.items()):
    if sid not in named and lv in ("required", "recommended", "optional"):
        bad.append(f"references: {sid} ({lv}) isn't cited by any page")

print("\n".join(bad) or f"docs: {len(pages)} pages, {len(defined)} ids, all consistent")
sys.exit(1 if bad else 0)
PY
