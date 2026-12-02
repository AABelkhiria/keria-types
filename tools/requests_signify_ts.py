"""Collects the request bodies signify-ts sends from the signify-rs client fixtures.

Every ``fixtures/client-*/v1.json`` of ``signify-client`` records calls the pinned signify-ts made
against a recording transport: method, path and the body text exactly as signify-ts wrote it. This
script gathers each distinct body under the KERIA route it was sent to, so the request records can
be checked against what a real client sends. Run from the repository root, naming the checkout of
signify-rs:

    python3 tools/requests_signify_ts.py ../signify-rs --write   # or --check
"""

import json
import pathlib
import re
import sys

GENERATED_ON = "2026-12-02"
FIXTURES = "crates/signify-client/fixtures"

# KERIA's routes that take a body, most specific first. `{name}` may hold slashes: signify-ts
# does not escape an alias.
ROUTES = [
    ("POST", r"/boot", "POST /boot"),
    ("PUT", r"/agent/[^/]+\?type=ixn", "PUT /agent/{caid}?type=ixn"),
    ("PUT", r"/agent/[^/]+", "PUT /agent/{caid}"),
    ("POST", r"/identifiers", "POST /identifiers"),
    ("POST", r"/identifiers/.+/events", "POST /identifiers/{name}/events"),
    ("POST", r"/identifiers/.+/endroles", "POST /identifiers/{name}/endroles"),
    ("POST", r"/identifiers/.+/locschemes", "POST /identifiers/{name}/locschemes"),
    ("POST", r"/identifiers/.+/registries", "POST /identifiers/{name}/registries"),
    ("PUT", r"/identifiers/.+/registries/.+", "PUT /identifiers/{name}/registries/{registry}"),
    ("POST", r"/identifiers/.+/credentials", "POST /identifiers/{name}/credentials"),
    ("DELETE", r"/identifiers/.+/credentials/.+", "DELETE /identifiers/{name}/credentials/{said}"),
    ("POST", r"/identifiers/.+/delegation", "POST /identifiers/{name}/delegation"),
    ("POST", r"/identifiers/.+/exchanges", "POST /identifiers/{name}/exchanges"),
    ("POST", r"/identifiers/.+/multisig/request", "POST /identifiers/{name}/multisig/request"),
    ("POST", r"/identifiers/.+/multisig/join", "POST /identifiers/{name}/multisig/join"),
    ("POST", r"/identifiers/.+/ipex/(admit|grant|apply|offer|agree)", "POST /identifiers/{name}/ipex/{verb}"),
    ("PUT", r"/identifiers/.+", "PUT /identifiers/{name}"),
    ("POST", r"/oobis", "POST /oobis"),
    ("POST", r"/queries", "POST /queries"),
    ("POST", r"/credentials/query", "POST /credentials/query"),
    ("POST", r"/challenges_verify/.+", "POST /challenges_verify/{source}"),
    ("PUT", r"/challenges_verify/.+", "PUT /challenges_verify/{source}"),
    ("POST", r"/contacts/.+", "POST /contacts/{prefix}"),
    ("PUT", r"/contacts/.+", "PUT /contacts/{prefix}"),
]


def route(method, path):
    path = re.sub(r"^https?://[^/]+", "", path)
    for verb, pattern, name in ROUTES:
        if verb == method and re.fullmatch(pattern, path):
            return name
    return None


def requests(node, pointer, found):
    if isinstance(node, dict):
        body = node.get("body")
        target = node.get("path", node.get("url"))
        if isinstance(node.get("method"), str) and isinstance(target, str) and isinstance(body, str) and body:
            found.append((pointer, node["method"], target, body))
        for key, value in node.items():
            requests(value, f"{pointer}/{key}", found)
    elif isinstance(node, list):
        for index, value in enumerate(node):
            requests(value, f"{pointer}/{index}", found)


def main():
    arguments = [argument for argument in sys.argv[1:] if not argument.startswith("--")]
    if len(arguments) != 1:
        raise SystemExit("usage: requests_signify_ts.py <signify-rs checkout> [--write|--check]")
    families = sorted((pathlib.Path(arguments[0]) / FIXTURES).glob("client-*/v1.json"))
    cases, unrouted, seen, pins = [], [], set(), {}
    for family in families:
        fixture = json.loads(family.read_text(encoding="utf-8"))
        if "reference_sha" in fixture:
            pins[family.parent.name] = fixture["reference_sha"]
        found = []
        requests(fixture, "", found)
        for pointer, method, target, body in found:
            name = route(method, target)
            if name is None:
                unrouted.append({"family": family.parent.name, "method": method, "path": target})
                continue
            json.loads(body)
            if (name, body) in seen:
                continue
            seen.add((name, body))
            cases.append({"route": name, "family": family.parent.name, "pointer": pointer, "method": method,
                          "path": target, "body": body})
    cases.sort(key=lambda case: (case["route"], case["family"], case["pointer"]))
    shas = sorted(set(pins.values()))
    fixture = {
        "schema_version": 1,
        "upstream": "https://github.com/WebOfTrust/signify-ts.git",
        "reference_shas": shas,
        "generated_on": GENERATED_ON,
        "sources": [f"signify-rs {FIXTURES}/{family.parent.name}/v1.json" for family in families],
        "routes": sorted({case["route"] for case in cases}),
        "cases": cases,
        "unrouted": sorted({(entry["method"], re.sub(r"^https?://[^/]+", "", entry["path"])) for entry in unrouted}),
    }
    output = pathlib.Path(__file__).resolve().parents[1] / "fixtures" / "requests-signify-ts" / "v1.json"
    rendered = json.dumps(fixture, indent=2, ensure_ascii=False) + "\n"
    if "--check" in sys.argv:
        if output.read_text(encoding="utf-8") != rendered:
            raise SystemExit("requests-signify-ts fixture is stale; run with --write")
    elif "--write" in sys.argv:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)


if __name__ == "__main__":
    main()
