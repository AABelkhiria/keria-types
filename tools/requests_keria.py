"""Records which request fields the pinned KERIA requires.

Each probe opens a fresh agent, sends one body to one admin or boot route, and records the answer.
A probe set is one baseline body and its variants: each field removed, each field null, an unknown
field added, at the top level and inside a key-manager block. Baselines are built here where KERIA's
test helpers make a body the agent accepts; the rest are the bodies signify-ts sends, taken from
`fixtures/requests-signify-ts/v1.json`, which reach the handler's field checks and then fail on
state this agent does not hold.

Run from the repository root in an environment holding the pinned KERIA:

    python tools/requests_keria.py --write   # or --check
"""

import atexit
import copy
import importlib.metadata
import json
import os
import pathlib
import shutil
import sys
import tempfile

_HOME = tempfile.mkdtemp(prefix="keria-requests-")
atexit.register(shutil.rmtree, _HOME, ignore_errors=True)
os.environ["HOME"] = _HOME

import falcon  # noqa: E402
import lmdb  # noqa: E402
from falcon import testing  # noqa: E402
from hio.base import doing, filing  # noqa: E402
from keri import core  # noqa: E402
from keri.app import keeping  # noqa: E402
from keri.core import coring, eventing, parsing  # noqa: E402
from keri.db import dbing  # noqa: E402
from keri.vdr import eventing as veventing  # noqa: E402
from keria.app import agenting, aiding, credentialing, delegating, grouping, ipexing, notifying  # noqa: E402
from keria.core import authing, httping  # noqa: E402
from keria.peer import exchanging  # noqa: E402
from keria.testing.testing_helper import Helpers  # noqa: E402

filing.Filer.TempHeadDir = _HOME
dbing.LMDBer.TempHeadDir = _HOME

# Every store is thrown away, and each probe opens a dozen of them: skip the disk syncs.
_lmdb_open = lmdb.open
lmdb.open = lambda *args, **kwargs: _lmdb_open(*args, **{**kwargs, "sync": False, "metasync": False})

GENERATED_ON = "2026-12-14"
REFERENCE_SHA = "928ce26a4dfcb802c0efa9b2810c53edd7920f59"
ROOT = pathlib.Path(__file__).resolve().parents[1]
SALT = b"0123456789abcdef"
ALIAS = "aid1"
STAMP = "2021-01-01T00:00:00.000000+00:00"
KEEPERS = ("salty", "randy", "group", "extern")

# Well-formed ciphers. The agent stores them and cannot open them, so any will do, and fixed ones
# keep two runs identical.
SALT_CIPHER = "4CAYrlSZUOTKfJV3I3JF0sftC8Z8lRvs-28vkWykxq42uEFTCQizV8OmNca5SqbRMbFOYNnaSRuWa8Wbyoq2x9iER9Hytt9PPRDL"
SEED_CIPHER = (
    "PB6EdwcGOKc-_th3kGew1IGWAtoOlDk4GR1zOnSCj-tNsdxLfJQOYySi4zcTX_Ne1zGcZWmjc6wiK282zW6YPqdAuQhk_pH7j9s31XF_qdF-gF0J135mKu2PmufU"
)


def answer(result, raised):
    description = None
    if result.status_code >= 400:
        try:
            description = result.json.get("description") or result.json.get("title")
        except Exception:
            description = result.text
    return {"status": result.status_code, "description": description, "raised": raised[0] if raised else None}


def send(method, path, query, body, setup):
    """One body against a fresh agent."""
    raised = []

    def unhandled(req, resp, error, params):
        if isinstance(error, falcon.HTTPError):
            raise error
        raised.append(f"{type(error).__name__}: {error}")
        raise falcon.HTTPInternalServerError()

    if path == "/boot":
        agency = agenting.Agency(name="agency", base="", bran=None, temp=True, releaseTimeout=86400)
        doing.Doist(tock=0.03125, real=False).enter(doers=[agency])
        app = falcon.App()
        app.add_route("/boot", agenting.BootEnd(agency))
        app.add_error_handler(Exception, unhandled)
        result = testing.TestClient(app).simulate_request(method=method, path=path, body=json.dumps(body))
        return answer(result, raised)

    with Helpers.openKeria() as (agency, agent, app, client):
        agenting.loadEnds(app=app)
        identifiers = aiding.loadEnds(app=app, agency=agency, authn=authing.SignedHeaderAuthenticator(agency=agency))
        credentialing.loadEnds(app=app, identifierResource=identifiers)
        delegating.loadEnds(app=app, identifierResource=identifiers)
        notifying.loadEnds(app=app)
        grouping.loadEnds(app=app)
        exchanging.loadEnds(app=app)
        ipexing.loadEnds(app=app)
        app.add_error_handler(Exception, unhandled)
        if setup:
            Helpers.createAid(client, ALIAS, SALT)
            parsing.Parser().parse(ims=bytearray(STRANGER), kvy=agent.hby.kvy)
        path = path.replace("{caid}", agent.caid)
        result = client.simulate_request(method=method, path=path, query_string=query, body=json.dumps(body))
        return answer(result, raised)


def stranger():
    """An identifier the agent does not control, and its signed inception."""
    serder, signers = Helpers.incept(b"abcdefghijklmnop", "signify:controller", pidx=0)
    sigers = [signers[0].sign(ser=serder.raw, index=0)]
    return serder, sigers, bytes(eventing.messagize(serder, sigers=sigers))


STRANGER = stranger()[2]


def verdict(kind, field, outcome):
    if outcome["status"] < 300:
        return "accepted"
    if kind in ("without", "null") and field is not None:
        raised = outcome["raised"] or ""
        text = (outcome["description"] or "").lower()
        if raised.startswith("KeyError") and f"'{field}'" in raised:
            return "missing"
        if field.lower() in text and ("required" in text or "missing" in text):
            return "missing"
    return "other"


def variants(body):
    yield "baseline", None, None, body
    if not isinstance(body, dict):
        return
    for field in body:
        without = copy.deepcopy(body)
        del without[field]
        yield "without", None, field, without
        nulled = copy.deepcopy(body)
        nulled[field] = None
        yield "null", None, field, nulled
    unknown = copy.deepcopy(body)
    unknown["unknown"] = 1
    yield "unknown", None, "unknown", unknown
    for block in KEEPERS:
        if not isinstance(body.get(block), dict):
            continue
        for field in body[block]:
            without = copy.deepcopy(body)
            del without[block][field]
            yield "without", block, field, without
        unknown = copy.deepcopy(body)
        unknown[block]["unknown"] = 1
        yield "unknown", block, "unknown", unknown


def salty(pidx=0, kidx=0):
    return {
        "sxlt": SALT_CIPHER,
        "pidx": pidx,
        "kidx": kidx,
        "stem": "signify:aid",
        "tier": "low",
        "icodes": [coring.MtrDex.Ed25519_Seed],
        "ncodes": [coring.MtrDex.Ed25519_Seed],
        "dcode": coring.MtrDex.Blake3_256,
        "transferable": True,
    }


def inception(pidx):
    serder, signers = Helpers.incept(SALT, "signify:aid", pidx=pidx)
    return serder, [signers[0].sign(ser=serder.raw, index=0).qb64]


def built():
    """Baselines made with KERIA's helpers: `(label, route, method, path, query, body, setup)`."""
    controller, _ = Helpers.controller()
    first, first_sigs = inception(0)
    second, second_sigs = inception(1)
    prefix = first.pre

    rotation = Helpers.createRotate({"prefix": prefix}, SALT, [core.Salter(raw=SALT).signer()], 0, 1, 1, [], "0")
    rotation["salty"] = salty(kidx=1)
    seal = {"i": second.pre, "s": "0", "d": second.said}
    interaction, interaction_sigs = Helpers.interact(prefix, SALT, 0, 0, 1, prefix, [seal])
    with Helpers.openKeria() as (_, agent, _, _):
        role = eventing.reply(
            route="/end/role/add", data={"cid": prefix, "role": "agent", "eid": agent.agentHab.pre}, stamp=STAMP
        )
    location = eventing.reply(
        route="/loc/scheme", data={"eid": prefix, "url": "http://127.0.0.1:9999", "scheme": "http"}, stamp=STAMP
    )
    registry = veventing.incept(
        prefix, baks=[], toad="0", nonce="A9XfpxIl1LcIkMhUSCCC8fgvkuX8gG9xK3SM-S8a8Y_U",
        cnfg=[eventing.TraitDex.NoBackers], code=coring.MtrDex.Blake3_256,
    )  # fmt: skip
    anchor = {"i": registry.ked["i"], "s": registry.ked["s"], "d": registry.said}
    anchoring, anchoring_sigs = Helpers.interact(prefix, SALT, 0, 0, 1, prefix, [anchor])
    agent_ixn = eventing.interact(pre=controller.pre, dig=controller.said, sn=1, data=[seal])
    agent_sigs = [controller_signers(0)[0].sign(ser=agent_ixn.raw, index=0).qb64]
    passcode = eventing.rotate(
        pre=controller.pre, keys=[controller_signers(1)[0].verfer.qb64], dig=controller.said,
        ndigs=[coring.Diger(ser=controller_signers(2)[0].verfer.qb64b).qb64], sn=1,
    )  # fmt: skip
    passcode_sigs = [controller_signers(1)[0].sign(ser=passcode.raw, index=0).qb64]
    remote, remote_sigers, _ = stranger()
    randy_keys = core.Salter(raw=SALT).signers(count=2, path="randy", transferable=True, temp=True)
    randy = eventing.incept(
        keys=[randy_keys[0].verfer.qb64], isith="1", nsith="1",
        ndigs=[coring.Diger(ser=randy_keys[1].verfer.qb64b).qb64], code=coring.MtrDex.Blake3_256,
    )  # fmt: skip
    randy_sigs = [randy_keys[0].sign(ser=randy.raw, index=0).qb64]
    seal_query = {"i": prefix, "s": "0", "d": prefix}

    return [
        ("boot", "POST /boot", "POST", "/boot", None,
         {"icp": remote.ked, "sig": remote_sigers[0].qb64}, False),
        ("passcode rotation", "PUT /agent/{caid}", "PUT", "/agent/{caid}", None,
         {"rot": passcode.ked, "sigs": passcode_sigs, "sxlt": SALT_CIPHER, "keys": {prefix: {"sxlt": SALT_CIPHER}}}, True),
        ("agent interaction", "PUT /agent/{caid}?type=ixn", "PUT", "/agent/{caid}", "type=ixn",
         {"ixn": agent_ixn.ked, "sigs": agent_sigs}, False),
        ("create salty", "POST /identifiers", "POST", "/identifiers", None,
         {"name": ALIAS, "icp": first.ked, "sigs": first_sigs, "salty": salty()}, False),
        ("create randy", "POST /identifiers", "POST", "/identifiers", None,
         {"name": ALIAS, "icp": randy.ked, "sigs": randy_sigs,
          "randy": {"nxts": [SEED_CIPHER], "prxs": [SEED_CIPHER], "transferable": True}}, False),
        ("create extern", "POST /identifiers", "POST", "/identifiers", None,
         {"name": ALIAS, "icp": first.ked, "sigs": first_sigs, "extern": {"extern_type": "hsm", "pidx": 0}}, False),
        ("rotate salty", "POST /identifiers/{name}/events", "POST", f"/identifiers/{ALIAS}/events", None, rotation, True),
        ("interact", "POST /identifiers/{name}/events", "POST", f"/identifiers/{ALIAS}/events", None,
         {"ixn": interaction.ked, "sigs": interaction_sigs, "salty": salty()}, True),
        ("submit", "POST /identifiers/{name}/events", "POST", f"/identifiers/{ALIAS}/events", None,
         {"submit": True, "code": "123456"}, True),
        ("rename", "PUT /identifiers/{name}", "PUT", f"/identifiers/{ALIAS}", None, {"name": "renamed"}, True),
        ("end role", "POST /identifiers/{name}/endroles", "POST", f"/identifiers/{ALIAS}/endroles", None,
         {"rpy": role.ked, "sigs": Helpers.sign(SALT, 0, 0, role.raw)}, True),
        ("location", "POST /identifiers/{name}/locschemes", "POST", f"/identifiers/{ALIAS}/locschemes", None,
         {"rpy": location.ked, "sigs": Helpers.sign(SALT, 0, 0, location.raw)}, True),
        ("oobi", "POST /oobis", "POST", "/oobis", None,
         {"url": "http://127.0.0.1:5642/oobi/EHgwVwQT15OJvilVvW57HE4w0-GPs_Stj2OFoAHZSysY/witness", "oobialias": "wit"}, False),
        ("oobi reply", "POST /oobis", "POST", "/oobis", None, {"rpy": location.ked}, False),
        ("query", "POST /queries", "POST", "/queries", None, {"pre": prefix}, True),
        ("query sequence", "POST /queries", "POST", "/queries", None, {"pre": prefix, "sn": "0"}, True),
        ("query sequence number", "POST /queries", "POST", "/queries", None, {"pre": prefix, "sn": 0}, True),
        ("query anchor", "POST /queries", "POST", "/queries", None, {"pre": prefix, "anchor": seal_query}, True),
        ("query anchor without identifier", "POST /queries", "POST", "/queries", None,
         {"pre": prefix, "anchor": {"s": "0", "d": prefix}}, True),
        ("create registry", "POST /identifiers/{name}/registries", "POST", f"/identifiers/{ALIAS}/registries", None,
         {"name": "registry", "vcp": registry.ked, "ixn": anchoring.ked, "sigs": anchoring_sigs, "salty": salty()}, True),
        ("rename registry", "PUT /identifiers/{name}/registries/{registry}", "PUT",
         f"/identifiers/{ALIAS}/registries/registry", None, {"name": "renamed"}, True),
        ("credential query", "POST /credentials/query", "POST", "/credentials/query", None,
         {"filter": {"-i": prefix}, "sort": ["-s"], "skip": 0, "limit": 25}, True),
        ("credential query, negative page", "POST /credentials/query", "POST", "/credentials/query", None,
         {"skip": -1, "limit": -1}, True),
        ("exchange query", "POST /exchanges/query", "POST", "/exchanges/query", None,
         {"filter": {"-i": prefix}, "sort": ["-dt"], "skip": 0, "limit": 25}, True),
        ("challenge words", "POST /challenges_verify/{source}", "POST", f"/challenges_verify/{remote.pre}", None,
         {"words": ["a", "b"]}, True),
        ("challenge accepted", "PUT /challenges_verify/{source}", "PUT", f"/challenges_verify/{remote.pre}", None,
         {"said": prefix}, True),
        ("challenge response", "POST /challenges/{name}", "POST", f"/challenges/{ALIAS}", None,
         {"exn": interaction.ked, "sig": interaction_sigs[0], "recipient": [prefix]}, True),
        ("contact", "POST /contacts/{prefix}", "POST", f"/contacts/{remote.pre}", None,
         {"id": "ignored", "name": "a", "company": "b"}, True),
        ("contact with a nested value", "POST /contacts/{prefix}", "POST", f"/contacts/{remote.pre}", None,
         {"name": "a", "nested": {"z": [1, None, True]}}, True),
        ("contact update", "PUT /contacts/{prefix}", "PUT", f"/contacts/{remote.pre}", None, {"name": "b"}, True),
        ("credential verification", "POST /credentials/verify", "POST", "/credentials/verify", None,
         {"acdc": registry.ked, "iss": registry.ked}, True),
    ]  # fmt: skip


def controller_signers(ridx):
    """The signers of the controller `Helpers.openKeria` opens, at one rotation index."""
    salter = core.Salter(raw=b"0123456789abcdefghijk")
    creator = keeping.SaltyCreator(salt=salter.qb64, stem="signify:controller", tier=coring.Tiers.low)
    return creator.create(pidx=0, ridx=ridx, tier=coring.Tiers.low, temp=False, count=1)


SIGNIFY_ROUTES = {
    "POST /identifiers": ("POST", "/identifiers"),
    "POST /identifiers/{name}/events": ("POST", f"/identifiers/{ALIAS}/events"),
    "POST /identifiers/{name}/credentials": ("POST", f"/identifiers/{ALIAS}/credentials"),
    "DELETE /identifiers/{name}/credentials/{said}": ("DELETE", f"/identifiers/{ALIAS}/credentials/EHgwVwQT15OJvilVvW57HE4w0-GPs_Stj2OFoAHZSysY"),
    "POST /identifiers/{name}/delegation": ("POST", f"/identifiers/{ALIAS}/delegation"),
    "POST /identifiers/{name}/exchanges": ("POST", f"/identifiers/{ALIAS}/exchanges"),
    "POST /identifiers/{name}/multisig/request": ("POST", f"/identifiers/{ALIAS}/multisig/request"),
    "POST /identifiers/{name}/multisig/join": ("POST", "/identifiers/group/multisig/join"),
    "POST /identifiers/{name}/registries": ("POST", f"/identifiers/{ALIAS}/registries"),
}  # fmt: skip


def from_signify():
    """One signify-ts body per route and set of fields, for the routes whose state is costly to build."""
    fixture = json.loads((ROOT / "fixtures" / "requests-signify-ts" / "v1.json").read_text(encoding="utf-8"))
    seen, chosen = set(), []
    for case in fixture["cases"]:
        body = json.loads(case["body"])
        route = case["route"]
        target = SIGNIFY_ROUTES.get(route)
        if route == "POST /identifiers/{name}/ipex/{verb}":
            verb = case["path"].rsplit("/", 1)[1]
            target = ("POST", f"/identifiers/{ALIAS}/ipex/{verb}")
            route = f"POST /identifiers/{{name}}/ipex/{verb}"
        if target is None or not isinstance(body, dict):
            continue
        if route == "POST /identifiers" and "group" not in body:
            continue
        shape = (route, tuple(sorted(body)))
        if shape in seen:
            continue
        seen.add(shape)
        label = f"signify-ts {case['family']}{case['pointer']}"
        chosen.append((label, route, target[0], target[1], None, body, route != "POST /identifiers"))
    return chosen


RANGES = [
    "aids=0-9", "aids=10-19", "aids=5-", "aids=-5", "aids=", "aids=-", "aids=3", "aids=1-2-3", "aids=a-b",
    "aids= 1 - 2 ", "aids=+1-+2", "aids=1_0-2_0", "aids=_1-2", "aids=1__0-2", "aids=--5", "aids=5--", "aids=0-9a",
    "aids=0-9aids=", "aids=9-0", "aids=99999999999999999999-1", "aids=0-9223372036854775807", "notes=0-9",
    "notes=20-24", "notes=-7", "notes=7-", "notes=1-2s", "aids =0-9", " aids=0-9", "AIDS=0-9", "items=0-9",
    "", "0-9", "aids=١-٢", "aids=1.0-2", "aids=0x1-2", "aids=\t4\n-\r6 ", "notes=e-5",
]  # fmt: skip


def ranges():
    recorded = []
    for unit in ("aids", "notes"):
        for header in RANGES:
            start, end = httping.parseRangeHeader(header, unit)
            recorded.append({"header": header, "unit": unit, "start": start, "end": end})
    return recorded


def main():
    sets = []
    only = [argument for argument in sys.argv[1:] if not argument.startswith("--")]
    for label, route, method, path, query, body, setup in [*built(), *from_signify()]:
        if only and label not in only:
            continue
        probes = []
        for kind, block, field, variant in variants(body):
            outcome = send(method, path, query, variant, setup)
            probes.append({"kind": kind, "block": block, "field": field, "body": json.dumps(variant, separators=(",", ":")),
                           **outcome, "verdict": verdict(kind, field, outcome)})  # fmt: skip
        sets.append({"label": label, "route": route, "method": method, "path": path, "query": query,
                     "identifier_exists": setup, "probes": probes})  # fmt: skip
    fixture = {
        "schema_version": 1,
        "upstream": "https://github.com/WebOfTrust/keria.git",
        "reference_sha": REFERENCE_SHA,
        "reference_version": importlib.metadata.version("keria"),
        "keripy_version": importlib.metadata.version("keri"),
        "generated_on": GENERATED_ON,
        "sources": [
            "src/keria/app/agenting.py", "src/keria/app/aiding.py", "src/keria/app/credentialing.py",
            "src/keria/app/delegating.py", "src/keria/app/grouping.py", "src/keria/app/ipexing.py",
            "src/keria/peer/exchanging.py", "src/keria/core/httping.py", "src/keria/testing/testing_helper.py",
        ],
        "sets": sets,
        "ranges": ranges(),
    }  # fmt: skip
    output = ROOT / "fixtures" / "requests-keria" / "v1.json"
    rendered = json.dumps(fixture, indent=2, ensure_ascii=False) + "\n"
    if "--check" in sys.argv:
        if output.read_text(encoding="utf-8") != rendered:
            raise SystemExit("requests-keria fixture is stale; run with --write")
    elif "--write" in sys.argv:
        output.write_text(rendered, encoding="utf-8")
    else:
        summary = {}
        for group in sets:
            summary[group["label"]] = [
                f"{p['kind']}:{p['block'] or ''}:{p['field']}={p['status']}/{p['verdict']} {p['raised'] or p['description'] or ''}"
                for p in group["probes"]
            ]
        json.dump(summary, sys.stdout, indent=1)


if __name__ == "__main__":
    main()
