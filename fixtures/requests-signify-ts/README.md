# Request bodies signify-ts sends

- Fixture schema: `v1`
- Upstream: `https://github.com/WebOfTrust/signify-ts.git`
- Commit: `91a04a5edd804425f42be75ffbf034f8d14e5cb2`
- Generated: 2026-12-02
- Generator: `tools/requests_signify_ts.py`
- Binary fields: none. Every `body` is the JSON text signify-ts wrote, byte for byte.

## What it holds

The `signify-client` fixtures of signify-rs record the calls the pinned signify-ts made against a
recording transport. The generator walks every `fixtures/client-*/v1.json` there, keeps each request
that carries a body, and files it under the KERIA route it was sent to. A body sent twice to the same
route is kept once: 143 cases over 23 routes.

Each case names where it came from (`family`, `pointer`), so a body can be traced back to the call
that produced it. Two of the source fixtures pin a keripy commit rather than a signify-ts one; both
commits are listed in `reference_shas`.

`unrouted` lists the recorded requests the generator left out: `PUT /notifications/{said}`, whose body
is `null`, and `PUT /salt/{caid}`, a route the pinned KERIA does not serve.

## What the tests check

Every body is read into the record for its route and written back; the result must be the same JSON.
Three bodies are refused, as KERIA refuses them: an identifier creation with only a `name`, a key
state query whose `anchor` is text, and a group join with no `rot`. signify-ts sends them from tests
of its own error paths.

## Regenerating

```bash
python3 tools/requests_signify_ts.py ../signify-rs --write   # or --check
```

The argument is a checkout of signify-rs. The script needs nothing beyond Python.
