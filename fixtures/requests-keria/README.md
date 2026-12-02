# What KERIA requires of a request body

- Fixture schema: `v1`
- Upstream: `https://github.com/WebOfTrust/keria.git`
- Commit: `928ce26a4dfcb802c0efa9b2810c53edd7920f59` (0.4.1, on keripy 1.2.14)
- Generated: 2026-12-02
- Generator: `tools/requests_keria.py`
- Binary fields: none.

## What it holds

`sets` holds 53 probe sets, 575 probes. A set is one body for one route and its variants:

| `kind` | Body |
|---|---|
| `baseline` | the body itself |
| `without` | one field removed |
| `null` | one field set to `null` |
| `unknown` | a field named `unknown` added |

`block` is `null` for a top-level field, or names the key-manager block (`salty`, `randy`, `group`,
`extern`) the field was removed from or added to.

Every probe runs against a fresh agent, through the handlers KERIA mounts, with its test middleware in
place of signed headers. `identifier_exists` says whether a salty identifier named `aid1` was created
first. Each probe records the `status`, the error `description`, the exception KERIA `raised` when it
answered 500, and a `verdict`:

- `accepted`: a 2xx answer.
- `missing`: the removed or nulled field was refused by name, either with a 400 that names it as
  required or missing, or with a `KeyError` for it.
- `other`: anything else. The body got past, or never reached, the check for that field.

The first 31 sets are built with KERIA's test helpers so that the agent accepts the baseline where it
can. The other 22 are bodies signify-ts sends, taken from `fixtures/requests-signify-ts`, for routes
whose state is costly to build (credentials, IPEX, groups, delegation). Those reach the handler's
field checks and then fail on state the agent does not hold, so they show which fields are required
and nothing about acceptance.

`ranges` holds what `httping.parseRangeHeader` returns for 37 header values, for each of the two
units KERIA uses (`aids`, `notes`).

## What the reference does that is worth knowing

- `PUT /agent/{caid}?type=ixn` answers 500 for every body: the handler calls `interact(serder=…)`,
  which keripy 1.2.14 does not accept.
- A `salty` or `randy` block is passed on as named arguments, so an unknown field in it is a 500 on
  the routes that store the block, and ignored on the routes that do not read it.
- A key state query with a numeric `sn` is a 500; text is accepted.
- A credential or exchange query accepts negative `skip` and `limit`.
- A contact value that is not text is a 500.
- A challenge response with `recipient: null` is accepted, queued, and never sent.
- `parseRangeHeader` strips every leading and trailing character found in `<unit>=`, not the prefix
  alone, and reads bounds with `int()`, so signs, spaces, underscores and non-ASCII digits are read.

## What the tests check

A body KERIA accepts must read into its record; an accepted baseline must write back as the same
JSON. A body KERIA refuses as `missing` must be refused. The exceptions are listed in
`tests/request_reference_vectors.rs` and asserted exactly: twelve fields a record leaves optional
because KERIA requires them on one path through a handler and not another, and the `null` recipient
above. Two range headers differ: a bound past `i64` and non-ASCII digits both give the default.

## Regenerating

```bash
python tools/requests_keria.py --write   # or --check
```

Run it in a Python environment that has KERIA at the commit above installed. Two runs give the same
file: ciphers and reply timestamps are fixed in the script.
