# Manifest format (1.0)

Part of the [honeyhook open spec](README.md), version 1.0. The versioning policy is in the README.

A manifest is the list of honeytokens an enforcement point screens for. It is one JSON object in UTF-8, and nothing else: a reader must refuse a file that is not valid JSON, whose top level is not an object, or that has anything but white space after the object.

## Plaintext manifest

```json
{
  "version": 1,
  "tokens": [
    {
      "id": "env-prod-01",
      "tenant": "payments",
      "state": "active",
      "created": "2026-12-07",
      "expires": "2027-12-07",
      "token": "sk_live_..."
    }
  ]
}
```

Top level:

| Field | Required | Meaning |
|---|---|---|
| `version` | yes | The whole number `1`. A reader must refuse any other value, and a manifest without it. |
| `tokens` | yes | An array of entries, each an object. It must not be empty: a reader refuses a manifest with no tokens. |
| `hashed` | no | Present only in a hashed manifest; see below. |

A reader must refuse a manifest with any other top-level field, and an entry with any field not listed here. Unknown fields are refused, not ignored, so that a misspelt field cannot silently drop a setting.

Entry:

| Field | Required | Meaning |
|---|---|---|
| `id` | yes | Names the token in verdicts, logs and alerts. 1 to 64 characters from `A-Z a-z 0-9 . _ -`. Unique within the manifest, across tenants. |
| `token` | yes | The token text, a string. See "Token rules". |
| `tenant` | no | Who the token belongs to. Same character rules as `id`. Default `"default"`. |
| `state` | no | `"active"` (default) or `"retired"`. |
| `created` | no | A date, `YYYY-MM-DD`: ten characters, and a day that exists in the calendar. |
| `expires` | no | A date in the same form. When both are present, `expires` must not be earlier than `created`; it may be the same day. |

A member that is present must be of the right type: `"tenant": null` is an error, not an absent tenant.

`state`, `created` and `expires` are records for the people managing tokens. **A matcher screens for every entry, whatever its state or dates**: a retired or expired decoy that turns up in a request is still a finding. A revoked token has no state: it is taken out of the manifest. honeyhook's enforcement points write a warning to their log for an active token that is near its `expires` date or past it; that is a log line, not an alert, and the token goes on being matched.

Two entries with the same `id`, or with the same token text (in a hashed manifest: the same `hash`, whatever their tags), are an error: the reader refuses the manifest and names both positions.

### Token rules

These are the rules of `anthropics/honeytokens`, so that a token valid there is valid here.

- 8 to 256 bytes.
- Every byte is a visible ASCII character (0x21 to 0x7E) other than `"`, `\`, `/`, `<`, `>` and `&`.
- A reader should warn about a token shorter than 16 bytes, and must still load it.
- The text is taken as written. It is not trimmed.

An error or warning about an entry must identify it by position (`tokens[3]`) or id. It must never include token text, and should not repeat any other value from the manifest: a token pasted into the wrong field is still a token. honeyhook does not name the unknown field it refuses, for that reason.

## Hashed manifest

A hashed manifest holds, in place of each token, its length, a short tag and a keyed hash. An enforcement point loaded from one can find the tokens but does not hold them.

```json
{
  "version": 1,
  "hashed": {
    "algorithm": "hmac-sha256",
    "salt": "<base64 of 32 bytes>",
    "tag_bits": 20
  },
  "tokens": [
    { "id": "env-prod-01", "length": 26, "tag": 482113, "hash": "<64 hex digits>" }
  ]
}
```

`hashed`:

| Field | Meaning |
|---|---|
| `algorithm` | The string `"hmac-sha256"`. |
| `salt` | 32 random bytes, in standard base64 with padding. One salt per manifest. It is not a secret. |
| `tag_bits` | The whole number `20`. |

All three are required, and `hashed` holds nothing else. A manifest is hashed if and only if it has a top-level `hashed` member; `"hashed": null` is an error.

Each entry has `id`, `tenant`, `state`, `created` and `expires` as above, and in place of `token`:

| Field | Meaning |
|---|---|
| `length` | The token's length in bytes: a whole number, 20 to 256. |
| `tag` | A whole number below 2^20. See "Tag". |
| `hash` | HMAC-SHA256 with the salt as key and the token's bytes as message; 64 lower-case hex digits. |

All three are required. An entry must not mix the two forms: `token` in a hashed manifest, or `length`, `tag` or `hash` in a plaintext one, is an error. A hashed manifest holds at most 8 distinct values of `length`. Two entries may have the same `tag`.

honeyhook writes a hashed manifest (`honeyhook hash`) with `tenant` and `state` on every entry and the members of each object in alphabetical order. A reader must not depend on either.

### Tag

The tag lets a matcher skip most windows of the text without computing an HMAC.

1. `base` = the first 8 bytes of HMAC-SHA256(key = salt, message = the ASCII bytes `honeyhook/v1/rolling-base`), read as a little-endian unsigned 64-bit number, with its lowest bit set to 1.
2. `roll` = 0; then for each byte `b` of the token, in order: `roll = (roll × base + b) mod 2^64`.
3. `tag` = the top 20 bits of `roll`, that is `roll >> 44`.

A matcher keeps `roll` for a sliding window of each `length` in the manifest (removing the byte that leaves the window needs `base^length mod 2^64`). When a window's tag equals the tag of some entry of that length, the matcher computes the window's HMAC and reports a match only if it equals the `hash` of an entry of that length. A tag match alone must never be reported.

### What a hashed manifest gives away

- Each token's length.
- 20 bits about each token: anyone with the manifest can rule out all but about one in a million guesses without computing an HMAC. This is why hashed tokens must be 20 bytes or more, and why they should be generated randomly, not chosen.
- If tokens are guessable (short, patterned, or from a small set), the hash can be searched by brute force. The salt does not prevent that; it only stops work on one manifest helping with another.

An enforcement point loaded from a hashed manifest cannot include the token in a deny reason.

## Signature file

A manifest, plaintext or hashed, may be signed. The signature is in a second file whose name is the manifest's name followed by `.sig`.

```json
{"version":1,"algorithm":"ed25519","signature":"<base64 of 64 bytes>"}
```

The signature file is a JSON object with exactly these three members: `version` is the whole number `1`, `algorithm` the string `"ed25519"`, and `signature` the 64 bytes in standard base64 with padding. Its white space and the order of its members do not matter.

- The signature is Ed25519 (RFC 8032) over a 32-byte prefix followed by the exact bytes of the manifest file. The prefix is the 31 ASCII bytes `honeyhook manifest signature v1` and then one line feed (0x0A). The manifest is not re-serialised: changing its whitespace invalidates the signature. That includes line endings: keep signed manifests out of anything that rewrites them, such as Git's line-ending conversion (mark them `-text` in `.gitattributes`).
- A verifier must refuse a signature file that is not such an object: one with unknown fields, a missing member, another `version` or another `algorithm`, or a `signature` that is not 64 bytes.
- A verifier must check the signature strictly: it refuses a signature whose `S` is not below the group order, and a key or `R` of small order. Many Ed25519 libraries accept both unless asked not to.
- A verifier configured with a key must check the signature before it parses the manifest, and must refuse a manifest whose signature file is missing.
- On reload, a manifest that fails verification must leave the previously loaded tokens in force.

Not covered: nothing in the manifest says which of two validly signed manifests is newer, so an old signed manifest can be put back. A sequence number would be a new field, and so a version 2 of this format.

### Keys

| Key | Text form |
|---|---|
| Public | `hhpk_` followed by standard base64 of the 32-byte Ed25519 public key |
| Secret | `hhsk_` followed by standard base64 of the 32-byte Ed25519 seed |

The base64 is standard, with padding. Surrounding white space in a key file is ignored. A public key whose 32 bytes are not a point on the curve is refused when it is read.

### Cost of a hashed search

Someone who has the manifest can build text whose windows pass the tag check every few bytes, each costing an HMAC over a whole window. A matcher must bound that work, and must report a body on which it gave up as not fully screened, never as clean. Where the bound sits is the implementation's choice. honeyhook allows, for a text of `n` bytes, 64 failed HMACs, plus one for each 1024 bytes, plus four times the number ordinary text of that length would cause by chance; past that the verdict is `budget-exceeded`. This applies with no decoding pass enabled.

## Token list

honeyhook also loads the format of `anthropics/honeytokens`, so that a deployment of that project can switch without rewriting its configuration. It is not a manifest and has no version:

- UTF-8 text, one token per line. White space around a line is removed. Blank lines, and lines starting with `#`, are ignored.
- Each token must meet the token rules; a line that does not is an error that names the line number.
- Every token is active, in the tenant `default`, with no dates. Ids are `canary-1`, `canary-2` and so on, counting the token lines in order.
- A token that repeats an earlier one is skipped with a warning. It keeps its number, so later ids do not shift.
- A file with no tokens is refused.

A token list cannot be hashed in place or signed. The conformance suite does not cover it.

## Test vectors

In [vectors/](vectors/):

| File | What it is |
|---|---|
| `manifest.json` | A plaintext manifest with two made-up tokens |
| `hashed-manifest.json` | The same manifest hashed with the salt bytes 0, 1, … 31 |
| `public-key.txt` | The public key for the seed of 32 bytes of 0x01 |
| `manifest.json.sig`, `hashed-manifest.json.sig` | Signatures by that key |

The tags and hashes in `hashed-manifest.json` were also recomputed from this document's text with a few lines of Python (`hmac`, `hashlib`), independently of the Rust code, and agree.

The conformance suite uses these files as they are: see [conformance/](conformance/README.md), areas `manifest`, `signature` and `verdict`.
