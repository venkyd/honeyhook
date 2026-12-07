# Manifest format (draft 1)

A manifest is the list of honeytokens an enforcement point screens for. It is one JSON document, UTF-8, at most one object.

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
| `version` | yes | The number `1`. A reader must refuse any other value. |
| `tokens` | yes | An array of entries. It must not be empty. |
| `hashed` | no | Present only in a hashed manifest; see below. |

A reader must refuse a manifest with any other top-level field, and an entry with any field not listed here. Unknown fields are refused, not ignored, so that a misspelt field cannot silently drop a setting.

Entry:

| Field | Required | Meaning |
|---|---|---|
| `id` | yes | Names the token in verdicts, logs and alerts. 1 to 64 characters from `A-Z a-z 0-9 . _ -`. Unique within the manifest. |
| `token` | yes | The token text. See "Token rules". |
| `tenant` | no | Who the token belongs to. Same character rules as `id`. Default `"default"`. |
| `state` | no | `"active"` (default) or `"retired"`. |
| `created` | no | A date, `YYYY-MM-DD`. |
| `expires` | no | A date, `YYYY-MM-DD`. |

`state`, `created` and `expires` are records for the people managing tokens. **A matcher screens for every entry, whatever its state or dates**: a retired or expired decoy that turns up in a request is still a finding.

Two entries with the same token text (in a hashed manifest: the same `hash`) are an error: the reader refuses the manifest and names both positions.

### Token rules

These are the rules of `anthropics/honeytokens`, so that a token valid there is valid here.

- 8 to 256 bytes.
- Every byte is a visible ASCII character (0x21 to 0x7E) other than `"`, `\`, `/`, `<`, `>` and `&`.
- A reader should warn about a token shorter than 16 bytes.

An error or warning about an entry must identify it by position (`tokens[3]`) or id. It must never include token text.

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
| `tag_bits` | The number `20`. |

Each entry has `id`, `tenant`, `state`, `created` and `expires` as above, and in place of `token`:

| Field | Meaning |
|---|---|
| `length` | The token's length in bytes: 20 to 256. |
| `tag` | A whole number below 2^20. See "Tag". |
| `hash` | HMAC-SHA256 with the salt as key and the token's bytes as message; 64 lower-case hex digits. |

An entry must not mix the two forms: `token` in a hashed manifest, or `hash` in a plaintext one, is an error. A hashed manifest holds at most 8 distinct values of `length`.

### Tag

The tag lets a matcher skip most windows of the text without computing an HMAC.

1. `base` = the first 8 bytes of HMAC-SHA256(key = salt, message = the ASCII bytes `honeyhook/v1/rolling-base`), read as a little-endian unsigned 64-bit number, with its lowest bit set to 1.
2. `roll` = 0; then for each byte `b` of the token, in order: `roll = (roll × base + b) mod 2^64`.
3. `tag` = the top 20 bits of `roll`, that is `roll >> 44`.

A matcher keeps `roll` for a sliding window of each `length` in the manifest (removing the byte that leaves the window needs `base^length mod 2^64`). When a window's tag equals the tag of some entry of that length, the matcher computes the window's HMAC and reports a match only if it equals that entry's `hash`. A tag match alone must never be reported.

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

- The signature is Ed25519 (RFC 8032) over a 32-byte prefix followed by the exact bytes of the manifest file. The prefix is the 31 ASCII bytes `honeyhook manifest signature v1` and then one line feed (0x0A). The manifest is not re-serialised: changing its whitespace invalidates the signature. That includes line endings: keep signed manifests out of anything that rewrites them, such as Git's line-ending conversion (mark them `-text` in `.gitattributes`).
- A verifier must refuse a signature file with unknown fields, another `version` or another `algorithm`, and must check the signature strictly (refusing non-canonical signatures and small-order keys).
- A verifier configured with a key must check the signature before it parses the manifest, and must refuse an unsigned manifest.
- On reload, a manifest that fails verification must leave the previously loaded tokens in force.

Not covered: nothing in the manifest says which of two validly signed manifests is newer, so an old signed manifest can be put back. A sequence number is planned.

### Keys

| Key | Text form |
|---|---|
| Public | `hhpk_` followed by standard base64 of the 32-byte Ed25519 public key |
| Secret | `hhsk_` followed by standard base64 of the 32-byte Ed25519 seed |

Surrounding whitespace in a key file is ignored.

### Cost of a hashed search

Someone who has the manifest can build text whose windows pass the tag check every few bytes, each costing an HMAC over a whole window. A matcher must bound that work: honeyhook allows four times as many failed HMACs as ordinary text of that length would cause by chance, and past that reports the body as not fully screened.

## Test vectors

In [vectors/](vectors/):

| File | What it is |
|---|---|
| `manifest.json` | A plaintext manifest with two made-up tokens |
| `hashed-manifest.json` | The same manifest hashed with the salt bytes 0, 1, … 31 |
| `public-key.txt` | The public key for the seed of 32 bytes of 0x01 |
| `manifest.json.sig`, `hashed-manifest.json.sig` | Signatures by that key |

The tags and hashes in `hashed-manifest.json` were also recomputed from this document's text with a few lines of Python (`hmac`, `hashlib`), independently of the Rust code, and agree.
