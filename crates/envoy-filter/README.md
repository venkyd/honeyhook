# honeyhook-envoy-filter

An Envoy external-processing (`ext_proc`) server. Envoy, or any gateway built
on it, sends each request body to this filter before the request goes to a
model vendor. A body that holds a honeytoken is answered with a `403` and is
not forwarded. The filter scans bytes: it does not parse the request and does
not care which vendor it is for.

It implements `envoy.service.ext_proc.v3.ExternalProcessor` over gRPC without
TLS.

## Run it

```
honeyhook-envoy-filter [options] <tokens-file> [listen-address]
```

The listen address defaults to `127.0.0.1:9001`. The tokens file, `--manifest`,
`--manifest-key`, `--dry-run`, `--passes`, `--on-budget-exceeded`, the
`--decode-*` limits, `--alerts`, `--reload-secs` and `--expiry-warning-days`
mean what they mean for `honeyhook-server`. Run it with no arguments for the
full list.

`--expiry-warning-days <n>` (default 30; 0 turns it off) writes one line to
the log for every active token whose expiry date is `n` days away or less, or
has passed: at start, after a reload, and once a day while the filter runs.
The line names the token's id, its tenant, the date and the days left, never
the token. An expired token is still matched, as a retired token is; the
warning changes nothing about what is stopped, and it is not an alert.

With `--manifest-key <file>` the manifest must be signed: `<file>` holds the
public key (`hhpk_...`) and the signature is read from `<tokens-file>.sig`
(make it with `honeyhook sign`). A manifest whose signature does not check out
is not loaded: at startup the filter does not start, and at a reload
(`--reload-secs`) the tokens already in force stay, with one line in the log.
The option implies `--manifest`.

What differs from the hook server:

- `--echo-token` puts the token found into the `403` body. It is off by
  default: the body names the token's id only. (The hook server echoes by
  default, because that is what makes its parent agent's next request fail
  too. Behind a gateway the reader of the `403` is not known.)
- `--on-budget-exceeded allow|deny` also decides what happens to a request
  whose body the filter could not see in full; see "A request that is not
  fully screened". It must be given when `--passes` turns decoding on. When it
  is not given, the answer is deny.
- `--max-message-mib <n>` (default 64) is the largest gRPC message accepted
  from Envoy. In `BUFFERED` mode one message holds a whole request body.
- There is no signing secret. See "Keep the port private".

Every request is screened against every token in the file: one token set per
process. Tenants in a manifest are reported in alerts and do not select which
tokens apply. Run one filter per tenant if they must be kept apart.

## Envoy settings

A complete, working configuration is in [`examples/envoy.yaml`](examples/envoy.yaml).
The filter needs this much:

```yaml
http_filters:
  - name: envoy.filters.http.ext_proc
    typed_config:
      "@type": type.googleapis.com/envoy.extensions.filters.http.ext_proc.v3.ExternalProcessor
      grpc_service:
        envoy_grpc: { cluster_name: honeyhook }   # an HTTP/2 cluster, no TLS
      failure_mode_allow: false
      message_timeout: 6s
      processing_mode:
        request_header_mode: SEND
        request_body_mode: BUFFERED
        request_trailer_mode: SKIP
        response_header_mode: SKIP
        response_body_mode: NONE
        response_trailer_mode: SKIP
```

| Setting | Use | Why |
|---|---|---|
| `request_body_mode` | `BUFFERED`, or `BUFFERED_PARTIAL` | See the next section. Envoy's default is `NONE`, which sends no body at all. |
| `request_header_mode` | `SEND` (Envoy's default) | The alert's request reference is the `x-request-id` header, and the caller context comes from the headers you name. With `SKIP` the filter still works; alerts have no reference and no caller context from headers. |
| `response_*_mode` | `SKIP`, `NONE`, `SKIP` | Responses are not scanned. If they are sent anyway the filter continues them untouched. |
| `failure_mode_allow` | `false` (Envoy's default) | When the filter is down or fails, the client gets a `500` and nothing goes upstream unscreened. `true` lets every request through while the filter is down. |
| `message_timeout` | above `--decode-time-ms` when decoding is on; above twice that in `STREAMED` mode, where one chunk is scanned twice (once joined to the end of the previous one) | Envoy's default is 200 ms. An answer that comes later counts as a failure of the filter. |
| `observability_mode` | `false` (Envoy's default) | With `true` Envoy forwards without waiting and ignores the answer. The filter then only raises alerts. |
| buffer limit | at most `--max-message-mib` | In `BUFFERED` mode Envoy answers a body over its buffer limit with `413`. The limit is the listener's `per_connection_buffer_limit_bytes` (1 MiB by default), or a route's `request_body_buffer_limit`. |

`FULL_DUPLEX_STREAMED` and `GRPC` body modes are not supported. The filter
closes such a stream with an error, which Envoy turns into a `500` unless
`failure_mode_allow` is set.

## What each body mode can stop

**`BUFFERED`: use this for enforcement.** Envoy holds the whole request until
the filter has answered. On a hit the upstream receives nothing, not even the
headers. A body over Envoy's buffer limit is refused by Envoy with `413`.

**`BUFFERED_PARTIAL`: enforcement, with a choice to make.** The same, except
that for a body over the buffer limit Envoy sends the filter what it has
buffered and nothing after it. The filter scans that part. If it holds no
token, the request was not fully screened, and `--on-budget-exceeded` decides:
`deny` answers `403`, `allow` lets the whole body through, the unseen part
included.

**`STREAMED`: detection, and stopping the rest.** Envoy sends the body in
chunks as they arrive and forwards each chunk upstream as soon as the filter
has answered for it. The request headers go upstream before any of the body is
screened. So when a token turns up in a later chunk:

- the chunks before it have already reached the upstream;
- the chunk it was found in, and everything after, is not forwarded;
- the upstream request is reset, so the upstream never sees a complete
  request, and the client gets the `403`.

A token split across two chunks is found when the second arrives; the first
chunk, with the start of the token, has gone upstream by then. A vendor that
acts only on complete requests will not act on this one, but the bytes left
the gateway. The filter cannot hold chunks back in this mode: Envoy forwards
on each answer, and waits a bounded time for it.

The log line of a deny says `chunk=N` when the token was found in a body
message after the first.

## A request that is not fully screened

`--on-budget-exceeded` decides in each of these cases. `deny` answers `403`
with `reference_id` `budget-exceeded` or `body-not-fully-seen`; `allow` lets
the request continue. Either way an alert is raised.

- The decoding passes hit a limit before they finished. The limits apply to
  each body message on its own: in `STREAMED` mode, to each chunk.
- `BUFFERED_PARTIAL`, and the body was over Envoy's buffer limit.
- A message from Envoy was over `--max-message-mib`. Its body is not read.
- Envoy is set not to send bodies (`request_body_mode: NONE`) and the request
  has one.
- The request has a `content-encoding` other than `identity`. The filter
  would see compressed bytes, and a token inside them would be missed. To
  accept compressed requests, put Envoy's decompressor filter before
  `ext_proc`, so that the filter is shown the plain body.

The second and fourth are recognised from the `protocol_config` that Envoy
puts in the first message of each stream. An Envoy too old to send it (the
field is in v1.40.2; these two cases were not tried on older versions) gives
the filter no way to tell a cut-short body from a streamed chunk, or to know
that no body will come. On such an Envoy use `BUFFERED`.

A request with HTTP trailers in `BUFFERED_PARTIAL` mode is also taken for a
cut-short body, because Envoy marks its body message as not the last. That
errs on the side of the policy; it was not tried against a real Envoy.

A token found in the part the filter did see is denied whatever the policy.

A `request_body_mode` this build does not know ends the stream with an error,
as the two unsupported modes do.

## What is not screened

Only the request body is. A token in the URL, in a header or in trailers
continues, and so does anything in the response.

## What the client sees

```
HTTP/1.1 403 Forbidden
content-type: application/json

{"action":"deny","deny_reason":"This request contains a string your organization has blocked.","reference_id":"canary-1"}
```

The body has the shape of the hook server's deny. `reference_id` is the
token's id. Envoy's `%RESPONSE_CODE_DETAILS%` is `honeyhook_token_found` or
`honeyhook_not_fully_screened`.

## Logs and alerts

One line on stderr per request: `continue` or `403`, the body bytes seen, the
time taken, and what happened. Token text is never logged, with `--echo-token`
or without.

Alerts are the OCSF events every honeyhook enforcement point writes, with
`enforcement_point` `envoy-filter` and the request's `x-request-id` as
`metadata.correlation_uid`. An `x-request-id` that is longer than 256 bytes or
holds anything but printable ASCII is left out.

An alert can also say who and what made the request, from request headers
that you name. None is named by default.

| Option | Alert member |
|---|---|
| `--actor-header <name>` | `unmapped.actor_id`: the account |
| `--source-application-header <name>` | `unmapped.source_application`: the product the request came through |
| `--session-header <name>` | `unmapped.session_id` |
| `--model-header <name>` | `unmapped.model` |
| `--agent-header <name>` | `unmapped.agent_id`: which agent, as the host names it |
| `--run-header <name>` | `unmapped.run_id`: one run of that agent |
| `--task-header <name>` | `unmapped.task_id`: the task the run is for |
| `--alert-label <key=value>` | A label on every alert, under `unmapped.labels`. Repeat for up to 16 |
| `--alert-label-header <key=name>` | A label whose value is read from the header `name` |

A header's value is used only if the request has the header exactly once,
the value is 1 to 256 bytes of UTF-8 without control or invisible format
characters, and nothing is found in it (it is screened as the body is).
Otherwise the member is left out; a value is never cut short. The values that
pass are screened once more joined together: if a token turns up across two
of them, the alert carries none. With small decode limits a clean value that
looks like base64 or hex (a 48-character hexadecimal trace id, say) can
itself exceed the decode budget when it is screened, and is then left out.

The filter refuses to start on a label that breaks the rules: a key is 1 to
64 characters from `a-z`, `0-9`, `_`, `.` and `-`, and starts with a letter
or a digit. It also refuses a header name that starts with `--`, which is
the next option after a name that was forgotten. A label from `--alert-label`
wins over one from a header with the same key.

These headers describe the caller and do not authenticate it. Name headers
that Envoy or your identity filter sets or overwrites, not ones a client can
send unchanged. They need `request_header_mode: SEND`, Envoy's default, which
the request reference needs too; no other Envoy setting changes. The members
are specified in [the alert format](../../docs/spec/alert-format.md#caller-context).

In dry-run every request continues and each would-be deny raises one alert
marked dry-run.

## Keep the port private

Nothing authenticates the caller: there is no signing secret and no TLS. The
trust boundary is the network between Envoy and the filter. Whoever can reach
the port can ask whether a string is a token, one guess per request, and can
fill the alert stream. So:

- keep the default loopback address when Envoy runs on the same host or in
  the same pod;
- otherwise bind an address on a private network that only Envoy can reach,
  and enforce that with a firewall or a network policy;
- never expose the port to the internet or to the workloads being screened.

The filter prints a warning at startup when its address is not loopback.

The filter does not limit connections, streams per connection, idle time or
scans running at once. Each stream can hold one message of up to
`--max-message-mib` (about twice that in memory while it is decoded). With
only Envoy able to reach the port, Envoy's own limits bound all of this; an
exposed port would not be bounded.

## Try it

[`examples/docker-compose.yaml`](examples/docker-compose.yaml) runs Envoy
v1.40.2 in front of a stand-in upstream that prints what reaches it. The
commands are at the top of that file.

## The protobuf code

`src/generated` is Rust generated from Envoy's `.proto` files and checked in,
so a build needs no `protoc`. [`proto/README.md`](proto/README.md) says where
the files come from and how to regenerate.
