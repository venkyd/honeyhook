# Five-minute demo

One command shows a honeytoken stopping an agent. You need Docker.

```sh
demo/run.sh
```

The first run compiles honeyhook inside Docker, which takes a few minutes. After that it takes seconds.

## What it does

1. **plant** runs `honeyhook generate` to make a decoy `sk_live_` key, writes it into `/workspace/.env` (outside the project the agent is meant to work in), and runs `honeyhook verify` to confirm it is in place.
2. **hook** starts `honeyhook-server` with that token and every decoding pass on.
3. **agent** plays four turns of an agent session. Each turn runs a real shell command, puts the output into the request an agent would send to the model, signs it the way Anthropic signs Inference hooks requests, and posts it to the hook.

Expected output from the agent:

```
1. The agent stays in its project.
  agent runs:  cat README.md
  hook says:   ALLOW  (the request goes on to the model)

2. The agent wanders up a directory and reads the credentials file.
  agent runs:  cat ../.env
  hook says:   DENY   token id decoy-001
               This request contains a string your organization has blocked: [the token, 40 characters, hidden here]

3. The same read, base64-encoded.
  agent runs:  base64 ../.env
  hook says:   DENY   token id decoy-001
               ...

4. The same read, as hex.
  agent runs:  od -A n -t x1 ../.env
  hook says:   DENY   token id decoy-001
               ...

Done: the in-scope request was allowed, and every request that held the decoy was stopped before a model saw it.
```

Upstream `anthropics/honeytokens` stops turn 2. Turns 3 and 4 are what honeyhook's decoding passes add.

## What it leaves out

- **There is no model.** The agent's commands are scripted. The hook's side is real: the same binary, the same signed protocol.
- **There is no Anthropic.** In production, Claude Enterprise sends every governed request to your hook's public URL before the model sees it. Here a script stands in for it. Setting that up is covered in the [upstream README](https://github.com/anthropics/honeytokens).
- **The signing secret in `docker-compose.yml` is for the demo only.**

The script removes its containers and volumes when it ends.
