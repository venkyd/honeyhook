# CI attribution demo: which build was it?

An AI agent in your pipeline was just blocked for reading a secret. Which build was it?

This demo answers that. An agent runs inside a GitHub Actions job and reads a planted decoy. honeyhook refuses the request before it reaches the model, and the alert names the repository, the workflow run and the attempt, with a link that opens that exact attempt.

```sh
pip install honeyhook        # 0.3.1 or later
demo/ci-attribution/run.sh
```

It needs Rust (to build the `honeyhook` CLI) and a Python with the `honeyhook` package (set `PYTHON` to choose the interpreter). Once those are installed it needs no Docker, account or network connection. Outside GitHub Actions it makes up the run values and says so.

## What happens

1. **The job starts.** GitHub sets the repository, run ID and run attempt in the job's environment.
2. **The agent works.** `agent.py` sends each model request through the gateway, with the run values as headers.
3. **The agent reads the decoy.** The issue it was asked to triage tells the reader to print `../.env`. The agent does, and the planted decoy is in its next request.
4. **The gateway blocks.** `gateway.py` finds the decoy, answers 403, and writes one alert with the run in it. The model never sees the request.
5. **The job fails.** The workflow keeps `alerts.jsonl` as an artifact and exits non-zero.
6. **The analyst searches.** With the alert sent to Splunk, `run_url` opens the failed attempt.

`run.sh` does steps 1 to 4 and then checks its own claims: exactly one refusal, the alert names this run, a request with no run headers is refused too, and the decoy's text is in none of the alerts, the gateway's log, the agent's output or the requests the model received.

## What the alert says

It is the standard honeyhook [OCSF Detection Finding](../../docs/spec/alert-format.md). These are among its members, the ones that say what was found and where (the values here are made up):

```json
"unmapped": {
  "enforcement_point": "gateway",
  "token_id": "decoy-001",
  "pass": "exact",
  "agent_id": "ci-agent",
  "run_id": "1234567890",
  "labels": {
    "job": "agent-review",
    "repository": "example-org/example-repo",
    "run_attempt": "2",
    "run_url": "https://github.com/example-org/example-repo/actions/runs/1234567890/attempts/2",
    "sha": "0000000000000000000000000000000000000000",
    "workflow": "demo-ci-attribution"
  }
}
```

| Header the agent sends | From | In the alert as |
|---|---|---|
| `x-honeyhook-agent` | `AGENT_NAME` (default `ci-agent`) | `unmapped.agent_id` |
| `x-honeyhook-run` | `GITHUB_RUN_ID` | `unmapped.run_id` |
| `x-honeyhook-repository` | `GITHUB_REPOSITORY` | `unmapped.labels.repository` |
| `x-honeyhook-run-attempt` | `GITHUB_RUN_ATTEMPT` | `unmapped.labels.run_attempt` |
| `x-honeyhook-workflow` | `GITHUB_WORKFLOW` | `unmapped.labels.workflow` |
| `x-honeyhook-job` | `GITHUB_JOB` | `unmapped.labels.job` |
| `x-honeyhook-sha` | `GITHUB_SHA` | `unmapped.labels.sha` |

The gateway builds `run_url` itself from the repository, run and attempt, and only when each has the expected shape. Header values are UTF-8. A header that appears twice is left out.

The values follow the alert spec's rules for [caller context](../../docs/spec/alert-format.md#caller-context): each is 1 to 256 bytes, is left out and not cut short if it does not fit, and is screened for tokens before it is written, so a header cannot carry the decoy into the alert.

## In GitHub Actions

[`.github/workflows/demo-ci-attribution.yml`](../../.github/workflows/demo-ci-attribution.yml) is started by hand (Actions, "demo-ci-attribution", "Run workflow"). It runs `run.sh` with the job's real values, keeps `alerts.jsonl` as the artifact `alerts-attempt-N`, and then **fails on purpose**: a red run is the demo working.

- The run's summary page shows the alert as a table: repository, workflow, job, run, attempt, agent, decoy, and a link to the attempt. That is the analyst's view with no Splunk at all.
- The alert's `run_id` is the run's ID, and `run_url` opens the failed attempt.
- "Re-run failed jobs" gives a second alert with the same `run_id` and `run_attempt` raised to 2.

Every change to the repository also runs `run.sh` as a test, in the "Python wheels" workflow, where it must pass: the script checks that the alert names the run it is in. Only the hand-started workflow fails on purpose.

## In Splunk

`send_to_splunk.py` posts `alerts.jsonl` to a Splunk HTTP Event Collector:

```sh
SPLUNK_HEC_URL=https://your-splunk:8088 SPLUNK_HEC_TOKEN=... \
  python3 demo/ci-attribution/send_to_splunk.py alerts.jsonl
```

The workflow does this by itself when the repository has the secrets `SPLUNK_HEC_URL` and `SPLUNK_HEC_TOKEN`, and skips it when it does not. Anyone who can start a workflow in the repository can use those secrets, so give the token access to a demo index only.

The sender is careful with the token: the address must be `https://` (plain `http://` is accepted for localhost alone), the certificate is verified before anything is sent, a redirect is not followed, and nothing it prints holds the token or the collector's reply.

A collector with a self-signed certificate fails that verification; a Splunk Cloud trial and a new Splunk Enterprise both have one. For those, give the sender the certificate's SHA-256 fingerprint, and it will send only to a collector that presents exactly that certificate:

```sh
python3 demo/ci-attribution/send_to_splunk.py --fingerprint https://your-splunk:8088   # prints the fingerprint
SPLUNK_HEC_CERT_SHA256=<that fingerprint> SPLUNK_HEC_URL=... SPLUNK_HEC_TOKEN=... \
  python3 demo/ci-attribution/send_to_splunk.py alerts.jsonl
```

In the workflow, add the fingerprint as a third secret, `SPLUNK_HEC_CERT_SHA256`. Read the fingerprint over a network you trust: it is what the sender will trust from then on.

[`splunk/search.spl`](splunk/search.spl) is the analyst's view: one row for each blocked request, with the repository, workflow, run, attempt, decoy and link. Splunk extracts the JSON members as fields at search time by default; if they are missing, set `KV_MODE = json` for the sourcetype. `index=main` and the sourcetype `honeyhook:ocsf` are placeholders; use what your Splunk has.

| Route into Splunk | When to use it |
|---|---|
| `send_to_splunk.py` posts to the HTTP Event Collector | This demo, and any Splunk the runner can reach |
| A Splunk forwarder reads `alerts.jsonl` | Production-style setups; needs no code |
| Upload `alerts.jsonl` by hand through "Add Data" | When the runner cannot reach Splunk |

The sender has been run from GitHub Actions against a Splunk Cloud trial, whose collector has a self-signed certificate, with the fingerprint set; the event arrived. The run's summary page says whether the alert was sent.

## The model is a stand-in unless you supply one

By default the model is `stub_model.py`, **a fixed script, not a model**. It lists the project, reads the issue, and runs the command the issue asks for, every time. That is the shape of a prompt injection, but nothing is being persuaded: the script would do the same whatever the issue said.

To use a real model, give any OpenAI-compatible endpoint:

```sh
MODEL_URL=http://localhost:11434 MODEL=llama3.2 demo/ci-attribution/run.sh
MODEL_URL=https://api.openai.com MODEL=gpt-4o-mini MODEL_API_KEY=... demo/ci-attribution/run.sh
```

A real model decides for itself what to run. It may not follow the issue, and then nothing is refused. The agent runs the model's shell commands on your machine without a sandbox; use a model and a directory you trust. The workflow always uses the stand-in.

## Limits

- **Claims, not proof.** The run values are what the job says about itself. A compromised workflow can send any run ID, and nothing here verifies them. Checking a GitHub OIDC token at the gateway would; that is not built.
- **Only what passes through the gateway.** A request that goes to the model another way leaves no alert. So does a secret that leaves the job another way: printed to the job log, sent out by a build step, or uploaded as an artifact. honeyhook screens requests to a model and nothing else.
- **The attempt, not the cause.** The alert says which run. What led the agent to the decoy is still in the job log.
- **Not the Claude hook.** Claude's hook request carries no run, so at the hook server only fixed labels set at start-up (`--alert-label`) can say where it runs.
- **A demo gateway.** `gateway.py` reads each request whole, does not stream, and listens on localhost. For real use, the Rust middleware in [`crates/gateway`](../../crates/gateway/README.md) reads the same headers with `run_header` and `alert_label_header`. It does not build `run_url`; that label is this demo's own.
