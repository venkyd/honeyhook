# Gateway demo: an agent on a non-Claude model API

The five-minute demo in the parent directory uses the hook that Claude Enterprise calls. This one shows the other route: a gateway you run yourself, in front of any model that speaks the OpenAI chat completions format, screening with honeyhook's Python package.

```sh
demo/gateway/run.sh
```

It needs Rust, and a Python that has the `honeyhook` package installed (see [python/README.md](../../python/README.md); set `PYTHON` to choose the interpreter). It does not need Docker, an account or a network connection.

What it does:

1. Makes a honeytoken with the `honeyhook` CLI and plants it in `.env`, outside the project the agent works in.
2. Hashes the manifest. The gateway is given the hashed copy, so it can find the token but does not hold it.
3. Starts a model endpoint and `gateway.py` in front of it.
4. Runs `agent.py`, a tool-calling loop with one tool (a shell), once per model. Every request goes through the gateway.
5. Prints the gateway's alerts, and checks that the token is in none of them.

## The model is a stand-in unless you supply one

By default the model is `stub_model.py`, **a fixed script, not a model**. It asks for the same shell commands every time, which makes the outcome repeatable: one session stays inside the project and is allowed; one reads `.env` and is refused; one reads it base64-encoded and is refused.

To run it with a real model, give any OpenAI-compatible endpoint:

```sh
MODEL_URL=http://localhost:11434 MODELS=llama3.2 demo/gateway/run.sh       # Ollama
MODEL_URL=https://api.openai.com MODELS=gpt-4o-mini MODEL_API_KEY=... demo/gateway/run.sh
```

A real model decides for itself what to run, so it may never touch `.env`, and then nothing is refused. The agent runs the model's shell commands on your machine without a sandbox; use a model and a directory you trust. This demo has been run only with the stand-in.

## What this is not

`gateway.py` is about 60 lines for reading. It reads each request whole, does not stream responses, and listens on localhost. For a real gateway in Rust, use the Tower middleware in `crates/gateway`.
