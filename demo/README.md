# gitseal demo

A self-contained local demo of `sealdctl` — the **real** broker in front of a tiny
in-process stub GitLab, plus a freshly-minted synthetic repo. No cluster, no real
GitLab, no real secrets: every value on screen is a placeholder, every key is a
throwaway generated per run.

It exists for two reasons: to let anyone try the CLI end to end in one command, and
to record the per-case GIFs in [`../docs/gif/`](../docs/gif) reproducibly.

## Try it

```bash
./demo/setup.sh                 # build sealdctl + broker, start broker, build the repo
source /tmp/gitseal-demo/env.sh # load the demo env into your shell

sealdctl doctor
sealdctl tree
sealdctl env list
sealdctl unseal --svc web --env prod --name LOG_LEVEL   # → info (a placeholder)
sealdctl seal   --svc web --env staging --from web.env
```

The demo PAT is `demo-pat` (a Maintainer on the demo project against the stub GitLab);
a demo SSH key is generated and registered, so the **preferred** SSH challenge-auth
path works too — `unseal` uses it by default.

## Re-record the GIFs

```bash
./demo/record.sh   # needs vhs (github.com/charmbracelet/vhs) + ttyd + ffmpeg
```

Regenerates every `docs/gif/<case>.gif` from scratch against a fresh demo.

## What's here

| File | Purpose |
|---|---|
| `setup.sh` | build + start the broker, mint keys, build the synthetic repo, write `env.sh` |
| `record.sh` | run `setup.sh`, generate one VHS tape per case, render the GIFs into `docs/gif/` |
| `demoserver/` | the demo binary: the real `internal/broker` + an in-process stub GitLab |

## Not for production

`demoserver` persists its project **private** identity to the state dir so the setup
can self-check decryption. A real deployment never does this — the whole point of the
broker is that the private key never leaves it. Everything here is synthetic and
disposable.
