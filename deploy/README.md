These files have been parsed, never built or started.

# Deployment on one machine

A compose file for the whole service. It is meant for one person's machine: the only ports are
on `127.0.0.1`, and webhooks arrive through a smee.io channel.

## What runs

| Service | What it does |
|---|---|
| `api` | receives webhooks, talks to GitHub, starts reviews |
| `temporal` | the workflow server (development mode, one database file) and its web interface |
| `worker-scan` | runs gitleaks, semgrep, bandit and osv-scanner |
| `worker-llm` | asks the model; one request at a time |
| `worker-sandbox` | sends eligible patches to the launcher |
| `sandbox-launcher` | builds and runs the patch test containers; holds the Docker socket |
| `egress-proxy` | the model worker's one way out, a hostname allowlist ([README](egress-proxy/README.md)) |
| `postgres` | attempts, stage results and the audit ledger |
| `otel-collector` | receives traces and metrics and sends them on |
| `smee` | brings webhooks from the smee.io channel to `api` |
| `lgtm` | offline variant only: Grafana with its stores on this machine |

Published ports, all on `127.0.0.1`: the API on 8080, Temporal's web interface on 8233 and,
offline, Grafana on 3000.

## Who holds which secret

| Secret file | Held by |
|---|---|
| `github-app.pem` | `api` |
| `github-webhook-secret` | `api` |
| `claude-code-oauth-token` | `worker-llm` |
| `sandbox-launcher-token` | `worker-sandbox`, `sandbox-launcher` |
| `postgres-password` | `postgres` |
| `postgres-dsn` | `api` and the three workers |
| `grafana-otlp-auth` | `otel-collector` (not offline) |
| `smee-url` | `smee` |

They are files in `~/.config/crossguard`, or in the directory `CROSSGUARD_SECRETS_DIR` names. A
container reads its own under `/run/secrets/`. Nothing secret belongs in `.env` or in `config/`.

## Setup

Run this in one shell, so that `umask` makes every file readable by you only.

```sh
umask 077
mkdir -p ~/.config/crossguard
cd ~/.config/crossguard

openssl rand -hex 32 > github-webhook-secret      # also goes into the GitHub App's settings
openssl rand -hex 32 > sandbox-launcher-token
openssl rand -hex 32 > postgres-password
printf 'postgresql://crossguard:%s@postgres:5432/crossguard\n' "$(cat postgres-password)" > postgres-dsn

# the private key the GitHub App's settings page made
cp /path/to/downloaded.private-key.pem github-app.pem

# run `claude setup-token`, then paste its token here; it is not shown
read -rs VALUE && printf '%s' "$VALUE" > claude-code-oauth-token; unset VALUE

# the channel address from https://smee.io/new, also the GitHub App's webhook address
read -rs VALUE && printf '%s' "$VALUE" > smee-url; unset VALUE

# Grafana Cloud only: paste `instance id:token`
read -rs VALUE && printf '%s' "$VALUE" | base64 | tr -d '\n' > grafana-otlp-auth; unset VALUE
```

Postgres reads its password only when its volume is new. A later change has to be made in the
database too.

Then, in the repository:

1. `cp deploy/config/api.toml ~/.config/crossguard/api.toml` and put your App id, installation,
   repository and user ids in the copy.
2. `cp deploy/.env.example deploy/.env` and fill it in. `CROSSGUARD_UID` and `CROSSGUARD_GID` are
   the owner of the secret files. `CROSSGUARD_API_CONFIG` is the copy of step 1.
3. Pull the image the launcher builds on, because the launcher does not:
   `docker pull` with the `base_image` of `config/sandbox-launcher.toml`.

## Start

With Grafana Cloud:

```sh
docker compose -f deploy/docker-compose.yml up --build -d
```

With local dashboards and no Grafana account:

```sh
docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.offline.yml up --build -d
```

More scan workers: add `--scale worker-scan=2`. Each may take 1792 MB more.

Upgrade `api` and all workers together: they share stored formats.

The collector's files are described in `deploy/otel`, the dashboards in `deploy/grafana`.

## Load test

`docker-compose.loadtest.yml` puts the service under load on this machine: a fake GitHub with
invented repositories, a stub in place of the model, and a sender of signed webhooks. The API, the
workflow server, the database and the scan workers are the real ones. It runs as its own project,
`crossguard-loadtest`, with its own volumes and its own keys, and has never been run.

What keeps it apart from real systems:

- The fake GitHub accepts any token. It is on the internal network only and publishes no port.
- No CrossGuard container has a way to the internet. `temporal` and `lgtm` keep the network their
  local web interfaces need. `sandbox-launcher` still holds the Docker socket.
- The sender starts only if the service's GitHub address is local, answers as the fake and was
  already asked by the service. It reads the webhook secret after that.
- Every secret comes from a directory of its own. Make throwaway keys; never copy a real one there.

Keys, once, in one shell:

```sh
umask 077
export CROSSGUARD_LOADTEST_SECRETS_DIR=~/crossguard-loadtest/keys
export CROSSGUARD_LOADTEST_OUT=~/crossguard-loadtest/results      # outside any repository
mkdir -p "$CROSSGUARD_LOADTEST_SECRETS_DIR" "$CROSSGUARD_LOADTEST_OUT"
(
  cd "$CROSSGUARD_LOADTEST_SECRETS_DIR" || exit
  openssl genrsa -out github-app.pem 2048
  openssl rand -hex 32 > github-webhook-secret
  openssl rand -hex 32 > sandbox-launcher-token
  openssl rand -hex 32 > postgres-password
  printf 'postgresql://crossguard:%s@postgres:5432/crossguard\n' "$(cat postgres-password)" > postgres-dsn
)
```

`deploy/.env` needs `CROSSGUARD_UID`, `CROSSGUARD_GID` (the owner of these directories) and
`DOCKER_GID`, as above. Then, with 1, 2 or 4 scan workers:

```sh
loadtest() {
  docker compose -f deploy/docker-compose.yml -f deploy/docker-compose.offline.yml \
    -f deploy/docker-compose.loadtest.yml "$@"
}

loadtest up --build -d --scale worker-scan=1

loadtest run --rm loadtest loadtest run \
  --config /etc/crossguard/api.toml --api-url http://api:8080 \
  --count 200 --burst --deadline 3600 \
  --workers scan=1,llm=1,sandbox=1 --stub-delay 2 \
  --commit "$(git rev-parse HEAD)" --note "what else runs on this machine" \
  --out /results/scan-1-burst
```

`--rate 0.5` in place of `--burst` sends one webhook every two seconds. Each run needs a directory
of its own. It writes `measurement.json` and `report.md`; `crossguard loadtest report` makes the
report again from the measurement. What the sender cannot see, it takes from you: `--workers`,
`--stub-delay` and `--commit` are only written down, so they have to match what is running.

A run uses pull requests that no earlier run has opened; the fake has 500. For new ones, start it
with another seed and restart the API, which asks the fake at its start only:

```sh
export CROSSGUARD_LOADTEST_SEED=2
loadtest up -d fake-github && loadtest restart api
```

At the end, `loadtest down -v` removes the containers and the volumes of the load test.

How to read a report: n and the outcomes come first. A review that waits too long in a queue is
ended by the workflow's own limit of 15 minutes and counts as ended without a result. p99 is given only for
200 values or more. All parts share one machine and its memory, so a number says nothing about
another machine. Do not put a report into the repository.

## Limits

- `worker-scan` reaches the internet directly. osv-scanner asks `api.osv.dev`, and the pipeline
  passes a scanner no proxy variable. The worker holds no App key, model token, launcher token
  or Grafana credential, but it does hold the database address and password. Closing this needs
  a change in the pipeline's `tool_env`.
- `sandbox-launcher` holds the Docker socket, which is root on this machine. It offers two
  operations with fixed limits, behind a token, on a network only `worker-sandbox` shares.
- All services share one Postgres role. Traffic between containers is not encrypted. Temporal
  has no login: whoever can use this machine can use its web interface.
- The proxy does not stop data sent to the allowed host.
- The channel address shows in the process list of the `smee` container. Whoever knows it can
  read the deliveries; a forged one fails the signature check.
- The Debian and Alpine packages (git, tinyproxy) and the Python build tool are not pinned.

## Room

- Memory limits add up to 4672 MB, and to 5952 MB in the offline variant, with one scan worker.
  A sandbox run takes up to 1 GB on top, which does not fit a Docker of 6 GB in the offline
  variant.
- The load test adds up to 5760 MB with one scan worker. Each further one needs 1792 MB, so two
  or four do not fit a Docker of 6 GB.
- The `checkouts` volume holds up to three trees of 500 MB for each try of a review. What a
  killed process leaves there stays about an hour. Plan several GB.

## Not checked

- No image has been built and no container started, on macOS or Linux.
- `package/claude` as the path inside the npm archive; whether `claude` runs on this Python image
  with a read-only root; which hosts it contacts.
- The path of the build plugin inside the Docker image, and building with an empty
  `DOCKER_CONFIG`.
- Whether a new named volume takes the mode (checkouts) and the owner (Temporal) of the directory
  in the image, on each platform.
- tinyproxy's directives, its log, and its behaviour with a read-only root.
- Temporal's development server on all addresses with a read-only root; its health command.
- Postgres with `no-new-privileges` and a read-only root; reading secret files with mode 0600 on
  Linux; the local Grafana image as a user other than root.
- smee parses each delivery and writes it again before it forwards it. A delivery whose text
  changes on the way fails the signature check.
- The scanners inside 512 MB of `/tmp` and 1792 MB of memory.
- The model and sandbox workers mount the checkouts read-only. A check at their start must not
  ask for a writable directory there.
- The load test as a whole: with Temporal, with Docker and with real scanners. There is no number.
- Whether the development server fills in the backlog statistics the sender asks for.
- The delay of the model stub: the pipeline's model stages make no call yet, so the stub is not
  asked.
- The fake GitHub against recorded answers of the real one. It has no rate limits and is never slow.
- semgrep and osv-scanner without a way to the internet.
- Whether `/.dockerenv` exists in the load test's containers; the fake GitHub looks for it before
  it listens on the container network.
