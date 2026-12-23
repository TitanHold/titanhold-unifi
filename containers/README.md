# Containerized Self-Hosted UniFi Test Stacks

**Verified OCI digests:** `2026-12-21` (all `image:` references are pinned to multi-arch `linux/amd64` + `linux/arm64` digests resolved live from GHCR / Docker Hub).

Two loopback-bound (`127.0.0.1`) compose stacks are provided so you can test `titanhold-unifi` against real Ubiquiti self-hosted software before physical hardware arrives.

## Choosing a Stack

| Feature | `containers/unifi-os-server/` | `containers/unifi-network/` |
| --- | --- | --- |
| Software | **UniFi OS Server** (`v2.0.0`, community-packaged official Ubiquiti binary) | **UniFi Network Application** (`10.6.109-ls159`) + **MongoDB** (`8.0.40`) |
| Default URL | `https://127.0.0.1:11443` | `https://127.0.0.1:8443` |
| Local `X-API-Key` (`Control Plane -> Integrations`) | **Yes** (`/proxy/network/integration/v1/...`) | **No** (classic cookie/CSRF only unless linked to `unifi.ui.com`) |
| Remote Access / Cloud Connector (`api.ui.com`) | **Yes** (once linked to a free `unifi.ui.com` account) | Limited (no UniFi OS layer) |
| Legacy cookie + `X-CSRF-Token` | Yes | Yes |
| Container privileges | Needs Linux cgroup v2 (`cgroup: host`, `NET_RAW`, `NET_ADMIN`) | Unprivileged (Docker, rootless Podman, and CI-friendly) |
| Best for | Full local + Cloud Connector + `unifi_execute` testing | Automated CI smoke tests & classic Network API checks |

> **Security note:** Both stacks bind published ports to `127.0.0.1` by default (`UNIFI_BIND_ADDR=127.0.0.1`). Never commit `.env` files or exported `*.pem` certificates (both are gitignored).

---

## Quickstart A: UniFi OS Server (Full API + Cloud Connector)

> **Isolation requirement:** `unifi-os-server` requires `cgroup: host`, writable `/sys/fs/cgroup:rw`, `NET_RAW`, and `NET_ADMIN` to run systemd inside the container. Run it **only on a dedicated VM or disposable test host** — never on a shared multi-tenant production host.

Recommended when running Docker/Podman on a dedicated Linux VM (or WSL2 with cgroup v2 / Docker Desktop Linux containers):

```sh
cd containers/unifi-os-server
cp .env.example .env
docker compose up -d   # or: podman compose up -d
```

Verify readiness, strict default TLS rejection, and export the self-signed certificate:

```sh
uv run --offline python scripts/unifi_container_verify.py \
  --url https://127.0.0.1:11443 \
  --mode unifi-os-server \
  --wait-seconds 180 \
  --insecure-local \
  --export-cert exports/unifi-os-server.pem
```

Then open `https://127.0.0.1:11443` in your browser, complete the first-run setup wizard, mint a local API key under *Settings -> Control Plane -> Integrations*, export `UNIFI_LOCAL_API_KEY` (and `UNIFI_LOCAL_CA_BUNDLE=exports/unifi-os-server.pem`, or `UNIFI_CA_BUNDLE`), and re-run with `--ca-bundle` and `--probe-auth`:

```sh
uv run --offline python scripts/unifi_container_verify.py \
  --url https://127.0.0.1:11443 \
  --mode unifi-os-server \
  --ca-bundle exports/unifi-os-server.pem \
  --probe-auth
```

---

## Quickstart B: UniFi Network Application + MongoDB (Lightweight / CI)

Runs unprivileged (`no-new-privileges:true`, with MongoDB isolated on an `internal: true` Docker network) on Docker, Podman, or `ubuntu-latest` GitHub Actions (tested automatically by `.github/workflows/container-smoke.yml`):

```sh
cd containers/unifi-network
cp .env.example .env
# Edit .env to replace CHANGE_ME_* with unique alphanumeric passwords!
docker compose up -d   # or: podman compose up -d
```

Verify readiness, `/status` JSON, strict TLS rejection, unauthenticated probe, and cert export:

```sh
uv run --offline python scripts/unifi_container_verify.py \
  --url https://127.0.0.1:8443 \
  --mode unifi-network \
  --wait-seconds 180 \
  --insecure-local \
  --export-cert exports/unifi-network.pem
```

Windows PowerShell 5.1 equivalent:

```powershell
Set-Location containers\unifi-network
Copy-Item .env.example .env
# Edit .env to replace CHANGE_ME_* with unique alphanumeric passwords
docker compose up -d
Set-Location ..\..
uv run --offline python scripts/unifi_container_verify.py --url https://127.0.0.1:8443 --mode unifi-network --wait-seconds 180 --insecure-local --export-cert exports\unifi-network.pem
```

### Tear Down

```sh
docker compose down -v   # removes containers and local test DB volumes
```

> **Note on MongoDB initialization:** `init-mongo.sh` runs only on an empty `/data/db` volume and rejects placeholder `CHANGE_ME*` passwords. If you change `MONGO_PASS` after first start, recreate the volume with `docker compose down -v` and start again. MongoDB 8.0 requires a CPU with **AVX** support on `x86_64`. Review whether the `clusterMonitor` role in `init-mongo.sh` can be omitted in your target UniFi Network version (**Unverified / Confirm in Tenant**).
