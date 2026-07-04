# SentinelManager (Go)

The production central fleet manager for SentinelFirewall — the console big
companies and ministries log into to see and control every appliance.

Memory-safe (Go), single static binary, stdlib `net/http` TLS, dependency-free
(`go.mod` has zero external requires). This **replaces** the C++ reference manager
in `../manager/` for production; the C++ one is kept as a contract reference /
local test harness.

## Build

```sh
cd manager-go
go build -o sentinel-manager .      # Go 1.21+
```

Produces a single static `sentinel-manager` binary. Cross-compile for the mgmt
host with e.g. `GOOS=linux GOARCH=amd64 go build -o sentinel-manager .`.

## Run

```sh
export SENTINEL_MANAGER_ADMIN_TOKEN=$(openssl rand -hex 24)   # operator/console auth
export SENTINEL_MANAGER_ENROLL_TOKEN=$(openssl rand -hex 24)  # appliances present this once
# production TLS (otherwise plain HTTP — front with a TLS-terminating proxy):
export SENTINEL_MANAGER_TLS_CERT=/etc/sentinel-manager/tls.crt
export SENTINEL_MANAGER_TLS_KEY=/etc/sentinel-manager/tls.key
./sentinel-manager
```

| Env | Default | Purpose |
|---|---|---|
| `SENTINEL_MANAGER_PORT` | 9700 | listen port |
| `SENTINEL_MANAGER_BIND` | all | bind address |
| `SENTINEL_MANAGER_ENROLL_TOKEN` | — | shared one-time token new appliances present (enrollment disabled if unset) |
| `SENTINEL_MANAGER_ADMIN_TOKEN` | — | operator API / console bearer token (operator API disabled if unset) |
| `SENTINEL_MANAGER_STORE` | /var/lib/sentinel-manager/fleet.json | persisted fleet state (0600) |
| `SENTINEL_MANAGER_TLS_CERT` / `_KEY` | — | enable native HTTPS when both set |

Open the console at `https://<manager>:9700/` and paste the admin token.

## Connect an appliance

On each SentinelFirewall appliance:

```sh
export SENTINEL_FLEET_URL=https://<manager>:9700     # http:// if running without TLS
export SENTINEL_FLEET_TOKEN=<the SENTINEL_MANAGER_ENROLL_TOKEN value>
# (SENTINEL_FLEET_NOVERIFY=1 only for a self-signed lab manager)
```

The appliance's `FleetConnector` enrolls, then heartbeats its full `statistics()`
every 60s and pulls assigned policy. (Policy is received but applied via the
appliance's separate **validated** path — Phase C.3 — never as arbitrary config.)

## API (the contract both managers implement)

Appliance-facing: `POST /api/v1/fleet/enroll`, `POST /api/v1/fleet/heartbeat`,
`GET /api/v1/fleet/policy?appliance_id=…`.
Operator (admin bearer): `GET /api/v1/manager/appliances|appliance?id=|policies|health`,
`POST /api/v1/manager/policies`, `POST /api/v1/manager/assign`.

## Security notes

- Appliance keys are stored only as salted SHA-256 hashes; token/key checks are
  constant-time (`crypto/subtle`).
- Run behind TLS in production (native via `*_TLS_*`, or a terminating proxy).
- The console UI is a build-step-free embedded page (`console.html`, `go:embed`);
  it can be upgraded to a React/Vite SPA without changing the API.
