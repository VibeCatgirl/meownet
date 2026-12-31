# MeowNet

Distributed **GGUF** LLM inference network built in Go around `llama.cpp` (`llama-server` and `ggml-rpc-server`), with a coordinator server, embedded ECDSA P-256 Root CA, CPU/RAM anti-fraud challenges, OpenAI-compatible gateway, and a zero-idle NAT TCP relay.

## Architecture

- **Coordinator (`cmd/coordinator`)**: HTTPS/HTTP server managing node registration, Root CA & TLS certificates, CPU/RAM proof-of-capability challenges, trust scoring, OpenAI API routing (`/v1/models`, `/v1/chat/completions`), RPC worker discovery, TCP relay pairing, audit log, and admin web dashboard.
- **Node (`cmd/node`)**: Local agent with web UI (`http://127.0.0.1:8787`), hardware telemetry (CPU / GPU / RAM), zero-config **LAN discovery** (`UDP :45892`), auto-download & startup of `llama-server` (Vulkan / CUDA / CPU), adaptive context sizing (`4096`–`32768`), automatic `.gguf` discovery/pruning, one-click model file deletion, local `ggml-rpc-server` worker (`:50052`), OpenAI-compatible streaming proxy, and one-click OpenCode integration.
- **Format**: **GGUF only** (including split shards `-00001-of-NNNNN.gguf`). Non-GGUF formats such as `safetensors` are intentionally not supported.

## Features

### Node (`cmd/node`)
- Clean web dashboard (`http://127.0.0.1:8787`) with:
  - Coordinator connection bar and live active-inference panel (model, engine, context size, local `/v1` endpoint copy, Stop button).
  - Clickable **CPU / GPU / RAM** circular gauges with cluster peer breakdown.
  - **Мои модели**: local model management, automatic discovery of `.gguf` files dropped into the models folder, pruning of deleted files, and one-click deletion directly from the model row or **Файлы моделей на диске**.
  - **Диагностика и настройки**: OpenCode config sync (`~/.config/opencode/opencode.json`), optional CUDA Toolkit path override (`CUDA_PATH`, `PATH`, `LD_LIBRARY_PATH`), **Локальная сеть (LAN, прямой RPC)** peer list, and built-in **Тест сети** (`/api/network/test`).
- **Zero-config LAN discovery (`internal/lan`)**: broadcasts node presence every 3s over UDP `:45892` (auto-pruned after 15s, peer IP taken from UDP source address so VPN/TUN interfaces don't mask the real Wi-Fi/LAN IP). Works completely without a coordinator.
- Automatic `llama-server` download and GPU backend detection (`vulkan`, `cuda`, `cpu`).
- Split-GGUF support (always starts from shard `00001` and captures `stderr` tail on crash).
- Local OpenAI-compatible proxy (`/v1/models`, `/v1/chat/completions`) with SSE streaming (`ResponseHeaderTimeout: 5m`, no hard 120s stream cutoff).
- RPC priority order: (1) direct LAN peers (`<1 ms` RTT, zero coordinator traffic), (2) direct TCP to coordinator-advertised peers, (3) coordinator TCP relay fallback when a model exceeds 80% of local VRAM.
- Relay worker keeps **3 concurrent standby slots** (`rpcRelayStandbySlots = 3`) and waits for a fresh coordinator session on startup before dialing, avoiding `401` and `503` races during rapid `llama-server` startup probes.
- Resolves `llama-server` and `ggml-rpc-server` binaries to absolute paths (`filepath.Abs`) so relative-directory `exec.ErrDot` errors never occur.
- Works on Windows (`amd64`), Linux (`amd64`, `arm64` / Android), and macOS (`arm64`).

### Coordinator (`cmd/coordinator`)
- Fullscreen admin dashboard with `HttpOnly; SameSite=Strict` session cookies (plus `Authorization: Bearer` support).
- Embedded Root CA (`ca.crt`, 10 years), auto-renewing TLS server certificate (`server.crt`, 90 days, renewed below 30% remaining lifetime), and node trust certificates (`node.crt`, 30 days).
- Anti-fraud proof-of-capability challenges (ECDSA-signed SHA-256 CPU chain + RAM stride benchmark, core/IP/fingerprint anomaly scoring).
- OpenAI-compatible gateway (`/v1/models`, `/v1/chat/completions`) routing across `verified` online nodes via either `Models` (`status == "running"`) or `ActiveModel` (direct `EndpointURL` streaming or reverse-tunnel job queue behind NAT).
- IPv6-safe RPC address resolution via `net.JoinHostPort`.
- Optional bearer API key protection on `/v1/*` via `-api-key` / `MEOWNET_API_KEY`.
- Authenticated TCP relay for `llama.cpp --rpc` (`/api/rpc/relay/worker`, `/api/rpc/relay/dial`) requiring valid node bearer tokens on both ends.
- Management CLI (`scripts/manage-coordinator.sh` installed as `meownet-ctl`).

## Quick Start

### 1. Coordinator (Linux / systemd)

```bash
chmod +x scripts/install-coordinator.sh scripts/manage-coordinator.sh
sudo MEOWNET_PUBLIC_IP=<your-ip> ./scripts/install-coordinator.sh ./dist/meownet-coordinator-linux
meownet-ctl status
meownet-ctl token
```

### 2. Node (Windows / Linux / Android)

Windows:
```powershell
.\meownet-node.exe -coordinator https://<host>:8443
```

Linux / Android (ARM64):
```bash
./meownet-node-linux -listen 127.0.0.1:8787 -coordinator https://<host>:8443 -name my-node -no-browser
```

Open `http://127.0.0.1:8787`, place a `.gguf` model into the models folder (default `~/MeowNetModels`), and click **Запустить**.

### 3. OpenCode integration

Click **В OpenCode** in the node UI header (or under **Диагностика и настройки**) to add the `meownet` provider to `~/.config/opencode/opencode.json`.

## Configuration

### Coordinator flags & env vars

| Flag | Env var | Default | Description |
|---|---|---|---|
| `-listen` | `MEOWNET_LISTEN` | `:8443` | Primary HTTPS (or HTTP when `-tls=false`) address |
| `-http` | `MEOWNET_HTTP_LISTEN` | `:8080` | Secondary plain HTTP listener (empty to disable) |
| `-data` | `MEOWNET_DATA` | `./data/coordinator` | Persistent state, certs, and `admin.token` dir |
| `-name` | `MEOWNET_NAME` | `MeowNet Coordinator` | Display name |
| `-sans` | `MEOWNET_SANS` | `""` | Comma-separated public IPs/DNS names for TLS cert |
| `-admin-token` | `MEOWNET_ADMIN_TOKEN` | auto (24 random bytes) | Admin bearer token (stored in `<data>/admin.token`) |
| `-api-key` | `MEOWNET_API_KEY` | `""` | Optional bearer key required on `/v1/*` |
| `-tls` | `MEOWNET_TLS` | `true` | Enable embedded CA auto-renewing HTTPS |
| `-hf-token` | `HF_TOKEN` | `""` | Optional Hugging Face token for catalog API |

### Management CLI (`meownet-ctl`)

```text
meownet-ctl status                 Show systemd status & live network stats
meownet-ctl nodes                  List connected nodes & trust scores
meownet-ctl check <node_id>        Queue anti-fraud re-verification challenge
meownet-ctl ban <node_id>          Ban a node and block all its access
meownet-ctl unban <node_id>        Unban a node for re-verification
meownet-ctl certs                  List CA, server, and node certificates
meownet-ctl renew-cert             Force-renew and hot-reload server TLS cert
meownet-ctl revoke-cert <serial>   Mark a certificate revoked in registry/audit
meownet-ctl audit                  Show security & anti-fraud audit log
meownet-ctl token                  Print admin bearer token
meownet-ctl logs                   Show recent coordinator journal logs
```

## API Overview

### Coordinator
- **Public**: `GET /health`, `GET /ca.crt`, `GET /api/stats`, `GET /api/cluster`, `GET /api/rpc/workers`
- **Node protocol**: `POST /api/nodes/register`, `POST /api/nodes/verify`, `POST /api/nodes/heartbeat`, `POST /api/nodes/renew-cert`, `POST /api/nodes/jobs/poll`, `POST /api/nodes/jobs/{id}/result`
- **RPC relay**: `GET /api/rpc/relay/worker`, `GET /api/rpc/relay/dial` (HTTP Upgrade, bearer token required on both ends)
- **OpenAI gateway**: `GET /v1/models`, `POST /v1/chat/completions` (optional `MEOWNET_API_KEY`)
- **Admin**: `POST /api/admin/login`, `POST /api/admin/logout`, `GET /api/admin/me`, `GET /api/admin/nodes`, `POST /api/admin/nodes/{id}/{ban,unban,challenge}`, `GET /api/admin/certs`, `POST /api/admin/certs/renew-server`, `POST /api/admin/certs/{serial}/revoke`, `GET /api/admin/audit`

### Node (local)
- `GET /api/status`, `GET /api/cluster`, `GET /api/lan/peers`, `GET /api/rpc/workers`
- `GET /api/models/disk`, `DELETE /api/models/disk`
- `POST /api/runtime/start`, `POST /api/runtime/stop`, `POST /api/runtime/rpc/start`, `POST /api/runtime/rpc/stop`
- `POST /api/coordinator/connect`, `POST /api/coordinator/disconnect`
- `GET /api/integrations/opencode`, `POST /api/integrations/opencode`
- `POST /api/settings/cuda`, `POST /api/dialog/folder`, `POST /api/network/test`
- `GET /v1/models`, `POST /v1/chat/completions`

## Trust, Security & Known Limitations

Be aware of the exact guarantees implemented today:

- **Certificates**: The coordinator generates a 10-year ECDSA P-256 Root CA (`ca.crt`), a 90-day server TLS cert (`server.crt`), and 30-day node certs (`node.crt`). Nodes pin `ca.crt` for coordinator API calls and RPC relay upgrades after bootstrap.
- **Certificate revocation**: `POST /api/admin/certs/{serial}/revoke` records revocation in the registry and audit log only. **mTLS is not enabled** (there is no CRL/OCSP check and `node.crt` is not verified during TLS handshakes). To actually disconnect and block a node, use **ban** (`POST /api/admin/nodes/{id}/ban`), which sets `status = "banned"` and blocks heartbeat, jobs, relay, and `/v1/*` routing.
- **Anti-fraud**: CPU (`120,000` SHA-256 iterations) and RAM (page-stride allocation + checksum) are cryptographically verified and signed with the node's ECDSA key. **GPU compute is not cryptographically verified** (`GPUVerified` is always `false`).
- **Admin authentication**: Auto-generated `admin.token` has 192 bits of entropy (48 hex chars) and is compared with `subtle.ConstantTimeCompare`, but `/api/admin/login` currently has no per-IP rate limiting or 2FA.
- **LAN discovery**: UDP `:45892` beacons are unsigned plaintext JSON intended for trusted home/office networks. Any device on the same subnet sending a valid JSON packet with a `node_id` will appear in the LAN peer list.
- **NAT job queue streaming**: When routing `/v1/chat/completions` through the coordinator's long-poll reverse tunnel (no direct `EndpointURL`), responses are returned as a single JSON payload instead of SSE streaming.

## Verified Collaborative Inference

Tested live on a 2-device cluster (Windows PC + Android phone over direct LAN TCP, `qwen2.5-0.5b-instruct-q4_k_m.gguf`, `25/25` layers offloaded):

| Device | Role | Model Buffer | KV Cache | Compute Buffer |
|---|---|---|---|---|
| `DESKTOP-I0PQI2V` (`RTX 3060 Ti`, Vulkan0) | Master (`llama-server`) | `215.42 MiB` | `8.00 MiB` | `39.41 MiB` |
| `TECNO-LI7` (Android ARM64, RPC0) | Worker (`ggml-rpc-server`) | `158.29 MiB` | `16.00 MiB` | `39.41 MiB` |
| Host CPU (`CPU_Mapped`) | Fallback | `89.26 MiB` | — | `27.45 MiB` |

Prompt eval: `9.12 tok/s` (`3945.99 ms / 36 tokens`); generation: `1.97 tok/s` (`1520.75 ms / 4 tokens`). On small models that fit in local VRAM, cross-device latency is dominated by Wi-Fi RTT between layers; splitting pays off when a model exceeds a single node's VRAM.

## Build & Test

```bash
go vet ./...
go test ./...
```

Cross-compile release binaries:

```powershell
go build -o dist/meownet-node.exe ./cmd/node

$env:CGO_ENABLED="0"; $env:GOOS="linux"; $env:GOARCH="amd64"
go build -o dist/meownet-coordinator-linux ./cmd/coordinator
go build -o dist/meownet-node-linux ./cmd/node

$env:CGO_ENABLED="0"; $env:GOOS="linux"; $env:GOARCH="arm64"
go build -o dist/meownet-node-android-arm64 ./cmd/node

$env:CGO_ENABLED="0"; $env:GOOS="darwin"; $env:GOARCH="arm64"
go build -o dist/meownet-node-macos-arm64 ./cmd/node
```

## License

[MIT](LICENSE)
