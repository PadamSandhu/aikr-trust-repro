# Airgapped multi-architecture rerun of the ATP 22-scenario package (`w3c-cg/aikr#29`)

Independent reproduction of the Agent Trust Protocol (ATP) 22-scenario trust demonstration reported in [`w3c-cg/aikr#29`](https://github.com/w3c-cg/aikr/issues/29) and packaged in [`agent-trust-protocol/atp-core#242`](https://github.com/agent-trust-protocol/atp-core/pull/242) (`examples/trust-demonstration` at commit `29c8ce870152cbc28a5161f6b16e4f36257e1580`, evaluating system-under-test commit `f4ced09aaad2c10fc371fc8e7a0cde642984790f`).

## Isolation and execution controls

Both reruns build from `node:24-bookworm-slim` (`node v24.24.0`, `npm 11.21.3`), verify the package `SHA256SUMS` during build, install dependencies with `npm ci --ignore-scripts`, and execute `node run.mjs source/atp-core` inside an airgapped container (`docker run --network none`) on both `linux/arm64` (`aarch64`) and `linux/amd64` (`x86_64`).

## Reproduce on `linux/arm64` or `linux/amd64`

```bash
docker build --platform linux/amd64 -t aikr-atp-rerun:amd64 .
docker run --rm --platform linux/amd64 --network none aikr-atp-rerun:amd64 \
  node run.mjs source/atp-core
```

Replace `linux/amd64` with `linux/arm64` to run the ARM64 container.

To extract the run outputs and compare them automatically against both upstream baselines (`evidence/original-2026-11-12/assessment.json` and `evidence/rerun-2026-11-13/assessment.json`):

```bash
docker run --platform linux/amd64 --network none --name aikr-atp-run-amd64 \
  aikr-atp-rerun:amd64 node run.mjs source/atp-core
mkdir -p tmp_amd64
docker cp aikr-atp-run-amd64:/home/node/work/pkg/examples/trust-demonstration/. tmp_amd64/
docker rm -f aikr-atp-run-amd64
node verify_rerun.mjs tmp_amd64
```

## Summary of results

Both architectures match the November 12, 2026 original assessment (`sha256: 37b953716dfbeea3727c5a6e1c7488c8ecff7184f8a01cf54e439338c8e3fe86`) and the November 13, 2026 maintainer rerun (`sha256: d0cd64c8e8d4bd70651b9206ccdf7ed5788766bc70aedb03978f8dcfd1c1bc2c`) across every structural field:

- Source manifest: `14/14` SHA-256 file digests in `source/atp-core` (`f4ced09aaad2c10fc371fc8e7a0cde642984790f`, profiles `3.0.0`) match byte for byte.
- Upstream suites: `40/40` passed, `0` failed, `0` skipped (`action boundary`: 3, `Hermes hook subprocess`: 3, `synthetic policy`: 12, `experimental Ed25519 mandate`: 12, `experimental signed requests and replay`: 10).
- Scenarios: `22/22` passed (`B01` to `B04`, `H01` to `H06`, `L01` to `L12`), `0` failures.
- Controls: `3/3` structural controls match (`noHermesRuntimeClaimed`, `denyAndHoldPreventExecution`, `sourceCommitPinned`).

Note on fetching commit `29c8ce870152cbc28a5161f6b16e4f36257e1580`: because that package commit sits on unmerged draft pull request `agent-trust-protocol/atp-core#242`, a default `git clone` of `main` does not fetch its ref automatically. The `Dockerfile` fetches the commit directly via `git fetch --depth 1 origin 29c8ce870152cbc28a5161f6b16e4f36257e1580` before checking out `FETCH_HEAD` and running `sha256sum -c SHA256SUMS`.

Captured outputs, TAP logs, environment records, and SHA-256 manifests for both architectures live under [`evidence/arm64/`](./evidence/arm64/) and [`evidence/amd64/`](./evidence/amd64/).
