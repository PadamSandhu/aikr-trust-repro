# Independent reproducibility artifacts for W3C AI KR Trust Task Force

Independent technical evaluations, container reruns, and clean-room multi-language verifiers for specifications and test packages under discussion in the [W3C AI Knowledge Representation Community Group](https://www.w3.org/community/aikr/) Trust Task Force ([`w3c-cg/aikr-trust`](https://github.com/w3c-cg/aikr-trust) and [`w3c-cg/aikr`](https://github.com/w3c-cg/aikr)).

Maintained by Padamjit Sandhu ([padamjitsandhu.com](https://padamjitsandhu.com/), ORCID [`0009-0007-1494-9638`](https://orcid.org/0009-0007-1494-9638)) in an individual capacity under the Apache-2.0 License.

## Contents

| Directory | Target | Environments | Result |
|---|---|---|---|
| [`01-atp-22-rerun/`](./01-atp-22-rerun/) | [`w3c-cg/aikr#29`](https://github.com/w3c-cg/aikr/issues/29) / [`atp-core@29c8ce8`](https://github.com/agent-trust-protocol/atp-core/pull/242) (SUT `f4ced09`) | Airgapped Docker (`--network none`), Node `v24.24.0` on `linux/amd64` and `linux/arm64` | `40/40` upstream tests, `22/22` scenarios (`B01`..`B04`, `H01`..`H06`, `L01`..`L12`), `14/14` source hashes, `0` failures |
| [`02-key-evidence-states/`](./02-key-evidence-states/) | [`w3c-cg/aikr-trust/trust/key-evidence-states-v0`](https://github.com/w3c-cg/aikr-trust/tree/b8abbf51a01a6261f8f806bc702dd8c7aa437bbd/trust/key-evidence-states-v0) (`@b8abbf5`) | Clean-room Node `v24.18.0` (WebCrypto Ed25519 + RFC 8785 JCS) and Go `1.23+` (`crypto/ed25519` + RFC 8785 JCS) | `22/22` upstream cases and mutations (`C01`..`C11`, `M01`..`M11`) matched with `0` mismatches, plus `X01`..`X03` three-hop lineage and UTF-16 JCS tests |

## Quick verification

Check every captured evidence digest across the repository:

```bash
shasum -a 256 -c SHA256SUMS
```

Run both clean-room `key-evidence-states-v0` engines locally:

```bash
node 02-key-evidence-states/typescript/verify.mjs 02-key-evidence-states
node --test 02-key-evidence-states/typescript/verify.test.mjs
(cd 02-key-evidence-states/go && go vet ./... && go test -v -race ./... && go run ./cmd/kes-verify ..)
```

Rebuild and rerun the airgapped 22-scenario ATP container:

```bash
docker build --platform linux/amd64 -t aikr-atp-rerun:amd64 01-atp-22-rerun
docker run --rm --platform linux/amd64 --network none aikr-atp-rerun:amd64 node run.mjs source/atp-core
```

## Provenance and boundary notes

- All third-party packages are installed with `--ignore-scripts` and executed under `--network none`.
- Neither clean-room verifier in `02-key-evidence-states/` read or imported the upstream Python reference script (`check.py` or `generate.py`); both were implemented solely from `trust/key-evidence-states-v0/README.md` and tested directly against `SHA256SUMS` and `expected.json`.
- Verification limits match those stated by the upstream authors: synthetic key histories and local test fixtures confirm deterministic state-table conformance and action-boundary gating (`allow`, `deny`, `require_approval`, `pass`, `fail`, `could-not-determine`), without claiming live DNSSEC/DID resolution, external Hermes runtime integration, or compromise detection prior to a revocation's stated `effectiveFrom` timestamp.
