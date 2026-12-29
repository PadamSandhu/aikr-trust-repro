# Clean-room TypeScript and Go verifiers for `key-evidence-states-v0`

Independent Node.js (WebCrypto Ed25519 + RFC 8785 JCS) and Go 1.23+ (`crypto/ed25519` + RFC 8785 JCS) implementations of the W3C AI Knowledge Representation Trust Task Force `key-evidence-states-v0` verification suite.

Both engines were written directly from the normative rules in [`w3c-cg/aikr-trust/trust/key-evidence-states-v0/README.md`](https://github.com/w3c-cg/aikr-trust/blob/b8abbf51a01a6261f8f806bc702dd8c7aa437bbd/trust/key-evidence-states-v0/README.md) without reading the upstream Python reference script (`check.py` or `generate.py`).

## Upstream fixture provenance

The files `SHA256SUMS`, `expected.json`, and `fixtures/**` come unchanged from [`w3c-cg/aikr-trust@b8abbf51a01a6261f8f806bc702dd8c7aa437bbd`](https://github.com/w3c-cg/aikr-trust/tree/b8abbf51a01a6261f8f806bc702dd8c7aa437bbd/trust/key-evidence-states-v0) under the W3C Community Contributor License Agreement (CLA) and W3C Software and Document License.

## Run both verifiers

Verify the 22 fixture digests first:

```bash
shasum -a 256 -c SHA256SUMS
```

Run the Node.js 24 verifier and test suite (zero external npm packages):

```bash
node typescript/verify.mjs .
node --test typescript/verify.test.mjs
```

Run the Go 1.23+ verifier and race-enabled test suite (standard library only):

```bash
cd go
go vet ./...
go test -v -race ./...
go run ./cmd/kes-verify ..
```

Pass `--full` to either CLI (`node typescript/verify.mjs --full .` or `go run ./cmd/kes-verify --full ..`) to emit per-case and per-mutation outcomes alongside the summary block.

## Results and multi-hop extensions

Both engines verify all 22 fixture digests in `SHA256SUMS` and match `expected.json` across all 11 cases (`C01` to `C11`) and all 11 mutations (`M01` to `M11`), producing `22/22` passes and `0` mismatches. Full output snapshots and digests are stored in [`evidence/`](./evidence/).

Each test suite adds four checks beyond the upstream v0 cases:

1. `X01`: Three-hop lineage chain (`k-2024 -> k-2025 -> k-2026 -> k-2027`) with valid timestamped handoffs resolves to `pass` / `admit` / `OK_CURRENT`.
2. `X02`: Intermediate key `k-2026` signs successor `k-2027` after `k-2026`'s validity window closes, yielding `fail` / `refuse` / `LINEAGE_OUTSIDE_INTERVAL`.
3. `X03`: Intermediate key `k-2026` is revoked before its timestamped signature over `k-2027`, yielding `fail` / `refuse` / `BAD_LINEAGE`.
4. RFC 8785 Section 3.2.3 key ordering test comparing ASCII (`U+0061`), a supplementary-plane surrogate pair (`U+1F600`, UTF-16 `0xD83D 0xDE00`), and a BMP private-use character (`U+E000`, UTF-16 `0xE000`), confirming UTF-16 code-unit ordering rather than UTF-8 byte order.

## Specification observations from clean-room implementation

Implementing from `README.md` alone confirmed that the specification pins down all 22 outcomes unambiguously, with three rules that independent implementers should watch closely:

1. Check 3 (`freshness`) records `STALE_LOOKUP` (`could-not-determine`) without halting evaluation, because `fail` outranks `could-not-determine` if any of checks 4 through 8 fail on the same bundle.
2. When `statement.timestamp` is omitted, checks 7 and 8 evaluate key validity and revocation at `evaluationInstant`, returning `could-not-determine` with `SIGNING_TIME_UNATTESTED` (`C10`, `M07`) when the key has expired or been revoked by `evaluationInstant`.
3. An omitted `revocations` property on the history document maps to `NO_STATUS_SOURCE` (`C09`, `M10`), whereas an explicit empty array `[]` indicates an active revocation source with zero revocations (`C01`).
