## Summary
<!-- Concise explanation of what changed and why -->

## Category
- [ ] Storage / Columnar / Merkle-DAG / S3-Primary
- [ ] Query Engine / SQL / ATQL / Search & Indexing
- [ ] Distributed Coordinator / Raft Control Plane
- [ ] Security / RBAC / RLS / Cryptography / TLS
- [ ] Multimodal / Voice / BotX Robotics / RLVR / Memory
- [ ] SDKs (Python / TypeScript / Go) / MCP / OTLP / PGwire / ClickHouse HTTP
- [ ] Packaging / Helm / Kubernetes / CI / Docs

## Verification Checklist
- [ ] `cargo clippy --locked --all-targets -- -D warnings`
- [ ] `cargo test --locked --all-targets`
- [ ] SDK E2E (`python3 sdk/python/test_sdk_e2e.py`, `node --experimental-strip-types sdk/typescript/test_sdk_e2e.ts`, `cd sdk/go && go test -count=1 ./...`)
- [ ] Multi-node SIGKILL chaos soak (`./deploy/benchmarks/soak_and_chaos.sh`)
- [ ] Helm & cloud overlays (`make helm-lint`)
- [ ] Security/RBAC/RLS regression test added (if applicable)
