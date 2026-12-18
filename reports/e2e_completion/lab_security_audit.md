# Static security audit

| Check | Result | Severity | File | Finding | Remediation |
|---|---|---|---|---|---|
| Internal network | PASS | LOW | docker-compose.yml | All Apache services use lab/internal bridge network | Runtime isolation must still be tested |
| Host publication | PASS | HIGH | docker-compose.yml | No ports or host networking | Preserve policy |
| Resource limits | PASS | MEDIUM | docker-compose.yml | CPU, memory and PID limits present | Measure runtime use later |
| Privileges | PASS | HIGH | docker-compose.yml | Non-root, read-only, ALL dropped, no-new-privileges | Startup compatibility pending |
| Host mounts | PASS | HIGH | docker-compose.yml | No host bind mounts | Preserve policy |
| Image identity | BLOCKED | HIGH | image-lock.json | Three final digests unavailable | Supply authenticated immutable identities |
| Health policy | WARNING | MEDIUM | validation/verifier.py | Bounded controller/verifier startup probes; no Compose healthcheck | Verify readiness on separately approved run |
| Action adapter | BLOCKED | HIGH | action_adapter.py | Typed proposals exist; no reviewed dispatcher or operator review integration | Complete review persistence and handlers before runtime |
| Runtime behavior | BLOCKED | HIGH | target/Dockerfile | Non-root/read-only startup not exercised | Separate approved test |

No runtime property is marked verified. No configuration of the vulnerable target was changed.
