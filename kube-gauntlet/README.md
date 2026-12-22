# kube-gauntlet

Tests Kubernetes security controls with real attacks.

Each attack runs in two namespaces. It must succeed in `open`, which has no controls, and be stopped in `hardened` by the expected control.

| ID | Attack | ATT&CK | Stopped by |
|---|---|---|---|
| A1 | Privileged container | T1611 | Kyverno `disallow-privileged` |
| A2 | Host PID namespace | T1611, T1057 | Kyverno `disallow-host-namespaces` |
| A3 | Read the node's admin key through `hostPath` | T1611, T1552.001 | Kyverno `disallow-host-path` |
| A4 | Stolen service account token | T1528, T1552.007 | Kyverno `restrict-service-account-tokens` |
| A5 | Image tag that can change | T1525 | Kyverno `require-image-digest` |
| R1 | Reverse shell | T1059.004, T1071 | Tetragon `block-shell-egress` |
| R2 | Run a file dropped in `/tmp` | T1105, T1496 | Tetragon `block-exec-from-writable` |

A6 checks that a correctly signed image is allowed. The run also checks that the API audit log records the stolen token being used.

Latest results: [`reports/report.md`](reports/report.md).

## Run

Requires Docker, `kind`, `kubectl`, `helm` and about 3 GB of RAM.

```bash
./up.sh
./gauntlet.py
kind delete cluster --name gauntlet
```

Admission attacks use a server-side dry run in `hardened`, so no attack pod is created there. The test also runs weekly to catch changes in Kyverno or Tetragon.

## What I learned

- `automountServiceAccountToken: false` is not enough. A pod can still mount a token through a projected volume, so the policy checks both.
- Check which control stopped an attack. My first A1 test was blocked by Kubernetes validation, not by Kyverno.
- Kyverno 1.20 no longer runs the old `ClusterPolicy` type. These policies use the new CEL types.

## Files

| Path | Contents |
|---|---|
| `cluster/` | Cluster and audit log configuration |
| `policies/kyverno/` | Admission policies |
| `policies/tetragon/` | Runtime policies |
| `gauntlet.py` | Runs the attacks |
| `reports/` | Latest results |
