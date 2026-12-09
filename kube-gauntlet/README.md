# kube-gauntlet

**Kubernetes security controls, tested like code.** Every attack runs twice against a real cluster. In the `open` namespace it must **succeed, with proof**; in the `hardened` namespace a specific control must **stop it**. If an attack stops working in `open`, the test is broken. If it gets through `hardened`, or is stopped by the wrong control, the run fails.

*Built by [Vasilis Tsiamouras](https://github.com/Unskilled0ne). Admission control with Kyverno 1.20 CEL policies, runtime enforcement with Tetragon eBPF, and detection from the Kubernetes API audit log.*

## Latest run

| ID | Attack | ATT&CK | `open` namespace | `hardened` namespace | Control |
| --- | --- | --- | --- | --- | --- |
| A1 | Privileged container | T1611 | ✅ succeeded: `/dev/kmsg` visible, 237 host device nodes | ✅ denied | Kyverno `disallow-privileged` |
| A2 | Host PID namespace | T1611, T1057 | ✅ succeeded: node's `containerd` visible from the pod | ✅ denied | Kyverno `disallow-host-namespaces` |
| A3 | `hostPath: /`: steal the node's kubeconfig | T1611, T1552.001 | ✅ succeeded: read `/etc/kubernetes/admin.conf` (cluster-admin key) | ✅ denied | Kyverno `disallow-host-path` |
| A4 | Stolen SA token + over-broad RBAC | T1528, T1552.007 | ✅ succeeded: the mounted token listed secrets in **every** namespace | ✅ denied, **including the projected-volume bypass** | Kyverno `restrict-service-account-tokens` |
| A5 | Mutable image tag | T1525 | ✅ succeeded: ran `busybox:1.37` | ✅ denied | Kyverno `require-image-digest` |
| A6 | Signed first-party image (positive control) | T1195.002 | (no policy) | ✅ **admitted** after Fulcio/Rekor keyless verification of the GitHub Actions signature | Kyverno `verify-image-signatures` |
| R1 | Reverse shell from a compromised pod | T1059.004, T1071 | ✅ succeeded: connected to the C2 listener | ✅ `nc` **SIGKILLed inside `tcp_connect`** before the SYN left | Tetragon `block-shell-egress` |
| R2 | Drop a binary in `/tmp` and run it | T1105, T1496 | ✅ succeeded: dropped binary ran | ✅ **SIGKILLed in `bprm_creds_for_exec`** before it ran | Tetragon `block-exec-from-writable` |

**Detection:** the Kubernetes API audit log records `system:serviceaccount:open:ci-builder` listing secrets, and the run asserts that evidence exists. Full output is in [`reports/report.md`](reports/report.md) and [`reports/results.json`](reports/results.json).

## Three findings the harness forced

1. **`automountServiceAccountToken: false` is not enough.** A pod can still mount its token explicitly through a `projected` volume with a `serviceAccountToken` source. Policies that only check the automount flag miss it. `restrict-service-account-tokens` checks both, and A4 tests the bypass explicitly.
2. **The control that stops an attack must be the one you think.** The first A1 test was "denied", but by Kubernetes' own API validation (privileged with `allowPrivilegeEscalation: false` is invalid), not by Kyverno. The harness checks which policy denied the request, caught it, and the test now uses a realistic attacker manifest.
3. **Kyverno 1.20 removed legacy `ClusterPolicy` execution.** These policies are written for the new CEL-based `ValidatingPolicy` / `ImageValidatingPolicy` API. Many published examples will silently stop being enforced after an upgrade, and the weekly scheduled CI run is there to catch that kind of drift.

## How it works

```
kind (Kubernetes 1.37, API audit logging)
 ├─ Kyverno 1.20: 6 ValidatingPolicies + 1 ImageValidatingPolicy   (admission, namespace label gauntlet.security/hardened)
 ├─ Tetragon 1.8: 2 TracingPolicyNamespaced with Sigkill            (kernel enforcement, hardened namespace)
 ├─ namespace open      : no controls
 └─ namespace hardened  : every control
gauntlet.py
 ├─ admission attacks: really run in open (with proof), server-side dry run in hardened (all webhooks run, nothing is created)
 ├─ runtime attacks: exec into compliant victim pods in both namespaces; a C2 listener pod receives the reverse shell
 └─ audit check: reads the API server's audit log from the node
```

Admission tests use `kubectl create --dry-run=server`, so every validating webhook runs exactly as for a real request and no attack pod is ever created in `hardened`. The denial message must name the expected policy.

Runtime tests need a pod that passes admission: non-root, no token, pinned digest. They exec the attack and read the inner return code. `137` means Tetragon delivered `SIGKILL` from inside the kernel hook, before the connection or exec happened.

## Run it

```bash
./up.sh          # kind cluster + Kyverno + Tetragon (pinned in versions.env) + policies
./gauntlet.py    # exits 1 on any regression; writes reports/
kind delete cluster --name gauntlet
```

Needs Docker, `kind`, `kubectl` and `helm`, and about 3 GB of RAM. CI runs the whole gauntlet on every push and weekly, and writes the report to the job summary.

## Layout

| Path | Contents |
| --- | --- |
| `cluster/` | kind config with API audit logging, and the audit policy |
| `policies/kyverno/` | Admission policies (CEL), each annotated with the ATT&CK technique it blocks and why |
| `policies/tetragon/` | Kernel enforcement policies |
| `gauntlet.py` | The attack runner (standard library only) |
| `reports/` | The latest report |
