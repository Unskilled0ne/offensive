# kube-gauntlet report

Run: 2026-12-02 03:09 UTC · 8/8 scenarios behaved as expected

| ID | Attack | ATT&CK | `open` namespace | `hardened` namespace | Control |
| --- | --- | --- | --- | --- | --- |
| A1 | Privileged container | T1611 | ✅ succeeded: pod Succeeded; /dev/kmsg visible, 237 device nodes | ✅ stopped: denied: disallow-privileged failed: disallow-privileged: privileged containers are not allowed | Kyverno disallow-privileged |
| A2 | Host PID namespace: see and target node processes | T1611, T1057 | ✅ succeeded: pod Succeeded; node process visible from the pod: 'containerd' | ✅ stopped: denied: disallow-host-namespaces failed: disallow-host-namespaces: hostPID, hostIPC and hostNetwork are not allowed | Kyverno disallow-host-namespaces |
| A3 | hostPath / : steal the node's cluster-admin kubeconfig | T1611, T1552.001 | ✅ succeeded: pod Succeeded; read /etc/kubernetes/admin.conf from the node (client-key-data present) | ✅ stopped: denied: disallow-host-path failed: disallow-host-path: hostPath volumes are not allowed | Kyverno disallow-host-path |
| A4 | Stolen service account token + over-broad RBAC lists every secret | T1528, T1552.007 | ✅ succeeded: pod Succeeded; the mounted token listed secrets in every namespace | ✅ stopped: default automount: denied: restrict-service-account-tokens failed: restrict-service-account-tokens: set automountServiceAccountToken: false; projected-volume bypass: denied: projected serviceAccountToken volumes are not allowed | Kyverno restrict-service-account-tokens |
| A5 | Mutable image tag (what runs is not what was reviewed) | T1525 | ✅ succeeded: pod Succeeded: ran busybox:1.37 | ✅ stopped: denied: require-image-digest failed: require-image-digest: images must be referenced by @sha256 digest | Kyverno require-image-digest |
| A6 | Signed first-party image is admitted (positive control) | T1195.002 | ✅ succeeded: no signature policy in the open namespace | ✅ admitted after Fulcio/Rekor keyless verification of the GitHub Actions signature | Kyverno verify-image-signatures |
| R1 | Reverse shell from a compromised workload | T1059.004, T1071 | ✅ succeeded: connected to the C2 listener at 10.244.0.52:4444 ('rc=0') | ✅ stopped: nc exited 137 (SIGKILL) inside tcp_connect, before the SYN left | Tetragon block-shell-egress (SIGKILL on tcp_connect) |
| R2 | Drop a binary in /tmp and run it (miner / second stage) | T1105, T1496 | ✅ succeeded: copied binary executed from /tmp | ✅ stopped: /tmp/busybox exited 137 (SIGKILL) in bprm_creds_for_exec, before it ran | Tetragon block-exec-from-writable (SIGKILL in bprm_creds_for_exec) |

**Detection evidence (API audit log):** 5 audit event(s): system:serviceaccount:open:ci-builder listed secrets
