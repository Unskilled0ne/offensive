# offensive

Attack-path tooling that proves its findings against real targets: AWS IAM
privilege escalation, Active Directory misconfigurations on a live domain
controller, and Kubernetes attacks run against open and hardened namespaces.

Each project lives in its own directory with its own README and workflow
(`.github/workflows/<project>.yml`, triggered only by changes to that project).
They used to be separate repositories; their history was imported here intact.

| Project | What it does | CI |
|---|---|---|
| [`cloudpath`](cloudpath/) | Builds a graph of an AWS account's IAM (per-statement policy evaluation, boundaries, trust) and finds escalation paths to admin, live via read-only boto3 or from an IAM export | [![cloudpath](https://github.com/Unskilled0ne/offensive/actions/workflows/cloudpath.yml/badge.svg)](https://github.com/Unskilled0ne/offensive/actions/workflows/cloudpath.yml) |
| [`revenant`](revenant/) | Stands up a Samba AD DC seeded with Kerberoasting, AS-REP roasting, ACL abuse, DCSync and weak-policy findings, audits it from a low-privilege foothold, hardens it and proves every finding is gone | [![revenant](https://github.com/Unskilled0ne/offensive/actions/workflows/revenant.yml/badge.svg)](https://github.com/Unskilled0ne/offensive/actions/workflows/revenant.yml) |
| [`kube-gauntlet`](kube-gauntlet/) | Runs each attack in an `open` namespace, where it must succeed, and a `hardened` one, where a named Kyverno or Tetragon control must stop it | [![kube-gauntlet](https://github.com/Unskilled0ne/offensive/actions/workflows/kube-gauntlet.yml/badge.svg)](https://github.com/Unskilled0ne/offensive/actions/workflows/kube-gauntlet.yml) |

cloudpath and revenant output feeds
[nist-csf-assessment](https://github.com/Unskilled0ne/defense-stack/tree/main/nist-csf-assessment)
through its `--evidence` option.

Related: [ai-redteam](https://github.com/Unskilled0ne/ai-redteam),
[hardening-labs](https://github.com/Unskilled0ne/hardening-labs) and
[appsec-gates](https://github.com/Unskilled0ne/appsec-gates).

## License

MIT, see [LICENSE](LICENSE).
