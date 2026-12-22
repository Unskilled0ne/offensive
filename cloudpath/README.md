# cloudpath

Finds ways for a normal user or role to become administrator in an AWS account.

It reads IAM users, roles and policies, builds a graph of who can act as whom, and reports the shortest path to administrator. It works on a live account with read-only access, or offline from an export.

## Example

The included sample account has 5 users and 4 roles. cloudpath finds 9 paths to administrator, 5 of them in one step, and 3 account hygiene problems.

```
CP-ESC-01  CRITICAL  dev-lambda-runner     iam:PassRole + lambda:CreateFunction + lambda:InvokeFunction -> admin-compute-role
CP-ESC-02  CRITICAL  intern-security       iam:CreateAccessKey -> admin-executive
CP-ESC-04  HIGH      intern-security       iam:CreateAccessKey -> audit-contractor
                                           sts:AssumeRole -> staging-support-role
                                           sts:AssumeRole -> admin-breakglass-role
```

## Run

```bash
git clone https://github.com/Unskilled0ne/offensive.git
cd offensive/cloudpath
python3 -m venv venv && . venv/bin/activate
pip install -r requirements.txt

./run_cloudpath.py              # sample account
./run_cloudpath.py --report     # also write a Markdown report
pytest
```

### Live account

The AWS `SecurityAudit` policy covers every call.

```bash
./run_cloudpath.py --live --region eu-west-1 --report
./run_cloudpath.py --live --profile audit --save account.json
```

Anything that cannot be read is shown as a warning.

### Offline

```bash
aws iam get-account-authorization-details > account_iam.json

aws iam generate-credential-report
aws iam get-credential-report --query Content --output text | base64 -d > credential_report.csv

./run_cloudpath.py --input account_iam.json --credential-report credential_report.csv --report
```

Without a credential report, the MFA and access key checks are skipped.

### Other options

- `--serve` starts a JSON API on `127.0.0.1:8083`.
- `--soar` sends critical paths to [aegis-soar](https://github.com/Unskilled0ne/defense-stack/tree/main/aegis-soar).

## Rules

| Rule | Method |
|---|---|
| CP-ESC-01 | `iam:PassRole` to a new Lambda function (`CreateFunction` + `InvokeFunction` or an event source mapping) |
| CP-ESC-02 | `iam:CreateAccessKey` for another user |
| CP-ESC-03 | `iam:AttachUserPolicy` / `PutUserPolicy` on yourself |
| CP-ESC-04 | `sts:AssumeRole` into an admin role, directly or through a chain |
| CP-ESC-05 | a role trust policy with `Principal: *` |
| CP-ESC-06 | `iam:CreateLoginProfile` / `UpdateLoginProfile` on another user |
| CP-ESC-07 | `iam:UpdateAssumeRolePolicy` on an admin role |
| CP-ESC-08 | `iam:CreatePolicyVersion` on a policy that applies to you, or `SetDefaultPolicyVersion` back to an admin version |
| CP-ESC-09 | `iam:PassRole` to a new EC2 instance |
| CP-ESC-10 | `iam:PassRole` to an ECS task |
| CP-ESC-11 | `iam:PassRole` to a Glue dev endpoint or job |
| CP-ESC-12 | `iam:PassRole` to a CloudFormation stack |
| CP-ESC-13 | `iam:PassRole` to a Data Pipeline |
| CP-ESC-14 | `iam:PassRole` to a SageMaker notebook, training or processing job |
| CP-ESC-15 | `iam:PassRole` to a CodeBuild project |
| CP-ESC-16 | `iam:AddUserToGroup` into an admin group |
| CP-ESC-17 | `iam:AttachGroupPolicy` / `PutGroupPolicy` on your own group |
| CP-ESC-18 | `iam:AttachRolePolicy` / `PutRolePolicy` on your own role or one you can assume |
| CP-ESC-19 | `lambda:UpdateFunctionCode` on a function running as an admin role (needs inventory) |
| CP-ESC-20 | `ssm:SendCommand` / `StartSession` on an instance with an admin profile (needs inventory) |

### Account hygiene

| Rule | Check | Needs |
|---|---|---|
| CP-HYG-01 | privileged user without MFA | credential report |
| CP-HYG-02 | active access key older than 90 days | credential report |
| CP-HYG-03 | trust in an account outside your own | export only |
| CP-HYG-04 | `Action: *` on `Resource: *` | export only |

## Limits

- It evaluates actions, resources, explicit denies, permission boundaries and role trust.
- It does not evaluate `Condition` blocks. Paths that depend on one are marked as conditional and rated high at most.
- It does not evaluate service control policies, session policies or resource policies other than role trust.
- When unsure, it reports the path. Check each result before acting on it.
- Live collection is tested against [moto](https://github.com/getmoto/moto), an AWS emulator.
