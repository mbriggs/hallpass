# AWS STS profiles

`hallpass aws cred PROFILE` asks the broker over its control socket to mint
short-lived STS `AssumeRole` credentials and prints AWS `credential_process`
v1 JSON to stdout.

## Sub-features

- `aws-list` prints the configured AWS profiles from the running broker.
- `aws-cred` mints temporary STS credentials through the fake `/sts` endpoint
  with SigV4 auth using the sealed source key, never leaks the long-lived
  source key in stdout or `broker.log`, and logs `"msg":"minted"` with
  `"cached":false`.
- `aws-cred-cached` serves the cached STS session on a second call without
  hitting `/sts` again and logs `"cached":true`.
- `aws-cred-unknown` refuses an unconfigured profile name without calling
  `/sts`.

## Driving it

`scripts/drive.sh "$S" aws` runs these cases from `scripts/cases/aws.sh`.
