# AWS STS credential_process cases. See features/aws.md.
feature_aws() {
  case_ aws-list
  check 0 'diagnostics' 'hallpass aws list'
  check 0 'arn:aws:iam::123456789012:role/diagnostics' 'hallpass aws list'

  case_ aws-cred
  check 0 '"AccessKeyId":"ASIAVERIFY0000000001"' 'hallpass aws cred diagnostics'
  check fail '' 'hallpass aws cred diagnostics | grep -E "AKIAVERIFY0000000001|verifySecretAccessKeyDoNotLeak0000000001"'
  fake_has '"path":"/sts"'
  fake_has '"auth":"aws-ok"'
  broker_has '"msg":"minted"'
  broker_has '"profile":"diagnostics"'
  broker_has '"cached":false'
  broker_lacks 'verifySecretAccessKeyDoNotLeak0000000001'
  broker_lacks 'VerifyTempSecret0000000001'
  broker_lacks 'VerifySessionToken0000000001'

  case_ aws-cred-cached
  check 0 '"AccessKeyId":"ASIAVERIFY0000000001"' 'hallpass aws cred diagnostics'
  fake_lacks '"path":"/sts"'
  broker_has '"msg":"minted"'
  broker_has '"cached":true'

  case_ aws-cred-unknown
  check fail 'no AWS profile named "nope"' 'hallpass aws cred nope'
  fake_lacks '"path":"/sts"'
  broker_has '"msg":"refused"'
  broker_has '"reason":"unknown AWS profile"'
}
