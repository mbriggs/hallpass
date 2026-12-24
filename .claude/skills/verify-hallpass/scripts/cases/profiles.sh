# Profile cases. See features/profiles.md. The scratch config's ci profile
# has acme/widgets, denies comments, protects docs, and neither signs nor uses
# AWS. Its uid is the top level's, so these show what its sockets allow.
feature_profiles() {
  export HALLPASS_PROFILE=ci GH_CONFIG_DIR="$S/gh-ci"

  case_ profile-status
  check 0 "broker:   running at $S/run/profiles/ci/hallpass.sock" 'hallpass status'
  check 0 'profile:  ci' 'hallpass status'
  check 0 'signing:  none' 'hallpass status'
  check 0 'aws:      none' 'hallpass status'
  check 0 'repos:    acme/widgets' 'hallpass status'
  check fail '' 'hallpass status | grep readonly'
  check 0 "running at $S/run/profiles/ci/hallpass.sock" 'env -u HALLPASS_PROFILE hallpass --profile ci status'

  case_ profile-gh
  check 0 '' 'gh api repos/acme/widgets'
  fake_has '"path":"/api/repos/acme/widgets"'
  broker_has '"hallpass_profile":"ci"'

  case_ profile-repo-refused
  # The top level allows acme/readonly. The refusal names a command for this
  # profile.
  check fail 'sudo /opt/hallpass/bin/hallpass --profile ci allow acme/readonly' 'gh api -X POST repos/acme/readonly/pulls -f title=t -f head=b -f base=main'
  check fail 'sudo /opt/hallpass/bin/hallpass --profile ci allow acme/readonly' 'git ls-remote git@github.com:acme/readonly'
  broker_has 'hallpass --profile ci allow acme/readonly'
  # The fetch went without a credential, as for any repo that isn't listed.
  fake_lacks "git-upload-pack 'acme/readonly.git'"

  case_ profile-deny
  check fail 'comment' 'gh api -X POST repos/acme/widgets/issues/1/comments -f body=hi'
  fake_lacks '"path":"/api/repos/acme/widgets/issues/1/comments"'

  case_ profile-no-signing
  # The scratch git config names the key by a path of its own, so ssh-keygen
  # reports the miss. internal/broker tests the broker's refusal.
  check fail 'No private key found' 'rm -rf "$S/ci-sign" && git init -q "$S/ci-sign" && git -C "$S/ci-sign" commit -q --allow-empty -S -m x'
  broker_lacks '"msg":"signed"'

  case_ profile-no-aws
  check fail 'the ci profile has no AWS profile named "diagnostics"' 'hallpass aws cred diagnostics'
  fake_lacks '"path":"/sts"'

  case_ profile-push
  rm -rf "$S/ci-work"
  check 0 '' 'git clone -q git@github.com:acme/widgets "$S/ci-work"'
  check 0 '' 'cd "$S/ci-work" && git switch -q -c agent/ci-one && echo 1 > one && git add one && git commit -q -m one && git push -q origin agent/ci-one'
  check 0 '' 'cd "$S/ci-work" && echo 2 >> one && git commit -qam two && git push -q origin agent/ci-one'

  case_ profile-protected-paths
  # docs is the profile's, scripts/deploy.sh the top level's, and
  # .github/actions the top level's for acme/widgets.
  for path in docs/x scripts/deploy.sh .github/actions/a; do
    check fail "agents can't change ${path%/[ax]}, which protected_paths" "cd \"\$S/ci-work\" && git switch -q -C agent/ci-paths origin/main && mkdir -p \$(dirname $path) && echo x > $path && git add $path && git commit -q -m p && git push origin agent/ci-paths"
  done

  case_ profile-ledger-apart
  # The top level's agents didn't make this branch, so they can't move it.
  check fail 'hallpass ledger add acme/widgets agent/ci-one' 'cd "$S/ci-work" && git switch -q agent/ci-one && echo 3 >> one && git commit -qam three && env -u HALLPASS_PROFILE git push origin agent/ci-one'
  check 0 '' 'cd "$S/ci-work" && git push -q origin agent/ci-one'
  check 0 '' 'cd "$S/ci-work" && git push -q origin --delete agent/ci-one'

  case_ profile-restart
  # A container mounts the directory, so a restart must keep the same one.
  local before; before=$(ls -di "$S/run/profiles/ci" | awk '{print $1}')
  restart_broker
  [ "$(ls -di "$S/run/profiles/ci" | awk '{print $1}')" = "$before" ] && ok 'same directory' || fail 'the directory changed'
  check 0 'profile:  ci' 'hallpass status'

  case_ profile-broken
  # Something else in the socket directory's place stops only that profile.
  mv "$S/run/profiles/ci" "$S/run/ci-aside" && ln -s "$S/run/ci-aside" "$S/run/profiles/ci"
  restart_broker
  check 0 'broker:   running' 'env -u HALLPASS_PROFILE hallpass status'
  check fail "can't reach the hallpass broker" 'hallpass status'
  broker_has "a profile's sockets didn't open"
  rm "$S/run/profiles/ci" && mv "$S/run/ci-aside" "$S/run/profiles/ci"
  restart_broker

  case_ profile-unknown
  # Never the top level's sockets instead.
  check fail "can't reach the hallpass broker at $S/run/profiles/nope/hallpass.sock" 'HALLPASS_PROFILE=nope hallpass status'
  check fail 'HALLPASS_PROFILE' 'HALLPASS_PROFILE=../.. hallpass status'
  check fail 'HALLPASS_PROFILE' 'HALLPASS_PROFILE=../.. git -C "$S/ci-sign" commit -q --allow-empty -S -m x'
}
