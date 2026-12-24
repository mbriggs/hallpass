# Temporary grant cases. See features/grants.md.
feature_grants() {
  cp "$S/hallpass.toml" "$S/hallpass.toml.before"
  local ends exp
  ends=$(( $(date +%s) + 12 ))
  exp=$(date -u -r "$ends" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -d "@$ends" +%Y-%m-%dT%H:%M:%SZ)
  printf '\n[[grant]]\nrepo = "acme/widgets"\nallow = ["issue.create", "push.default"]\nexpires = %s\n' "$exp" >> "$S/hallpass.toml"

  case_ grant-in-force
  restart_broker
  check 0 'grants:   acme/widgets issue.create push.default until' 'hallpass status'
  check 0 '' 'gh api -X POST repos/acme/widgets/issues -f title=t'
  fake_has '"method":"POST","path":"/api/repos/acme/widgets/issues"'

  case_ grant-other-profile
  check fail 'issue.create' 'GH_CONFIG_DIR="$S/gh-ci" gh api -X POST repos/acme/widgets/issues -f title=t'
  fake_lacks '"method":"POST","path":"/api/repos/acme/widgets/issues"'

  case_ grant-ends-during-push
  # git connects, then runs pre-push, then sends its commits, so the grant
  # holds when the push starts and not when hallpass would forward it.
  rm -rf "$S/grant-work"
  check 0 '' 'git clone -q git@github.com:acme/widgets "$S/grant-work"'
  printf '#!/bin/sh\nwhile [ "$(date +%%s)" -le %s ]; do sleep 0.5; done\n' "$ends" > "$S/grant-work/.git/hooks/pre-push"
  chmod +x "$S/grant-work/.git/hooks/pre-push"
  check fail 'a temporary grant ended while hallpass was checking this push' 'cd "$S/grant-work" && echo g > g && git add g && git commit -q -m g && git push origin HEAD:main'
  check 0 '' '[ "$(git ls-remote git@github.com:acme/widgets refs/heads/main | cut -f1)" = "$(git -C "$S/grant-work" rev-parse origin/main)" ]'

  case_ grant-ended
  # The same broker, with nothing told to it.
  while [ "$(date +%s)" -le "$ends" ]; do sleep 0.5; done
  check fail 'policy allow issue.create --repo acme/widgets' 'gh api -X POST repos/acme/widgets/issues -f title=t'
  fake_lacks '"method":"POST","path":"/api/repos/acme/widgets/issues"'
  check fail '' 'hallpass status | grep "^grants:"'
  broker_lacks '"msg":"serving"'

  mv "$S/hallpass.toml.before" "$S/hallpass.toml"
  restart_broker
}
