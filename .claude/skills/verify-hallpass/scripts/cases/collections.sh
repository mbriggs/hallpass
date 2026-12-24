# Collection cases. See features/collections.md.
feature_collections() {
  cp "$S/hallpass.toml" "$S/hallpass.toml.before"
  python3 -I - "$S/hallpass.toml" <<'PY'
import sys
p = sys.argv[1]
s = open(p).read()
use = 'match = "acme/widgets"\n'
assert s.count(use) == 2  # the top level's entry and the ci profile's
s = s.replace(use, use + 'collections = ["open", "careful"]\n', 1)
s += '''
[[collection]]
name = "open"
allow = ["issue.create", "label.create"]
protected_paths = ["infra"]

[[collection]]
name = "careful"
deny = ["label.create"]
'''
open(p, "w").write(s)
PY

  case_ collection-allows
  restart_broker
  check 0 '' 'gh api -X POST repos/acme/widgets/issues -f title=t'
  fake_has '"method":"POST","path":"/api/repos/acme/widgets/issues"'

  case_ collection-deny-wins
  # open allows it, and comes first in the entry's list.
  check fail 'label.create' 'gh api -X POST repos/acme/widgets/labels -f name=x -f color=ffffff'
  fake_lacks '"method":"POST","path":"/api/repos/acme/widgets/labels"'

  case_ collection-other-entry
  # The ci profile's entry for the same repo doesn't use them.
  check fail 'issue.create' 'GH_CONFIG_DIR="$S/gh-ci" gh api -X POST repos/acme/widgets/issues -f title=t'
  fake_lacks '"method":"POST","path":"/api/repos/acme/widgets/issues"'

  case_ collection-protects
  rm -rf "$S/collection-work"
  check 0 '' 'git clone -q git@github.com:acme/widgets "$S/collection-work"'
  check fail 'infra' 'cd "$S/collection-work" && git switch -q -c collection-infra && mkdir infra && echo x > infra/x && git add infra && git commit -q -m x && git push origin collection-infra'
  check fail '' 'git ls-remote --exit-code git@github.com:acme/widgets refs/heads/collection-infra'

  case_ collection-status-revision
  check 0 "$(shasum -a 256 "$S/hallpass.toml" | cut -d' ' -f1)" 'hallpass status --json'

  mv "$S/hallpass.toml.before" "$S/hallpass.toml"
  restart_broker
}
