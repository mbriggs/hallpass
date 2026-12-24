#!/usr/bin/env bash
# Start a scratch hallpass broker, as you, against a fake GitHub. Nothing
# here touches /etc/hallpass, /run/hallpass, the live state dir, the live
# broker, or github.com.
#
#   up.sh [SCRATCH_DIR]     default: a new /tmp/hallpass-verify.XXXXXX, or in a
#                           lane /tmp/hallpass-verify-lane<n>.XXXXXX, which the
#                           lane's teardown stops and deletes
#
# Prints the scratch dir on the last line. Source "$S/env" before driving.
set -euo pipefail

repo=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
here=$(cd "$(dirname "$0")" && pwd)
# In a linked worktree, load its lane, or refuse if it has none.
. "$repo/bin/worktree-env.sh"
worktree_load "$repo"
# Under /tmp, not the checkout: macOS caps socket paths at 104 bytes.
S=${1:-$(mktemp -d "${HALLPASS_VERIFY_PREFIX:-/tmp/hallpass-verify}.XXXXXX")}
S=$(cd "$(mkdir -p "$S" && echo "$S")" && pwd)
if [ -e "$S/broker.pid" ] && kill -0 "$(cat "$S/broker.pid")" 2>/dev/null; then
  echo "up.sh: a broker from $S is already running; run down.sh $S first" >&2
  exit 1
fi
mkdir -p "$S"/{bin,run,state,gh,gh-root,evidence,keys}
chmod 700 "$S/keys" "$S/state"

# The binary under test: the checkout, built the way the Makefile builds it.
make -C "$repo" -s build
cp "$repo/bin/hallpass" "$S/bin/hallpass"
# Which tree the broker came from: a commit's tree when nothing is
# uncommitted, and "dirty" otherwise. all.sh stamps only a run whose broker
# came from the tree it started on.
if [ -z "$(git -C "$repo" status --porcelain)" ]; then
  git -C "$repo" rev-parse 'HEAD^{tree}' > "$S/built-from"
else
  echo dirty > "$S/built-from"
fi
ln -sf hallpass "$S/bin/hallpass-sign"
(cd "$here/fakegithub" && go build -o "$S/bin/fakegithub" main.go)
(cd "$here/scratchcreds" && go build -o "$S/bin/scratchcreds" main.go)

# Credentials, all fake. The token only works on the fake, which reads the
# plain copy in $S/keys/token. The broker's copies live in $S/keys/broker,
# made with the platform's backend (sealed on macOS, file elsewhere), so the
# broker under test loads credentials the way the installed one does.
# HALLPASS_VERIFY_BACKEND=file, sealed, or tpm picks another.
[ -s "$S/keys/token" ] || { printf 'hpverify_%s' "$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')" > "$S/keys/token"; chmod 600 "$S/keys/token"; }
[ -s "$S/keys/aws-diagnostics" ] || { printf '{"Version":1,"AccessKeyId":"AKIAVERIFY0000000001","SecretAccessKey":"verifySecretAccessKeyDoNotLeak0000000001"}\n' > "$S/keys/aws-diagnostics"; chmod 600 "$S/keys/aws-diagnostics"; }
backend=$("$S/bin/scratchcreds" -backend "${HALLPASS_VERIFY_BACKEND:-}" -aws-file "$S/keys/aws-diagnostics" "$S/keys/broker" "$S/keys/token")
# The public keys: the fake accepts ssh.pub for git, and the client config
# names signing.pub.
cp "$S/keys/broker/ssh.pub" "$S/keys/broker/signing.pub" "$S/keys/"

# Seed GitHub's side: acme/widgets with main and a colleague's branch, and a
# workflow file for the workflow check to guard.
bare="$S/gh-root/acme/widgets.git"
plain=(env GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_AUTHOR_NAME=seed GIT_AUTHOR_EMAIL=seed@example.com GIT_COMMITTER_NAME=seed GIT_COMMITTER_EMAIL=seed@example.com)
if [ ! -d "$bare" ]; then
  "${plain[@]}" git init -q --bare -b main "$bare"
  # What GitHub allows, and the workflow check needs: blobless fetches of
  # any commit.
  "${plain[@]}" git -C "$bare" config uploadpack.allowFilter true
  "${plain[@]}" git -C "$bare" config uploadpack.allowAnySHA1InWant true
  seed=$(mktemp -d "$S/seed.XXXX")
  "${plain[@]}" git init -q -b main "$seed"
  echo widgets > "$seed/README"
  mkdir -p "$seed/.github/workflows"
  printf 'on: push\njobs: {}\n' > "$seed/.github/workflows/ci.yml"
  "${plain[@]}" git -C "$seed" add README .github
  "${plain[@]}" git -C "$seed" commit -q -m seed
  "${plain[@]}" git -C "$seed" push -q "$bare" main main:colleague
  rm -rf "$seed"
  # acme/readonly, for the read-only fetch and push.
  "${plain[@]}" git clone -q --bare "$bare" "$S/gh-root/acme/readonly.git"
  # acme/private: outside the allowlist and private, so the fake's smart
  # HTTP answers it with a 401, though its SSH would serve it to the key.
  "${plain[@]}" git clone -q --bare "$bare" "$S/gh-root/acme/private.git"
  # octo/public: outside the allowlist and public, served over smart HTTP
  # to anyone.
  pub="$S/gh-root/octo/public.git"
  "${plain[@]}" git init -q --bare -b main "$pub"
  "${plain[@]}" git -C "$pub" config uploadpack.allowFilter true
  seed=$(mktemp -d "$S/seed.XXXX")
  "${plain[@]}" git init -q -b main "$seed"
  echo public > "$seed/README"
  "${plain[@]}" git -C "$seed" add README
  "${plain[@]}" git -C "$seed" commit -q -m one
  echo two > "$seed/second"
  "${plain[@]}" git -C "$seed" add second
  "${plain[@]}" git -C "$seed" commit -q -m two
  "${plain[@]}" git -C "$seed" push -q "$pub" main
  rm -rf "$seed"
fi

# The fake GitHub.
rm -f "$S/fake.url" "$S/fake.ssh"
nohup "$S/bin/fakegithub" -root "$S/gh-root" -token-file "$S/keys/token" \
  -log "$S/evidence/github-requests.jsonl" -ready "$S/fake.url" \
  -ssh-client-key "$(cat "$S/keys/ssh.pub")" -ssh-ready "$S/fake.ssh" \
  -aws-key-id AKIAVERIFY0000000001 > "$S/fake.log" 2>&1 &
echo $! > "$S/fake.pid"
for _ in $(seq 50); do [ -s "$S/fake.url" ] && [ -s "$S/fake.ssh" ] && break; sleep 0.1; done
[ -s "$S/fake.url" ] && [ -s "$S/fake.ssh" ] || { echo "up.sh: fakegithub didn't start; see $S/fake.log" >&2; exit 1; }
ssh_addr=$(sed -n 1p "$S/fake.ssh")
ssh_host_key=$(sed -n 2p "$S/fake.ssh")
url=$(cat "$S/fake.url")

# The broker's config. protected_branches gives the protected-branch
# refusal something to hit, and protected_paths, global and on
# acme/widgets, the protected-path refusals.
cat > "$S/hallpass.toml" <<EOF
uids = [$(id -u)]
protected_branches = ["release/*"]
protected_paths = ["scripts/deploy.sh"]
api_url = "$url/api"
git_url = "$url"
sts_url = "$url/sts"
ssh_addr = "$ssh_addr"
ssh_host_keys = ["$ssh_host_key"]

[token]
secret = "$backend:$S/keys/broker/token"
source = "pat"
login = "verifier"
created = $(date -u +%Y-%m-%dT%H:%M:%SZ)

[ssh]
key = "$backend:$S/keys/broker/ssh"
public = "$(cat "$S/keys/ssh.pub")"

[signing]
key = "$backend:$S/keys/broker/signing"
public = "$(cat "$S/keys/signing.pub")"

[[aws]]
name = "diagnostics"
role_arn = "arn:aws:iam::123456789012:role/diagnostics"
region = "us-east-1"
duration = "15m"
secret = "$backend:$S/keys/broker/aws-diagnostics"

[[repo]]
match = "acme/widgets"
protected_paths = [".github/actions"]

[[repo]]
match = "acme/readonly"
access = "read"

# acme/gadgets is acme/widgets's old name on the fake. Both names are
# allowlisted, so the current-name check follows the rename. acme/gizmos is
# acme/private's old name, and acme/private isn't allowlisted, so the check
# refuses it.
[[repo]]
match = "acme/gadgets"

[[repo]]
match = "acme/gizmos"

# The ci profile, on sockets of its own.
[[profile]]
name = "ci"
uids = [$(id -u)]
shared_uid = true
protected_paths = ["docs"]
deny = ["comment"]

[[profile.repo]]
match = "acme/widgets"
EOF

# The broker. HALLPASS_RUN_DIR moves its sockets into the scratch dir, and
# --state-dir its branch ledger and push spool.
nohup env HALLPASS_RUN_DIR="$S/run" "$S/bin/hallpass" serve --config "$S/hallpass.toml" --state-dir "$S/state" > "$S/evidence/broker.log" 2>&1 &
echo $! > "$S/broker.pid"
for _ in $(seq 50); do grep -qF '"msg":"serving"' "$S/evidence/broker.log" 2>/dev/null && break; sleep 0.1; done
grep -qF '"msg":"serving","token":true,"ssh":true,"signing":true' "$S/evidence/broker.log" || {
  echo "up.sh: broker didn't come up with token and signing; see $S/evidence/broker.log" >&2; cat "$S/evidence/broker.log" >&2; exit 1; }

# Client side: what hallpass install writes, pointed at the scratch sockets,
# with no system or global git config and no credentials anywhere.
cat > "$S/gitconfig" <<EOF
[url "ssh://git@github.com/"]
	insteadOf = https://github.com/
	insteadOf = git@github.com:
	insteadOf = ssh://git@github.com/
[core]
	sshCommand = $S/bin/hallpass ssh
[ssh]
	variant = ssh
[credential "https://github.com"]
	helper =
	helper = $S/bin/hallpass credential
[credential "http://github.com"]
	helper =
	helper = $S/bin/hallpass credential
[gpg]
	format = ssh
[gpg "ssh"]
	program = $S/bin/hallpass-sign
[user]
	name = Verify Agent
	email = verify@example.com
	signingKey = $S/keys/signing.pub
[init]
	defaultBranch = main
EOF
cat > "$S/gh/config.yml" <<EOF
version: "1"
git_protocol: https
prompt: disabled
telemetry: disabled
http_unix_socket: $S/run/gh.sock
EOF
cat > "$S/gh/hosts.yml" <<'EOF'
github.com:
    users:
        hallpass:
            oauth_token: hallpass-brokered
    git_protocol: https
    oauth_token: hallpass-brokered
    user: hallpass
EOF
mkdir -p "$S/gh-ci"
sed "s|/run/gh.sock|/run/profiles/ci/gh.sock|" "$S/gh/config.yml" > "$S/gh-ci/config.yml"
cp "$S/gh/hosts.yml" "$S/gh-ci/hosts.yml"
cat > "$S/env" <<EOF
# Source this before driving the scratch broker.
export S="$S"
export HALLPASS_RUN_DIR="$S/run"
export PATH="$S/bin:\$PATH"
export GIT_CONFIG_NOSYSTEM=1
export GIT_CONFIG_GLOBAL="$S/gitconfig"
export GIT_TERMINAL_PROMPT=0
export GH_CONFIG_DIR="$S/gh"
export GH_NO_UPDATE_NOTIFIER=1 GH_PROMPT_DISABLED=1 NO_COLOR=1
unset GH_TOKEN GITHUB_TOKEN GH_HOST SSH_AUTH_SOCK
# This machine aliases gh to the LIVE broker's wrapper. Drop the alias so
# plain gh is the real binary, which GH_CONFIG_DIR points at the scratch
# broker.
unalias gh git 2>/dev/null || true
EOF
echo "$S"
