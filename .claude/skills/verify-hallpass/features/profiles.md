# Profiles

A profile is a policy with sockets of its own, for agents in a container or
under another user. The socket a request arrives on picks the policy.

The scratch config's `ci` profile allows `acme/widgets`, denies `comment`,
protects `docs`, and has no signing and no AWS. It lists the same uid as the
top level, with `shared_uid = true`, so the cases can reach both.
`HALLPASS_PROFILE=ci` points `hallpass` and git at it, and `$S/gh-ci` points
gh at it.

## Driving it

`scripts/drive.sh "$S" profiles` runs these cases from
`scripts/cases/profiles.sh`:

- `profile-status`: status names the profile and its socket, and shows none of
  the top level's repos, signing key, or AWS profiles.
- `profile-gh`: a read reaches the fake, and `broker.log` has
  `"hallpass_profile":"ci"`.
- `profile-repo-refused`: a write to `acme/readonly`, which only the top level
  lists, is refused over gh and git. The command in the refusal has
  `--profile ci`.
- `profile-deny`: the profile's own deny holds.
- `profile-no-signing`, `profile-no-aws`: refused, though the machine has both.
- `profile-push`, `profile-protected-paths`: pushes work, and the paths
  protected by the profile, the top level, and the top level's entry for the
  repo are all refused.
- `profile-ledger-apart`: the top level can't move a branch the profile made.
- `profile-restart`: the socket directory keeps its inode, which a container's
  mount depends on.
- `profile-broken`: with a symlink where its socket directory goes, the
  profile's sockets don't open and the top level's do.
- `profile-unknown`: a profile that isn't there fails, and never falls back to
  the top level's sockets.

## Not covered

systemd's `RuntimeDirectory`, a real container mount, and a second uid need
an installed Linux broker.
