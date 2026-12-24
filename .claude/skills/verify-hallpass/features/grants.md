# Temporary grants

`sudo hallpass grant OWNER/REPO NAME... --for 2h` allows operations or reads
in one repo until a set time. The broker checks the time on every request.

## Driving it

`scripts/drive.sh "$S" grants` runs these cases from
`scripts/cases/grants.sh`. They write a `[[grant]]` that ends in 12 seconds into
`$S/hallpass.toml`, because `hallpass grant` needs root, and put the file back
afterward.

- `grant-in-force`: `issue.create`, off by default, reaches the fake, and
  status lists the grant.
- `grant-other-profile`: the `ci` profile doesn't get it.
- `grant-ends-during-push`: a push to `main` that starts under a
  `push.default` grant and reaches the forwarding step after it ends is
  refused, and `main` hasn't moved.
- `grant-ended`: the same broker, not restarted, refuses the request once the
  time passes, and status no longer lists the grant.
