# Policy collections

A `[[collection]]` is a named policy that repo entries use through
`collections = [...]`. Changing it changes every entry that uses it.

## Driving it

`scripts/drive.sh "$S" collections` runs these cases from
`scripts/cases/collections.sh`. They write two collections into
`$S/hallpass.toml`, because `hallpass collection` needs root, and put the file
back afterward.

- `collection-allows`: `issue.create`, off by default, reaches the fake.
- `collection-deny-wins`: one collection allows `label.create` and another
  denies it, so it's refused.
- `collection-other-entry`: the `ci` profile's entry for the same repo doesn't
  use them, so nothing changes there.
- `collection-protects`: a push that changes the collection's path is refused,
  and the branch doesn't exist afterward.
- `collection-status-revision`: status reports the revision of the config the
  broker loaded.

The commands' review and prompt are covered by `cmd/hallpass`'s tests, since
they need root and `/etc/hallpass`.
