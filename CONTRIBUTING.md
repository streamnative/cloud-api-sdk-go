# Contributing

Thanks for helping. This file says which parts of the repository take pull
requests and how to check a change before you send it.

## What is generated

These directories are generated from the Cloud API's type definitions and
updated only by sync pull requests titled `Sync API types (<date>)`:

- `apis/`
- `clientset/`
- `openapi/`

A pull request that edits them by hand can't be merged, because the next sync
would undo it. If a type, field or doc comment there is wrong, open an issue
and we will fix it at the source.

Everything else is hand-written and open to pull requests: `auth/`, `config/`,
`examples/`, `internal/`, the docs and the CI configuration.

## Opening a sync pull request by hand (maintainers)

Until sync pull requests are opened automatically, a maintainer opens them
from the checked tree of a sync run: the generated `apis/`, `clientset/` and
`openapi/` directories, verified before they are handed over. Change nothing
else in the same pull request.

```sh
git fetch origin
git switch -c sync/$(date -u +%F) origin/main
rm -rf apis clientset openapi
cp -R <checked-tree>/apis <checked-tree>/clientset <checked-tree>/openapi .
git status --short -- . ':!apis' ':!clientset' ':!openapi'   # must print nothing
make all
git add apis clientset openapi
git commit -m "Sync API types ($(date -u +%F))"
git push origin HEAD
gh pr create --base main --title "Sync API types ($(date -u +%F))"
```

If `make all` fails because the generated code needs a newer dependency,
update `go.mod` in a pull request of its own first (see
[Dependencies](#dependencies)).

## Checking a change

You need Go (see `go.mod`) and, for `make lint`,
[golangci-lint](https://golangci-lint.run/) v2.

```sh
make build    # go build ./...
make vet      # go vet ./...
make test     # unit tests with the race detector
make roundtrip  # Go types against openapi/
make examples   # build and test examples/
make lint     # gofmt, go mod tidy, golangci-lint
```

Pull request CI runs the same checks.

`examples/` and `internal/roundtrip/apitypes/` are separate Go modules,
because they import the generated packages. `make` builds and tests them only
when the generated directories are present.

## Dependencies

`go.mod` and `go.sum` are changed only in their own pull requests, reviewed
by a maintainer. CI fails a pull request that changes a generated directory
and a `go.mod` or `go.sum` together, so a sync can't bring in a dependency
unreviewed. If a sync needs a newer dependency, bump it in a separate pull
request first.

## Writing to the API in examples and docs

Use `Create` for new objects and `Patch` with a JSON merge patch, not
`Update`, for changes.
See [Versioning and compatibility](README.md#versioning-and-compatibility).

## Security

Don't open a public issue for a security problem. Report it privately, as
described in [SECURITY.md](SECURITY.md).

## License

By contributing, you agree that your contributions are licensed under the
Apache License 2.0.
