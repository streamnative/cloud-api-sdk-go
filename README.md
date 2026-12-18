# StreamNative Cloud API Go SDK

Go types and a typed client for the StreamNative Cloud API
(`cloud.streamnative.io/v1alpha1`), with a small package that logs in with a
service account.

> **Public Preview.** The API group is `v1alpha1` and the SDK is `v0`. Read
> [Versioning](#versioning-and-compatibility) before you depend on it.

```sh
go get github.com/streamnative/cloud-api-sdk-go
```

## Packages

| Package | What it is |
|---|---|
| `apis/cloud/v1alpha1` | API types, deep-copy functions and scheme registration. Generated. |
| `clientset/versioned` | Typed client for those kinds. Generated. |
| `auth` | Service account key files and the OAuth2 client-credentials grant, as an `oauth2.TokenSource`. |
| `config` | The Cloud API endpoints and a `rest.Config` builder. |
| `openapi` | The OpenAPI schema of the kinds in this module, used by its tests. Generated. |

The generated directories are produced from the Cloud API's own type
definitions and arrive here as sync pull requests. Don't edit them by hand;
see [CONTRIBUTING.md](CONTRIBUTING.md).

## Example

```go
import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/streamnative/cloud-api-sdk-go/auth"
	"github.com/streamnative/cloud-api-sdk-go/clientset/versioned"
	"github.com/streamnative/cloud-api-sdk-go/config"
)

cfg, err := config.RESTConfig(config.Default(), auth.FromKeyFile("key.json"))
cs, err := versioned.NewForConfig(cfg)
list, err := cs.CloudV1alpha1().PulsarClusters("my-org").List(ctx, metav1.ListOptions{})
```

Runnable programs are in [`examples/`](examples), a separate module (run them
from that directory, for example `cd examples && go run ./list-pulsar-clusters`):

- [`list-pulsar-clusters`](examples/list-pulsar-clusters) lists an
  organization's Pulsar clusters.
- [`create-service-account`](examples/create-service-account) creates a
  service account and an API key with `Create`, updates the service account
  with a merge `Patch`, and decrypts the key.

### Logging in

`auth.FromKeyFile` takes a service account key file: a path, a `file://`
path, `data://` followed by the JSON, or a `data:` URL. To pass the client ID
and secret directly, use `auth.FromClientSecret(id, secret)`.

`config.Default()` returns the production endpoints. Each one can be changed:

```go
cfg := config.Default(
	config.WithAPIServer("https://api.example.com"),
	config.FromEnvironment(), // GLOBAL_DEFAULT_ISSUER, _AUDIENCE, _API_SERVER
)
```

Nothing is read from the environment unless you pass `config.FromEnvironment()`.

Tokens are kept in memory and replaced a minute before they expire. The SDK
writes nothing to disk and uses no keyring. A program that wants to keep tokens
between runs can pass its own `auth.TokenCache` with `auth.WithTokenCache`. The
`auth` package never logs secrets or tokens, and `auth.KeyFile` redacts the
secret when printed.

## Versioning and compatibility

- **The SDK is `v0.y.z` while the API group is `v1alpha1`.** `v1.0.0` waits
  for a stable API version.
- **Minor releases** add kinds or fields, and carry any breaking change.
  **Patch releases** fix hand-written code or comments.
- **No silent removals.** A field or kind is removed or renamed only after a
  deprecation notice in an earlier minor release and at least 90 days, unless
  the API itself already dropped it. Release notes flag every breaking change.
- **Use `Patch` (merge patch) for updates, not `Update`.** An older SDK
  talking to a newer API server does not know the newer fields. Reading an
  object ignores them, but writing the whole object back with `Update` clears
  them on the server. A JSON merge patch (`types.MergePatchType`) sends only
  the fields you change. Use `Create` for new objects. Server-side apply has
  not been tested against the Cloud API.
- **Read-only kinds.** Some kinds are published without every field the server
  has. Their client has only `Get`, `List` and `Watch`, so it can't clear the
  missing fields by writing.
- **Kubernetes libraries.** The SDK follows one `k8s.io/*` minor version at a
  time (see `go.mod`); your module needs a compatible `client-go`.

## Verifying releases

Release artifacts and how to verify them will be described here with the first
release, `v0.1.0`.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Report security problems privately, as
described in [SECURITY.md](SECURITY.md), not in public issues.

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
