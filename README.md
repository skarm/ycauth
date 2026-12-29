# ycauth

[Русская версия](./README.ru.md)

`ycauth` provides small Go modules for applications that use short-lived Yandex
Cloud IAM tokens. It includes token sources, a concurrency-safe cache,
ephemeral Object Storage credentials for AWS SDK v2, and IAM authentication for
new pgx v5 connections.

Use only the modules your application needs:

- `github.com/skarm/ycauth` — token sources and `Cache`.
- `github.com/skarm/ycauth/s3iam` — temporary Object Storage credentials for
  AWS SDK for Go v2.
- `github.com/skarm/ycauth/pgxiam` — IAM authentication for new pgx physical
  connections.

All modules require Go 1.27 or later. Add a released version of each required
module to `go.mod`:

```bash
go get github.com/skarm/ycauth@<version>
go get github.com/skarm/ycauth/s3iam@<version> # Object Storage only
go get github.com/skarm/ycauth/pgxiam@<version> # PostgreSQL only
```

## Architecture

```text
imds.Source or authzkey.Source
                │
                ▼
            ycauth.Cache ──── TokenProvider ──── s3iam or pgxiam
```

`TokenSource` obtains a fresh token. `Cache` turns it into a concurrent-safe
`TokenProvider` suitable for a request or connection hot path. `s3iam` and
`pgxiam` consume that provider; they do not store a long-lived IAM token.

Outbound requests send `User-Agent: ycauth` by default. Override it with
`imds.WithUserAgent`, `authzkey.WithUserAgent`, or
`s3iam.Config.UserAgent` when your application needs to identify itself.

## IAM token source and cache

Create one `Cache` for every independently configured identity and share it
between clients. It is safe for concurrent use.

### Compute Cloud VM: instance metadata

On a Compute Cloud VM with an attached service account, use `imds`. IMDS stands
for *instance metadata service*. It obtains the attached service account's IAM
token without an authorized-key file.

```go
source, err := imds.New()
if err != nil {
	return err
}

tokens, err := ycauth.NewCache(source, ycauth.CacheConfig{})
if err != nil {
	return err
}
```

The default metadata endpoint is link-local and intentionally uses HTTP. It is
only for a VM-local service; the default client disables proxies and redirects.
Outside Compute Cloud, that endpoint is normally unavailable.

### Other environments: authorized key

When instance metadata is unavailable, use a service-account authorized key:

```go
source, err := authzkey.NewFile("authorized-key.json")
if err != nil {
	return err
}

tokens, err := ycauth.NewCache(source, ycauth.CacheConfig{})
if err != nil {
	return err
}
```

`authzkey` validates the JSON document and RSA key, then exchanges a
short-lived signed JWT for an IAM token. It does not enforce file permissions:
secure storage and access control for the private key are the application's
responsibility.

Custom credential endpoints must use HTTPS. Plain HTTP is accepted only for
loopback, so local emulators and tests work without putting a credential on the
network; the metadata endpoint additionally accepts a link-local address, which
is where the instance metadata service answers. Credential clients, including
one you supply, have a finite timeout and do not follow redirects.

### Cache behavior

With `CacheConfig{}`, the first call to `Token` in the refresh window starts a
background refresh. The window opens five minutes before expiration or halfway
through the remaining lifetime at acquisition, whichever comes later. The
minimum interval is five seconds unless the token expires sooner. A refresh
times out after ten seconds.

- A cache hit reads an atomic snapshot and the clock once, taking no lock. The
  monotonic component schedules refreshes, while the wall clock enforces the
  token's absolute expiration.
- During the refresh window, callers immediately receive the current valid
  token while one shared refresh runs in the background.
- When the cache is empty or the token has expired, callers wait for that same
  shared refresh. Cancelling one caller cancels only its wait, never the shared
  refresh.
- On a refresh failure, the previous token may be returned only until its real
  expiration. Further attempts are throttled with exponential backoff.
- A panic from `TokenSource` becomes a refresh error rather than terminating
  the process.

Change `CacheConfig` only if the defaults do not fit the workload. Every zero
field keeps its default, including the fields of `BackoffConfig`:

```go
tokens, err := ycauth.NewCache(source, ycauth.CacheConfig{
	RefreshBefore: 2 * time.Minute,
	RefreshTimeout: 5 * time.Second,
	Backoff: ycauth.BackoffConfig{
		Initial:    time.Second,
		Max:        30 * time.Second,
		Multiplier: 2,
		Jitter:     0.2,
	},
})
```

`RefreshEvent` and `Observer` provide refresh telemetry without exposing token
contents. An observer must return promptly; observer panics are contained.

### Errors and invalidation

When backoff suppresses a new acquisition, distinguish it with `errors.Is`:

```go
token, err := tokens.Token(ctx)
if errors.Is(err, ycauth.ErrBackoff) {
	// A previous refresh failed; the next attempt is still throttled.
}
```

Call `tokens.Invalidate()` only when the IAM token itself is known to be
invalid. For example, after a new PostgreSQL connection fails because its IAM
credential is stale, invalidate and retry opening the connection. A wrong
database user, role, or endpoint will not be fixed by minting another token.

`*ycauth.APIError` includes an HTTP status code, request ID, bounded response
body excerpt, and any `Retry-After` hint. The hint is honoured as sent but
bounded to a few minutes, so one response cannot suspend refreshes for as long
as the server likes. The body is untrusted and can be sensitive, so avoid
logging it indiscriminately.

Permanent authentication failures, such as HTTP 401/403 after a key is revoked,
do not stop retries: subsequent `Token` calls can trigger new attempts after
exponential backoff with a maximum delay, without an attempt limit. Use
`var apiErr *ycauth.APIError` with `errors.As(err, &apiErr)` and check
`apiErr.Temporary()` to decide whether the application should stop retrying.

## Object Storage with AWS SDK v2

`s3iam.New` requests ephemeral AWS-compatible credentials and returns an
`*aws.CredentialsCache`. Assign it directly to `aws.Config`:

```go
policy, err := s3iam.PrefixPolicy(
	"my-bucket",
	"tenant/42",
	s3iam.PermissionReadObject |
		s3iam.PermissionListObjects |
		s3iam.PermissionWriteObject |
		s3iam.PermissionMultipartUpload,
)
if err != nil {
	return err
}

credentials, err := s3iam.New(tokens, s3iam.Config{
	SessionName:   "orders-api",
	Duration:      time.Hour,
	SessionPolicy: policy,
})
if err != nil {
	return err
}

awsConfig := aws.Config{
	Region:       "ru-central1",
	BaseEndpoint: aws.String("https://storage.yandexcloud.net"),
	Credentials:  credentials,
}
client := s3.NewFromConfig(awsConfig, func(options *s3.Options) {
	options.HTTPSignerV4 = s3iam.Signer{}
})
```

Use `s3iam.Signer` for IAM credentials. Yandex can rotate `SecretAccessKey` and
`SessionToken` while keeping the same `AccessKeyID`. The AWS SDK's default SigV4
signer caches derived keys without comparing the secret, so a long-lived client
can otherwise send invalid signatures after a refresh. `s3iam.Signer` creates a
fresh AWS signer for each request and preserves S3 path escaping and per-call
signer options. Changing `SessionName` does not invalidate the signing-key cache.

Only `SessionName` is required. `SessionPolicy` is optional; when omitted, the
ephemeral credentials can use every Object Storage permission already granted
to the subject. `Duration` must be a whole number of seconds from 15 minutes
through 12 hours; zero selects one hour. `RefreshTimeout` limits the whole
refresh, including IAM-token lookup, and defaults to ten seconds.

`SessionName` is an application prefix, not a fixed session identifier. Each
credentials issuance, including refreshes, appends a cryptographically random
suffix. The prefix must contain 1 to 64 AWS-compatible session-name characters;
it is truncated when necessary to keep the complete name within 64 characters.

The AWS cache refreshes early. Yandex Cloud may cap an ephemeral key by the
remaining IAM-token lifetime, so `s3iam` clamps its early-refresh window to the
actual credentials lifetime. It never treats the adjusted AWS-cache expiration
as the real key expiration.

Set `Config.Observer` to receive `s3iam.RefreshEvent` for each issuance attempt.
Events include the generated session name, timing, the expiration capped by the
IAM token, the refresh error and failure count, and whether the cache reused
still-valid credentials after a failure (`UsedStale`). Cache hits and attempts
suppressed by backoff emit no event. Callbacks run inline, must return promptly,
and must not retrieve credentials from the same cache. Observer panics are recovered.

### Least-privilege policy

`PrefixPolicy` builds a compact inline policy for one bucket and object prefix.
The bucket name is validated against Object Storage naming rules. The prefix is
used exactly as supplied: it must not begin or end with `/`, and it may not
contain policy metacharacters (`*`, `?`, `$`) or control characters.

Combine `Permissions` with `|`. Typed flags cover all 28 actions in the
[Yandex Object Storage policy action reference](https://yandex.cloud/en/docs/storage/s3/api-ref/policy/actions).

`AllPermissions` combines all individual action flags. Use `&^` to exclude
specific actions, for example:

```go
permissions := s3iam.AllPermissions &^ s3iam.PermissionWriteObject
policy, err := s3iam.PrefixPolicy("my-bucket", "", permissions)
if err != nil {
	return err
}
```

The overlapping `PermissionMultipartUpload` bundle is omitted from
`AllPermissions`, so removing `PermissionWriteObject` also removes `s3:PutObject`.
`AllPermissions` includes bucket configuration changes, which apply to the entire
bucket even when a non-empty prefix is supplied. Its value may grow when the
library adds support for more actions.

Object permissions apply to the selected prefix:

- `PermissionReadObject` → `s3:GetObject` (downloads).
- `PermissionWriteObject` → `s3:PutObject` (uploads).
- `PermissionDeleteObject` → `s3:DeleteObject` (deletion without selecting a version).
- `PermissionReadObjectVersion` → `s3:GetObjectVersion`.
- `PermissionDeleteObjectVersion` → `s3:DeleteObjectVersion`.
- `PermissionReadObjectACL` → `s3:GetObjectAcl`.
- `PermissionWriteObjectACL` → `s3:PutObjectAcl`.
- `PermissionReadObjectVersionACL` → `s3:GetObjectVersionAcl`.
- `PermissionWriteObjectVersionACL` → `s3:PutObjectVersionAcl`.
- `PermissionAbortMultipartUpload` → `s3:AbortMultipartUpload`.
- `PermissionListMultipartUploadParts` → `s3:ListMultipartUploadParts`.
- `PermissionMultipartUpload` combines `s3:PutObject`, `s3:AbortMultipartUpload`,
  and `s3:ListMultipartUploadParts`. The individual flags above allow granting
  only the multipart operations needed.

Listing permissions are restricted by the selected prefix:

- `PermissionListObjects` → `s3:ListBucket`.
- `PermissionListObjectVersions` → `s3:ListBucketVersions`.

The following permissions always apply to the entire bucket, even when a
non-empty object prefix is supplied:

- `PermissionBucketLocation` → `s3:GetBucketLocation`.
- `PermissionListMultipartUploads` → `s3:ListBucketMultipartUploads`.
- `PermissionReadBucketACL` → `s3:GetBucketAcl`.
- `PermissionWriteBucketACL` → `s3:PutBucketAcl`.
- `PermissionReadBucketCORS` → `s3:GetBucketCORS`.
- `PermissionWriteBucketCORS` → `s3:PutBucketCORS`.
- `PermissionReadBucketVersioning` → `s3:GetBucketVersioning`.
- `PermissionWriteBucketVersioning` → `s3:PutBucketVersioning`.
- `PermissionReadBucketWebsite` → `s3:GetBucketWebsite`.
- `PermissionWriteBucketWebsite` → `s3:PutBucketWebsite`.
- `PermissionDeleteBucketWebsite` → `s3:DeleteBucketWebsite`.
- `PermissionReadBucketEncryption` → `s3:GetEncryptionConfiguration`.
- `PermissionWriteBucketEncryption` → `s3:PutEncryptionConfiguration`.
- `PermissionReadBucketLifecycle` → `s3:GetLifecycleConfiguration`.
- `PermissionWriteBucketLifecycle` → `s3:PutLifecycleConfiguration`.

For a non-empty prefix such as `tenant/42`, object and object-version listing
requests must use `prefix=tenant/42/` or a deeper prefix. Omitting the trailing slash could also
list similarly named siblings such as `tenant/420`, so that request is denied.

An empty prefix deliberately covers the whole bucket, so pass one only when that
is intended: an unset variable widens the policy instead of failing.

`PermissionMultipartUpload` does not grant `s3:ListBucketMultipartUploads`,
because that operation lists uploads for the entire bucket. Grant it explicitly
with `PermissionListMultipartUploads` when needed. For example, to configure
bucket lifecycle rules and inspect versioning and unfinished uploads:

```go
policy, err := s3iam.PrefixPolicy("my-bucket", "",
	s3iam.PermissionWriteBucketLifecycle |
		s3iam.PermissionReadBucketVersioning |
		s3iam.PermissionListMultipartUploads,
)
if err != nil {
	return err
}
```

Use `RawPolicy` for custom conditions or policies the typed builder cannot
express. It validates JSON syntax and compacts the document, but cannot prove that
an arbitrary policy is safe. The compact document must fit Yandex Cloud's
2048-character inline-policy limit.

For multiple buckets or multiple prefixes in one bucket, use `PrefixPolicies`:

```go
policy, err := s3iam.PrefixPolicies(
	s3iam.PrefixGrant{
		Bucket:      "source-bucket",
		Prefix:      "incoming",
		Permissions: s3iam.PermissionReadObject | s3iam.PermissionListObjects,
	},
	s3iam.PrefixGrant{
		Bucket:      "target-bucket",
		Prefix:      "processed",
		Permissions: s3iam.PermissionWriteObject,
	},
)
if err != nil {
	log.Fatal(err)
}
credentials, err := s3iam.New(tokens, s3iam.Config{
	SessionName:   "copy-objects",
	SessionPolicy: policy,
})
if err != nil {
	log.Fatal(err)
}
```

One credentials provider can serve all listed buckets. Each `PrefixGrant` keeps
its own permissions and listing conditions. Permissions are additive: a narrower
grant does not restrict a broader one. An empty grant list or any invalid grant
returns an error; the 2048-character limit applies to the entire document.
`PrefixPolicy` remains the shorthand for a single grant.

### Refresh rejected S3 credentials

When Object Storage returns `ExpiredToken`, `InvalidToken`, or
`TokenRefreshRequired`, invalidate the AWS credentials cache, not the IAM token
cache:

```go
credentials.Invalidate()
```

Those errors use HTTP 400. Invalid access keys, security data, or request
signatures can use HTTP 403. See Yandex Cloud's [Object Storage response-code
reference](https://yandex.cloud/en/docs/storage/s3/api-ref/response-codes).

## Preparing a service account for PostgreSQL

Configure the service account and cluster before using `pgxiam`:

- Use the service account ID, such as `aje...`, as the PostgreSQL username. A
  service account name such as `my-service-account` is not a valid DSN username
  for this authentication flow.
- The IAM token must belong to the same service account whose ID is used as the
  username. Supply a `TokenProvider` that obtains it from the runtime context or
  metadata. On a Compute Cloud VM, use `imds`; where metadata is unavailable,
  use an authorized key with `authzkey`.
- Grant the connecting service account `iam.serviceAccounts.user` on that same
  service account as a resource, or on its containing folder. Odyssey needs the
  permission to read the account information. A broader role such as the
  primitive `auditor` role also works, but prefer `iam.serviceAccounts.user` for
  least privilege.
- Separately grant the service account the
  `managed-postgresql.clusters.connector` role on the target cluster. Create a
  database user whose name is the service account ID, whose authentication
  method is IAM, and which has access to the required database. `pgxiam` does
  not create these resources.

Grant the minimum role directly on the service account:

```bash
yc iam service-account add-access-binding <service-account-id> \
  --role iam.serviceAccounts.user \
  --subject serviceAccount:<service-account-id>
```

Alternatively, grant it on the folder from which the service account inherits
permissions:

```bash
yc resource-manager folder add-access-binding <folder-id> \
  --role iam.serviceAccounts.user \
  --subject serviceAccount:<service-account-id>
```

Configure cluster access and the database user with:

```bash
yc managed-postgresql cluster add-access-binding \
  --id <cluster-id> \
  --role managed-postgresql.clusters.connector \
  --service-account-id <service-account-id>

yc managed-postgresql user create <service-account-id> \
  --cluster-id <cluster-id> \
  --auth-method auth-method-iam \
  --permissions <database-name>
```

Verify that the ID in the DSN, the subject of these bindings, and the owner of
the IAM token are the same service account. See the Yandex Cloud documentation
for [service account access bindings](https://yandex.cloud/en/docs/iam/operations/sa/set-access-bindings),
[assigning roles](https://yandex.cloud/en/docs/iam/operations/roles/grant), and
[connecting to PostgreSQL with IAM](https://yandex.cloud/en/docs/managed-postgresql/operations/connect/clients).

## PostgreSQL with pgxpool

The IAM token travels as the connection password. The DSN username must be the
service account ID, such as `aje...`, not the service account name. The DSN must
also establish TLS: use `sslmode=verify-full` with the Yandex Cloud CA. pgx's
default of `sslmode=prefer` falls back to an unencrypted connection, and
`pgxiam` cannot detect that fallback—it configures connections, it does not
negotiate them.

Configure IAM authentication before opening the pool:

```go
poolConfig, err := pgxpool.ParseConfig(databaseURL)
if err != nil {
	return err
}

if authMode == "iam" {
	pgxiam.ConfigurePool(poolConfig, tokens)
}

pool, err := pgxpool.NewWithConfig(ctx, poolConfig)
if err != nil {
	return err
}
defer pool.Close()

if err := pool.Ping(ctx); err != nil {
	return err
}
```

`ConfigurePool` preserves any existing `BeforeConnect` hook and runs it first.
It injects the IAM token into pgx's connection-local config copy immediately
before each physical connection, so the base pool config does not retain it.
Do not keep a static password in an IAM-auth DSN: IAM injection runs last and
replaces it.

Existing authenticated connections do not need to be closed merely because the
IAM token later expires. The token is required when a new physical connection
is created, not for every query.

## PostgreSQL with database/sql

Use pgx's stdlib connector rather than `sql.Open("pgx", dsn)`, which has a
static DSN and cannot rotate an IAM token:

```go
connectionConfig, err := pgx.ParseConfig(databaseURL)
if err != nil {
	return err
}

db := stdlib.OpenDB(*connectionConfig, pgxiam.StdlibOption(tokens))
defer db.Close()

db.SetMaxOpenConns(20)
db.SetMaxIdleConns(10)
db.SetConnMaxLifetime(time.Hour)

if err := db.PingContext(ctx); err != nil {
	return err
}
```

The endpoint must be configured for IAM authentication. This library does not
create cloud resources or discover database endpoints.

## Security and operations

- Treat IAM tokens, private keys, access keys, secret keys, and session tokens
  as secrets. `Token` redacts its value from JSON, `%s`, `%#v`, and `slog`, but
  direct access to `Token.Value` is still sensitive.
- HTTP responses, key files, and policy documents are validated. A nil token
  source or provider is rejected where it is supplied: constructors return an
  error, and the `pgxiam` hook builders panic. `Cache.Token` rejects a nil
  context with an error, whether or not a token is cached.
- Prefer `imds` on Compute Cloud. It avoids distributing a service-account
  private key to the workload.
- Keep one `Cache` and one AWS credentials cache per identity/configuration;
  creating them per request defeats refresh coalescing.

## Development and releases

The modules are versioned independently. `go.work` is deliberately ignored, so
CI tests each module outside a workspace.

```bash
go test -race ./...
go vet ./...
golangci-lint run ./...
```

When a root-module API changes for `s3iam` or `pgxiam`, add a local, uncommitted
`replace github.com/skarm/ycauth => ..` directive in that submodule.
Release the root module first, update the submodule requirement to the released
version, then run `go mod tidy -diff`, `go build ./...`, `go vet ./...`, and
`go test -race ./...` with `GOWORK=off` and no replace directive before tagging
the submodule.

## Security reporting

Report vulnerabilities privately through this repository's GitHub Security
Advisories rather than a public issue.

## License

[MIT](./LICENSE).
