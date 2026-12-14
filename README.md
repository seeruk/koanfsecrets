# koanfsecrets

Resolve secret references in [koanf](https://github.com/knadh/koanf) configuration.

Secrets shouldn't really live in config files, but it's still nice to be able to see where they're
used. With `koanfsecrets`, your config can _point at_ secrets, and they're fetched from a secret
provider (e.g. Vault, AWS Secrets Manager) when the config is loaded. Secret providers are
pluggable, so you only need to implement a small interface for each one.

## Installation

```sh
go get github.com/seeruk/koanfsecrets
```

```go
import "github.com/seeruk/koanfsecrets"
```

Requires Go 1.26 or later.

## References

Any string value starting with `secret://` is replaced with the resolved secret:

```yaml
database:
  password: secret://vault/apps/example/db-password
```

There's currently no way to escape this, so a plain config string that really does start with
`secret://` will always be treated as a reference. Strings that only contain `secret://` part-way
through are left alone.

A `$secret` key in an object fetches an object secret and deep-merges it into that object. Any keys
set alongside it take precedence over the fetched values. The locator can be written either as
`resolver/ref` or in the full `secret://resolver/ref` form:

```yaml
database:
  $secret: vault/apps/example/database # e.g. returns {host, user, password}
  pool:
    maxOpen: 20
```

The first part of the reference (`vault` above) is used to pick a `Resolver` by name. Names can
contain `/`, and the longest matching name wins, so `aws/secretsmanager` would take priority over
`aws`. A reference must have something after the resolver name, so if both of those resolvers are
registered, `secret://aws/secretsmanager` is an error (its reference is missing); it isn't passed to
the `aws` resolver as `secretsmanager`.

Fetched secret values aren't searched for further references by the resolution that fetched them,
so a secret whose value starts with `secret://` or contains a `$secret` key is returned as it is.
That only holds for one resolution, though. A Provider resolves the whole merged configuration,
including secrets that a Parser or an earlier Provider load has already resolved, so such a value is
treated as a reference again (and fetched, or rejected if no resolver matches). Don't load a
Provider over configuration that already holds resolved secrets, or make sure your secret values
can't look like references.

## Resolvers

You'll need to implement `Resolver` for each secret provider you want to use. For example, a
resolver that reads secrets from environment variables:

```go
type envResolver struct{}

func (envResolver) Name() string {
	return "env"
}

func (envResolver) Resolve(_ context.Context, ref string) (any, error) {
	// ref is everything after "env/", e.g. "DB_PASSWORD" for "secret://env/DB_PASSWORD".
	value, ok := os.LookupEnv(ref)
	if !ok {
		return nil, fmt.Errorf("environment variable %q is not set", ref)
	}
	return value, nil
}
```

A resolver's name is one or more non-empty segments separated by `/`, and each segment may only
contain `A-Z`, `a-z`, `0-9`, `-`, `.`, `_` and `~` (e.g. `vault` or `aws/secretsmanager`). Names
are case-sensitive and must be unique. `NewParser`, `NewProvider` and `Resolve` return an error
explaining the rule if a name breaks it.

A `secret://` string reference is replaced with whatever value `Resolve` returns. A `$secret`
lookup needs a map whose keys are strings, such as `map[string]any` or `map[string]string` (any key
type with an underlying string type works), or an interface-keyed map such as `map[any]any`.
Interface keys are converted with `fmt.Sprint`, as koanf does, and the result is merged into the
config as a `map[string]any`. A nil map just contributes no fields.

Each unique reference is only fetched once per resolution.

## Errors

If a resolver returns an error, it's wrapped in a `*koanfsecrets.ResolveError`, which records the
config path of the reference and the name of the resolver. The resolver's error is available through
`errors.Is`, `errors.As` and `errors.Unwrap`, but its text is left out of the error message in case
it contains secret material:

```go
_, err := koanfsecrets.Resolve(context.Background(), map[string]any{
	"database": map[string]any{"password": "secret://env/DB_PASSWORD"},
}, envResolver{})

var resolveErr *koanfsecrets.ResolveError
if errors.As(err, &resolveErr) {
	// With DB_PASSWORD unset, this prints "database.password env".
	fmt.Println(resolveErr.Path, resolveErr.Resolver)
}
```

`errors.AsType[*koanfsecrets.ResolveError](err)` works too. `ResolveError` also implements
`LogOpaque() bool`, which tells structured error loggers like `errslog` not to log the resolver's
error either.

Other errors, such as a reference with no matching resolver, are plain errors that also name the
config path.

## Usage

There are a few different ways to use `koanfsecrets`, depending on where your references come from.
The examples below use koanf's `file` provider and `yaml` parser.

**Parser**: Wraps another parser, resolving secrets in a single source as it's loaded:

```go
ctx := context.Background()
config := koanf.New(".")

parser, err := koanfsecrets.NewParser(ctx, yaml.Parser(), envResolver{})
if err != nil {
	return err
}
if err := config.Load(file.Provider("config.yaml"), parser); err != nil {
	return err
}
```

**Provider**: Resolves secrets across everything already loaded into a koanf instance (e.g. after
loading files and env vars). You must load it back in with `WithReplace`, otherwise the `$secret`
markers won't be removed:

```go
ctx := context.Background()
config := koanf.New(".")
if err := config.Load(file.Provider("config.yaml"), yaml.Parser()); err != nil {
	return err
}

provider, err := koanfsecrets.NewProvider(ctx, config, envResolver{})
if err != nil {
	return err
}
if err := config.Load(provider, nil, koanfsecrets.WithReplace()); err != nil {
	return err
}
```

If resolution fails, `Load` returns the error and the koanf instance is left unchanged.

Each `Read` takes a deep copy of the whole configuration with koanf's `Raw`, which holds koanf's
lock and keeps value types (an `int` stays an `int`, a `[]string` stays a `[]string`), so `Read`
doesn't race with changes made through koanf's own methods. Those changes can still be lost,
though: loading the Provider with `WithReplace` replaces the whole configuration with the snapshot
taken at the start of `Read`, so anything changed while that `Load` is in progress is discarded.
Don't change the koanf instance from other goroutines while it's loading the Provider.

The Provider sees the merged configuration, so every value loaded before it counts as a local key
alongside a `$secret`, not just the keys written next to it. That includes defaults: if you load
defaults first (e.g. from a struct, which gives zero values for unset fields) and they set a field
that a `$secret` object also provides, the default overrides the fetched value. To avoid this, leave
secret-backed fields out of your defaults, or resolve the source that contains the `$secret` with a
Parser instead, so the fetched fields are merged over the defaults like any other value from that
source.

`NewParser` and `NewProvider` keep the context they're given and pass it to resolvers on every later
`Unmarshal` or `Read`, so don't cancel it while the parser or provider is still in use.

**Resolve**: Resolves secrets in a plain `map[string]any`:

```go
resolved, err := koanfsecrets.Resolve(context.Background(), map[string]any{
	"password": "secret://env/DB_PASSWORD",
}, envResolver{})
```

References are also found inside typed slices, arrays and maps (e.g. `[]string` from a custom
`koanfenv.Parse` decoder), which keep their type. A resolved value that doesn't fit the container's
element type is an error. Structs and pointers aren't walked.

A `$secret` object always resolves to a `map[string]any`, so one inside a typed container needs an
element type of `map[string]any` or an interface (e.g. `[]map[string]any` or `[]any`). In a
`[]map[string]string`, for example, it's an error, because the merged object can't be stored back
in the container.

Containers whose elements can't hold a reference, because they (recursively) contain no strings,
interfaces, maps or slices, are copied without visiting each element. That covers values like
`[]byte`, `[]int`, `[4]float64` and `map[string]int`.

Values of named string types (e.g. `type secretString string`, or a `[]secretString`) are resolved
too, and keep their type. The resolved value must then be a string (of any string type), otherwise
it's an error naming the config path and both types.

Interface-keyed maps such as `map[any]any`, which some parsers produce, are walked too. If one has a
`$secret` key, it's converted to a `map[string]any` (again using `fmt.Sprint` for keys) and resolved
as an object secret. The `$secret` key itself must be a string, and two keys that convert to the
same string are an error rather than one silently replacing the other.

## License

MIT, see [LICENSE](LICENSE).
