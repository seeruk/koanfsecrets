package koanfsecrets_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/knadh/koanf/providers/rawbytes"
	"github.com/knadh/koanf/v2"
	"github.com/seeruk/koanfsecrets"
	"github.com/shoenig/test"
	"github.com/shoenig/test/must"
)

func TestProvider(t *testing.T) {
	t.Run("replaces the configuration with its resolved form, keeping value types and dotted keys", func(t *testing.T) {
		config := koanf.New(".")
		must.NoError(t, config.Load(&mapProvider{values: map[string]any{
			"database":    map[string]any{"$secret": "test/database", "pool": map[string]any{"maxOpen": 20}},
			"hosts":       []string{"db1", "secret://test/host"},
			"literal.key": "literal",
			"port":        8080,
			"timeout":     5 * time.Second,
		}}, nil))

		provider, err := koanfsecrets.NewProvider(
			context.Background(),
			config,
			&fakeResolver{name: "test", values: map[string]any{
				"database": map[string]any{"pool": map[string]any{"maxIdle": 5}},
				"host":     "db2",
			}},
		)
		must.NoError(t, err)
		must.NoError(t, config.Load(provider, nil, koanfsecrets.WithReplace()))

		test.Eq(t, map[string]any{"pool": map[string]any{"maxIdle": 5, "maxOpen": 20}}, config.Get("database").(map[string]any))
		test.Eq(t, []string{"db1", "db2"}, config.Get("hosts").([]string))
		test.EqOp(t, 8080, config.Get("port").(int))
		test.EqOp(t, 5*time.Second, config.Get("timeout").(time.Duration))
		test.EqOp(t, "literal", config.Get("literal.key").(string))
		test.Nil(t, config.Get("database.$secret"))
	})

	t.Run("looks secrets up again on every read", func(t *testing.T) {
		config := koanf.New(".")
		must.NoError(t, config.Set("value", "secret://test/value"))
		resolver := &fakeResolver{name: "test", values: map[string]any{"value": "resolved"}}
		provider, err := koanfsecrets.NewProvider(context.Background(), config, resolver)
		must.NoError(t, err)

		first, err := provider.Read()
		must.NoError(t, err)
		second, err := provider.Read()
		must.NoError(t, err)

		test.Eq(t, map[string]any{"value": "resolved"}, first)
		test.Eq(t, map[string]any{"value": "resolved"}, second)
		test.Eq(t, []string{"value", "value"}, resolver.calls)
	})

	t.Run("returns resolution errors", func(t *testing.T) {
		cause := errors.New("backend failure")
		config := koanf.New(".")
		must.NoError(t, config.Set("password", "secret://test/password"))
		provider, err := koanfsecrets.NewProvider(context.Background(), config, &fakeResolver{name: "test", err: cause})
		must.NoError(t, err)

		got, err := provider.Read()

		test.ErrorIs(t, err, cause)
		test.ErrorContains(t, err, `cannot resolve config path "password"`)
		test.Nil(t, got)
	})

	t.Run("leaves the configuration unchanged when loading fails", func(t *testing.T) {
		config := koanf.New(".")
		must.NoError(t, config.Load(&mapProvider{values: map[string]any{
			"database": map[string]any{"$secret": "test/database", "port": 5432},
			"password": "secret://test/password",
		}}, nil))
		before := config.All()
		resolver := &fakeResolver{name: "test", resolve: func(_ context.Context, reference string) (any, error) {
			if reference == "password" {
				return nil, errors.New("backend failure")
			}
			return map[string]any{"user": "app"}, nil
		}}
		provider, err := koanfsecrets.NewProvider(context.Background(), config, resolver)
		must.NoError(t, err)

		err = config.Load(provider, nil, koanfsecrets.WithReplace())

		must.Error(t, err)
		test.Eq(t, []string{"database", "password"}, resolver.calls)
		test.Eq(t, before, config.All())
	})

	t.Run("resolves fetched values that look like references again after a Parser load", func(t *testing.T) {
		resolver := &fakeResolver{name: "test", values: map[string]any{
			"database":     map[string]any{"$secret": "test/other-object"},
			"other-object": map[string]any{"user": "resolved again"},
			"other-string": "resolved again",
			"password":     "secret://test/other-string",
		}}
		parser, err := koanfsecrets.NewParser(context.Background(), &fakeParser{values: map[string]any{
			"database": map[string]any{"$secret": "test/database"},
			"password": "secret://test/password",
		}}, resolver)
		must.NoError(t, err)
		config := koanf.New(".")
		must.NoError(t, config.Load(rawbytes.Provider([]byte("input")), parser))
		provider, err := koanfsecrets.NewProvider(context.Background(), config, resolver)
		must.NoError(t, err)

		must.NoError(t, config.Load(provider, nil, koanfsecrets.WithReplace()))

		test.Eq(t, map[string]any{
			"database": map[string]any{"user": "resolved again"},
			"password": "resolved again",
		}, config.Raw())
		test.Eq(t, []string{"database", "password", "other-object", "other-string"}, resolver.calls)
	})

	t.Run("rejects byte reads", func(t *testing.T) {
		provider, err := koanfsecrets.NewProvider(context.Background(), koanf.New("."))
		must.NoError(t, err)

		got, err := provider.ReadBytes()

		must.Error(t, err)
		test.Nil(t, got)
	})

	t.Run("rejects invalid constructor arguments", func(t *testing.T) {
		t.Run("nil context", func(t *testing.T) {
			var nilContext context.Context

			provider, err := koanfsecrets.NewProvider(nilContext, koanf.New("."))

			must.Error(t, err)
			test.Nil(t, provider)
		})

		t.Run("nil config", func(t *testing.T) {
			provider, err := koanfsecrets.NewProvider(context.Background(), nil)

			must.Error(t, err)
			test.Nil(t, provider)
		})
	})
}
