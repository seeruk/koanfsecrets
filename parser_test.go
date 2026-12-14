package koanfsecrets_test

import (
	"context"
	"errors"
	"testing"

	"github.com/seeruk/koanfsecrets"
	"github.com/shoenig/test"
	"github.com/shoenig/test/must"
)

func TestParser(t *testing.T) {
	t.Run("passes data to the wrapped parser and resolves its output", func(t *testing.T) {
		wrapped := &fakeParser{
			values: map[string]any{"password": "secret://test/password"},
		}
		parser, err := koanfsecrets.NewParser(
			context.Background(),
			wrapped,
			&fakeResolver{name: "test", values: map[string]any{"password": "value"}},
		)
		must.NoError(t, err)

		got, err := parser.Unmarshal([]byte("input"))
		must.NoError(t, err)
		test.Eq(t, map[string]any{"password": "value"}, got)
		test.Eq(t, []byte("input"), wrapped.unmarshaled)
	})

	t.Run("returns the wrapped parser's error unchanged", func(t *testing.T) {
		cause := errors.New("invalid syntax")
		resolver := &fakeResolver{name: "test"}
		parser, err := koanfsecrets.NewParser(context.Background(), &fakeParser{err: cause}, resolver)
		must.NoError(t, err)

		got, err := parser.Unmarshal([]byte("input"))

		test.ErrorIs(t, err, cause)
		test.Nil(t, got)
		test.Eq(t, []string(nil), resolver.calls)
	})

	t.Run("returns resolution errors", func(t *testing.T) {
		cause := errors.New("backend failure")
		parser, err := koanfsecrets.NewParser(
			context.Background(),
			&fakeParser{values: map[string]any{"password": "secret://test/password"}},
			&fakeResolver{name: "test", err: cause},
		)
		must.NoError(t, err)

		got, err := parser.Unmarshal([]byte("input"))

		test.ErrorIs(t, err, cause)
		test.ErrorContains(t, err, `cannot resolve config path "password"`)
		test.Nil(t, got)
	})

	t.Run("delegates marshaling", func(t *testing.T) {
		wrapped := &fakeParser{marshaled: []byte("marshaled")}
		parser, err := koanfsecrets.NewParser(context.Background(), wrapped)
		must.NoError(t, err)

		data, err := parser.Marshal(map[string]any{"value": true})
		must.NoError(t, err)
		test.Eq(t, []byte("marshaled"), data)
		test.Eq(t, map[string]any{"value": true}, wrapped.marshalInput)
	})

	t.Run("rejects invalid constructor arguments", func(t *testing.T) {
		t.Run("nil context", func(t *testing.T) {
			var nilContext context.Context

			parser, err := koanfsecrets.NewParser(nilContext, &fakeParser{})

			must.Error(t, err)
			test.Nil(t, parser)
		})

		t.Run("nil parser", func(t *testing.T) {
			parser, err := koanfsecrets.NewParser(context.Background(), nil)

			must.Error(t, err)
			test.Nil(t, parser)
		})

		t.Run("typed nil parser", func(t *testing.T) {
			parser, err := koanfsecrets.NewParser(context.Background(), (*fakeParser)(nil))

			must.Error(t, err)
			test.Nil(t, parser)
		})
	})
}
