package koanfsecrets_test

import (
	"context"
	"errors"
	"math"
	"testing"
	"time"

	"github.com/seeruk/koanfsecrets"
	"github.com/shoenig/test"
	"github.com/shoenig/test/must"
)

// markerLookalike is a non-string map key that fmt.Sprint renders like a plain string.
type markerLookalike string

// secretString is a named string type, like those a custom decoder might produce.
type secretString string

func TestResolve(t *testing.T) {
	t.Run("replaces whole-string references with native values and leaves embedded ones", func(t *testing.T) {
		resolver := &fakeResolver{
			name: "test",
			values: map[string]any{
				"bool":     true,
				"duration": 5 * time.Second,
				"int":      42,
				"object":   map[string]any{"user": "example"},
				"string":   "value",
			},
		}

		got, err := koanfsecrets.Resolve(context.Background(), map[string]any{
			"bool":     "secret://test/bool",
			"duration": "secret://test/duration",
			"embedded": "prefix secret://test/string",
			"int":      "secret://test/int",
			"list":     []any{"literal", "secret://test/bool"},
			"object":   "secret://test/object",
			"string":   "secret://test/string",
		}, resolver)

		must.NoError(t, err)
		test.Eq(t, map[string]any{
			"bool":     true,
			"duration": 5 * time.Second,
			"embedded": "prefix secret://test/string",
			"int":      42,
			"list":     []any{"literal", true},
			"object":   map[string]any{"user": "example"},
			"string":   "value",
		}, got)
	})

	t.Run("deep-merges object secrets, giving local fields precedence", func(t *testing.T) {
		tests := []struct {
			name    string
			locator string
		}{
			{name: "accepts a scheme-less locator", locator: "test/database"},
			{name: "accepts a full locator", locator: "secret://test/database"},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				resolver := &fakeResolver{
					name: "test",
					values: map[string]any{
						"database": map[string]any{
							"hosts": []any{"secret"},
							"pool":  map[string]any{"maxIdle": 5, "maxOpen": 10},
							"user":  "example",
						},
						"password": "local-secret",
					},
				}

				got, err := koanfsecrets.Resolve(context.Background(), map[string]any{
					"database": map[string]any{
						"$secret": tt.locator,
						"hosts":   []any{"local"},
						"pass":    "secret://test/password",
						"pool":    map[string]any{"maxOpen": 20},
					},
				}, resolver)

				must.NoError(t, err)
				test.Eq(t, map[string]any{
					"database": map[string]any{
						"hosts": []any{"local"},
						"pass":  "local-secret",
						"pool":  map[string]any{"maxIdle": 5, "maxOpen": 20},
						"user":  "example",
					},
				}, got)
			})
		}
	})

	t.Run("uses the resolver with the longest matching name", func(t *testing.T) {
		general := &fakeResolver{name: "aws", values: map[string]any{"secretsmanager/key": "wrong"}}
		specific := &fakeResolver{name: "aws/secretsmanager", values: map[string]any{"key": "value"}}

		got, err := koanfsecrets.Resolve(context.Background(), map[string]any{
			"value": "secret://aws/secretsmanager/key",
		}, general, specific)

		must.NoError(t, err)
		test.Eq(t, map[string]any{"value": "value"}, got)
		test.Eq(t, []string(nil), general.calls)
		test.Eq(t, []string{"key"}, specific.calls)
	})

	t.Run("rejects an exact resolver name even when a shorter resolver could take it as a reference", func(t *testing.T) {
		general := &fakeResolver{name: "aws", values: map[string]any{"secretsmanager": "from aws"}}
		specific := &fakeResolver{name: "aws/secretsmanager"}

		_, err := koanfsecrets.Resolve(context.Background(), map[string]any{
			"value": "secret://aws/secretsmanager",
		}, general, specific)

		must.ErrorContains(t, err, "missing its backend reference")
		test.Eq(t, []string(nil), general.calls)
		test.Eq(t, []string(nil), specific.calls)
	})

	t.Run("fetches each reference once per call", func(t *testing.T) {
		resolver := &fakeResolver{name: "test", values: map[string]any{"shared": "value"}}

		got, err := koanfsecrets.Resolve(context.Background(), map[string]any{
			"first":  "secret://test/shared",
			"list":   []any{"secret://test/shared"},
			"second": "secret://test/shared",
		}, resolver)

		must.NoError(t, err)
		test.Eq(t, map[string]any{"first": "value", "list": []any{"value"}, "second": "value"}, got)
		test.Eq(t, []string{"shared"}, resolver.calls)
	})

	t.Run("does not share fetched values between calls", func(t *testing.T) {
		resolver := &fakeResolver{name: "test", values: map[string]any{"shared": "value"}}
		input := map[string]any{"value": "secret://test/shared"}

		_, err := koanfsecrets.Resolve(context.Background(), input, resolver)
		must.NoError(t, err)
		_, err = koanfsecrets.Resolve(context.Background(), input, resolver)
		must.NoError(t, err)

		test.Eq(t, []string{"shared", "shared"}, resolver.calls)
	})

	t.Run("returns independent copies of a deduplicated secret and the input", func(t *testing.T) {
		secret := map[string]any{"nested": map[string]any{"value": "original"}}
		resolver := &fakeResolver{name: "test", values: map[string]any{"shared": secret}}
		input := map[string]any{
			"first":  "secret://test/shared",
			"local":  map[string]any{"items": []any{"original"}},
			"second": "secret://test/shared",
		}

		got, err := koanfsecrets.Resolve(context.Background(), input, resolver)
		must.NoError(t, err)
		got["first"].(map[string]any)["nested"].(map[string]any)["value"] = "changed"
		got["local"].(map[string]any)["items"].([]any)[0] = "changed"

		test.EqOp(t, "original", got["second"].(map[string]any)["nested"].(map[string]any)["value"])
		test.EqOp(t, "original", secret["nested"].(map[string]any)["value"])
		test.EqOp(t, "original", input["local"].(map[string]any)["items"].([]any)[0])
	})

	t.Run("does not look for references in fetched secret values", func(t *testing.T) {
		resolver := &fakeResolver{name: "test", values: map[string]any{
			"object": map[string]any{
				"$secret": "test/other",
				"nested":  map[string]any{"$secret": "test/other"},
				"ref":     "secret://test/other",
			},
			"string": "secret://test/other",
		}}

		got, err := koanfsecrets.Resolve(context.Background(), map[string]any{
			"object": map[string]any{"$secret": "test/object"},
			"string": "secret://test/string",
		}, resolver)

		must.NoError(t, err)
		test.Eq(t, map[string]any{
			"object": map[string]any{
				"$secret": "test/other",
				"nested":  map[string]any{"$secret": "test/other"},
				"ref":     "secret://test/other",
			},
			"string": "secret://test/other",
		}, got)
		test.Eq(t, []string{"object", "string"}, resolver.calls)
	})

	t.Run("returns independent copies of typed maps and slices", func(t *testing.T) {
		binary := []byte("original")
		list := []string{"original"}
		typed := map[string][]string{"items": {"original"}}
		resolver := &fakeResolver{name: "test", values: map[string]any{
			"binary": binary,
			"list":   list,
			"typed":  typed,
		}}
		input := map[string]any{
			"binary1": "secret://test/binary",
			"binary2": "secret://test/binary",
			"list1":   "secret://test/list",
			"list2":   "secret://test/list",
			"typed1":  "secret://test/typed",
			"typed2":  "secret://test/typed",
		}

		got, err := koanfsecrets.Resolve(context.Background(), input, resolver)
		must.NoError(t, err)
		got["binary1"].([]byte)[0] = 'X'
		got["list1"].([]string)[0] = "changed"
		got["typed1"].(map[string][]string)["items"][0] = "changed"

		test.Eq(t, []byte("original"), got["binary2"].([]byte))
		test.Eq(t, []byte("original"), binary)
		test.Eq(t, []string{"original"}, got["list2"].([]string))
		test.Eq(t, []string{"original"}, list)
		test.Eq(t, map[string][]string{"items": {"original"}}, got["typed2"].(map[string][]string))
		test.Eq(t, map[string][]string{"items": {"original"}}, typed)
	})

	t.Run("returns independent copies of secrets holding slices and arrays of plain data", func(t *testing.T) {
		ints := []int{1, 2}
		rows := [][]byte{[]byte("ab")}
		grid := [][2]int{{1, 2}}
		resolver := &fakeResolver{name: "test", values: map[string]any{
			"ints": ints,
			"rows": rows,
			"grid": grid,
			"pair": [2]int{1, 2},
		}}
		input := map[string]any{
			"ints1": "secret://test/ints",
			"ints2": "secret://test/ints",
			"rows1": "secret://test/rows",
			"rows2": "secret://test/rows",
			"grid1": "secret://test/grid",
			"grid2": "secret://test/grid",
			"pair":  "secret://test/pair",
		}

		got, err := koanfsecrets.Resolve(context.Background(), input, resolver)
		must.NoError(t, err)
		got["ints1"].([]int)[0] = 9
		got["rows1"].([][]byte)[0][0] = 'X'
		got["grid1"].([][2]int)[0][0] = 9

		test.Eq(t, []int{1, 2}, got["ints2"].([]int))
		test.Eq(t, []int{1, 2}, ints)
		test.Eq(t, [][]byte{[]byte("ab")}, got["rows2"].([][]byte))
		test.Eq(t, [][]byte{[]byte("ab")}, rows)
		test.Eq(t, [][2]int{{1, 2}}, got["grid2"].([][2]int))
		test.Eq(t, [][2]int{{1, 2}}, grid)
		test.Eq(t, [2]int{1, 2}, got["pair"].([2]int))
	})

	t.Run("returns independent copies of typed containers of plain data without resolving them", func(t *testing.T) {
		input := map[string]any{
			"bytes":     []byte("data"),
			"counts":    map[string]int{"secret://test/key": 1},
			"durations": []time.Duration{time.Second},
			"floats":    [2]float64{1.5, 2.5},
			"grid":      [][2]int{{1, 2}},
			"ints":      []int{1, 2},
		}
		resolver := &fakeResolver{name: "test"}

		got, err := koanfsecrets.Resolve(context.Background(), input, resolver)

		must.NoError(t, err)
		test.Eq(t, input, got)
		test.Eq(t, []string(nil), resolver.calls)

		got["ints"].([]int)[0] = 9
		got["bytes"].([]byte)[0] = 'X'
		got["counts"].(map[string]int)["secret://test/key"] = 9
		test.EqOp(t, 1, input["ints"].([]int)[0])
		test.EqOp(t, byte('d'), input["bytes"].([]byte)[0])
		test.EqOp(t, 1, input["counts"].(map[string]int)["secret://test/key"])
	})

	t.Run("resolves $secret objects in typed containers only when the element type can hold a map[string]any", func(t *testing.T) {
		resolver := &fakeResolver{name: "test", values: map[string]any{
			"object": map[string]any{"user": "admin"},
		}}

		got, err := koanfsecrets.Resolve(context.Background(), map[string]any{
			"anys": []any{map[string]string{"$secret": "test/object"}},
			"maps": map[string]map[string]any{"db": {"$secret": "test/object"}},
		}, resolver)
		must.NoError(t, err)
		test.Eq(t, []any{map[string]any{"user": "admin"}}, got["anys"].([]any))
		test.Eq(t, map[string]map[string]any{"db": {"user": "admin"}}, got["maps"].(map[string]map[string]any))

		tests := []struct {
			name     string
			input    any
			contains string
		}{
			{
				name:     "slice of concrete maps",
				input:    []map[string]string{{"$secret": "test/object"}},
				contains: `config path "objects[0]" resolved to map[string]interface {}, which cannot be stored in map[string]string`,
			},
			{
				name:     "map of concrete maps",
				input:    map[string]map[string]string{"db": {"$secret": "test/object"}},
				contains: `config path "objects.db" resolved to map[string]interface {}, which cannot be stored in map[string]string`,
			},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				_, err := koanfsecrets.Resolve(context.Background(), map[string]any{"objects": tt.input}, resolver)

				must.ErrorContains(t, err, tt.contains)
			})
		}
	})

	t.Run("resolves references in typed containers without changing the input", func(t *testing.T) {
		resolver := &fakeResolver{name: "test", values: map[string]any{
			"password": "hunter2",
			"object":   map[string]any{"user": "admin"},
		}}
		input := map[string]any{
			"strings": []string{"plain", "secret://test/password"},
			"array":   [2]string{"secret://test/password", "plain"},
			"objects": []map[string]any{{"$secret": "test/object", "port": 5432}},
			"typed":   map[string]string{"password": "secret://test/password"},
			"secret":  map[string]string{"$secret": "test/object", "host": "db"},
			"ints":    map[int]string{1: "secret://test/password"},
		}

		got, err := koanfsecrets.Resolve(context.Background(), input, resolver)

		must.NoError(t, err)
		test.Eq(t, []string{"plain", "hunter2"}, got["strings"].([]string))
		test.Eq(t, [2]string{"hunter2", "plain"}, got["array"].([2]string))
		test.Eq(t, []map[string]any{{"user": "admin", "port": 5432}}, got["objects"].([]map[string]any))
		test.Eq(t, map[string]string{"password": "hunter2"}, got["typed"].(map[string]string))
		test.Eq(t, map[string]any{"user": "admin", "host": "db"}, got["secret"].(map[string]any))
		test.Eq(t, map[int]string{1: "hunter2"}, got["ints"].(map[int]string))
		test.Eq(t, []string{"plain", "secret://test/password"}, input["strings"].([]string))
	})

	t.Run("resolves references in named string types, keeping the named type", func(t *testing.T) {
		resolver := &fakeResolver{name: "test", values: map[string]any{
			"password": "hunter2",
			"named":    secretString("named-hunter2"),
		}}

		got, err := koanfsecrets.Resolve(context.Background(), map[string]any{
			"password": secretString("secret://test/password"),
			"plain":    secretString("plain"),
			"list":     []secretString{"plain", "secret://test/password"},
			"strings":  []string{"secret://test/named"},
		}, resolver)

		must.NoError(t, err)
		test.EqOp(t, secretString("hunter2"), got["password"].(secretString))
		test.EqOp(t, secretString("plain"), got["plain"].(secretString))
		test.Eq(t, []secretString{"plain", "hunter2"}, got["list"].([]secretString))
		test.Eq(t, []string{"named-hunter2"}, got["strings"].([]string))
	})

	t.Run("rejects non-string values resolved for named string types", func(t *testing.T) {
		tests := []struct {
			name     string
			input    map[string]any
			contains string
		}{
			{
				name:     "value",
				input:    map[string]any{"password": secretString("secret://test/number")},
				contains: `config path "password" resolved to int, which cannot be stored in koanfsecrets_test.secretString`,
			},
			{
				name:     "slice element",
				input:    map[string]any{"list": []secretString{"secret://test/number"}},
				contains: `config path "list[0]" resolved to int, which cannot be stored in koanfsecrets_test.secretString`,
			},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				resolver := &fakeResolver{name: "test", values: map[string]any{"number": 1234}}

				_, err := koanfsecrets.Resolve(context.Background(), tt.input, resolver)

				must.ErrorContains(t, err, tt.contains)
				test.StrNotContains(t, err.Error(), "1234")
			})
		}
	})

	t.Run("resolves secret objects in interface-keyed maps", func(t *testing.T) {
		resolver := &fakeResolver{name: "test", values: map[string]any{
			"database": map[string]any{"host": "db", "port": 5432},
		}}

		got, err := koanfsecrets.Resolve(context.Background(), map[string]any{
			"servers": []any{map[any]any{"$secret": "test/database", "port": 5433}},
		}, resolver)

		must.NoError(t, err)
		test.Eq(t, []any{map[string]any{"host": "db", "port": 5433}}, got["servers"].([]any))
	})

	t.Run("deep-merges interface-keyed local fields into object secrets", func(t *testing.T) {
		resolver := &fakeResolver{name: "test", values: map[string]any{
			"database": map[string]any{"pool": map[any]any{"maxIdle": 5, "maxOpen": 10}},
		}}

		got, err := koanfsecrets.Resolve(context.Background(), map[string]any{
			"database": map[any]any{
				"$secret": "test/database",
				"pool":    map[any]any{"maxOpen": 20},
			},
		}, resolver)

		must.NoError(t, err)
		test.Eq(t, map[string]any{
			"pool": map[string]any{"maxIdle": 5, "maxOpen": 20},
		}, got["database"].(map[string]any))
	})

	t.Run("keeps the type of interface-keyed maps without a $secret key", func(t *testing.T) {
		resolver := &fakeResolver{name: "test", values: map[string]any{"password": "hunter2"}}

		got, err := koanfsecrets.Resolve(context.Background(), map[string]any{
			"values": map[any]any{1: "secret://test/password", "name": "plain"},
		}, resolver)

		must.NoError(t, err)
		test.Eq(t, map[any]any{1: "hunter2", "name": "plain"}, got["values"].(map[any]any))
	})

	t.Run("resolves values under NaN keys in interface-keyed maps", func(t *testing.T) {
		resolver := &fakeResolver{name: "test", values: map[string]any{"password": "hunter2"}}

		got, err := koanfsecrets.Resolve(context.Background(), map[string]any{
			"values": map[any]any{math.NaN(): "secret://test/password", "name": "plain"},
		}, resolver)

		must.NoError(t, err)
		values := got["values"].(map[any]any)
		var nanKeyedValues []any
		for key, value := range values {
			if number, isFloat := key.(float64); isFloat && math.IsNaN(number) {
				nanKeyedValues = append(nanKeyedValues, value)
			}
		}
		test.MapLen(t, 2, values)
		test.EqOp(t, any("plain"), values["name"])
		test.Eq(t, []any{"hunter2"}, nanKeyedValues)
	})

	t.Run("accepts object secrets with string or interface keys", func(t *testing.T) {
		type fieldName string
		tests := []struct {
			name   string
			object any
		}{
			{name: "map[string]string", object: map[string]string{"host": "db", "user": "app"}},
			{name: "named string keys", object: map[fieldName]any{"host": "db", "user": "app"}},
			{name: "map[any]any", object: map[any]any{"host": "db", "user": "app"}},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				resolver := &fakeResolver{name: "test", values: map[string]any{"database": tt.object}}

				got, err := koanfsecrets.Resolve(context.Background(), map[string]any{
					"database": map[string]any{"$secret": "test/database", "user": "local"},
				}, resolver)

				must.NoError(t, err)
				test.Eq(t, map[string]any{"host": "db", "user": "local"}, got["database"].(map[string]any))
			})
		}
	})

	t.Run("rejects resolved values that do not fit a typed container", func(t *testing.T) {
		resolver := &fakeResolver{name: "test", values: map[string]any{
			"object": map[string]any{"user": "admin"},
		}}

		_, err := koanfsecrets.Resolve(context.Background(), map[string]any{
			"items": []string{"secret://test/object"},
		}, resolver)

		must.ErrorContains(t, err, `config path "items[0]" resolved to map[string]interface {}, which cannot be stored in string`)
	})

	t.Run("merges local fields into nil secret objects", func(t *testing.T) {
		resolver := &fakeResolver{name: "test", values: map[string]any{
			"empty":  map[string]any(nil),
			"nested": map[string]any{"pool": map[string]any(nil)},
		}}

		got, err := koanfsecrets.Resolve(context.Background(), map[string]any{
			"first":  map[string]any{"$secret": "test/empty", "host": "db"},
			"second": map[string]any{"$secret": "test/nested", "pool": map[string]any{"size": 5}},
		}, resolver)

		must.NoError(t, err)
		test.Eq(t, map[string]any{"host": "db"}, got["first"].(map[string]any))
		test.Eq(t, map[string]any{"pool": map[string]any{"size": 5}}, got["second"].(map[string]any))
	})

	t.Run("stores nil only in nilable typed container elements", func(t *testing.T) {
		resolver := &fakeResolver{name: "test", values: map[string]any{"missing": nil}}

		got, err := koanfsecrets.Resolve(context.Background(), map[string]any{
			"array": [1]any{"secret://test/missing"},
			"map":   map[int]any{1: "secret://test/missing"},
			"refs":  []any{"secret://test/missing"},
		}, resolver)
		must.NoError(t, err)
		test.Eq(t, [1]any{nil}, got["array"].([1]any))
		test.Eq(t, map[int]any{1: nil}, got["map"].(map[int]any))
		test.Eq(t, []any{nil}, got["refs"].([]any))

		for name, input := range map[string]any{
			"slice": []string{"secret://test/missing"},
			"array": [1]string{"secret://test/missing"},
			"map":   map[string]string{"password": "secret://test/missing"},
		} {
			_, err := koanfsecrets.Resolve(context.Background(), map[string]any{name: input}, resolver)
			must.ErrorContains(t, err, "resolved to nil, which cannot be stored in string")
		}
	})

	t.Run("runs lookups in sorted key order", func(t *testing.T) {
		resolver := &fakeResolver{name: "test", values: map[string]any{"a": "a", "z": "z"}}

		_, err := koanfsecrets.Resolve(context.Background(), map[string]any{
			"z": "secret://test/z",
			"a": "secret://test/a",
		}, resolver)

		must.NoError(t, err)
		test.Eq(t, []string{"a", "z"}, resolver.calls)
	})

	t.Run("handles context", func(t *testing.T) {
		t.Run("passes the context to the resolver", func(t *testing.T) {
			type contextKey string
			ctx := context.WithValue(context.Background(), contextKey("key"), "value")
			resolver := &fakeResolver{
				name: "test",
				resolve: func(ctx context.Context, _ string) (any, error) {
					return ctx.Value(contextKey("key")), nil
				},
			}

			got, err := koanfsecrets.Resolve(ctx, map[string]any{"value": "secret://test/key"}, resolver)

			must.NoError(t, err)
			test.Eq(t, map[string]any{"value": "value"}, got)
		})

		t.Run("makes no lookups when the context is already canceled", func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			resolver := &fakeResolver{name: "test"}

			_, err := koanfsecrets.Resolve(ctx, map[string]any{"value": "secret://test/key"}, resolver)

			must.Error(t, err)
			test.True(t, errors.Is(err, context.Canceled))
			test.Eq(t, []string(nil), resolver.calls)
		})

		t.Run("makes no further lookups once the context is canceled mid-walk", func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			resolver := &fakeResolver{
				name: "test",
				resolve: func(context.Context, string) (any, error) {
					cancel()
					return "value", nil
				},
			}

			_, err := koanfsecrets.Resolve(ctx, map[string]any{
				"first":  "secret://test/first",
				"nested": map[string]any{"second": "secret://test/second"},
				"third":  "secret://test/third",
			}, resolver)

			must.ErrorContains(t, err, `resolution canceled at config path "nested"`)
			test.True(t, errors.Is(err, context.Canceled))
			test.Eq(t, []string{"first"}, resolver.calls)
		})
	})

	t.Run("rejects invalid resolver registrations", func(t *testing.T) {
		tests := []struct {
			name      string
			resolvers []koanfsecrets.Resolver
		}{
			{name: "nil", resolvers: []koanfsecrets.Resolver{nil}},
			{name: "typed nil", resolvers: []koanfsecrets.Resolver{(*fakeResolver)(nil)}},
			{name: "empty name", resolvers: []koanfsecrets.Resolver{&fakeResolver{}}},
			{name: "leading slash", resolvers: []koanfsecrets.Resolver{&fakeResolver{name: "/test"}}},
			{name: "trailing slash", resolvers: []koanfsecrets.Resolver{&fakeResolver{name: "test/"}}},
			{name: "empty segment", resolvers: []koanfsecrets.Resolver{&fakeResolver{name: "test//store"}}},
			{name: "reserved character", resolvers: []koanfsecrets.Resolver{&fakeResolver{name: "test store"}}},
			{name: "duplicate", resolvers: []koanfsecrets.Resolver{&fakeResolver{name: "test"}, &fakeResolver{name: "test"}}},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				_, err := koanfsecrets.Resolve(context.Background(), nil, tt.resolvers...)

				must.Error(t, err)
			})
		}
	})

	t.Run("explains the naming rule when rejecting a resolver name", func(t *testing.T) {
		_, err := koanfsecrets.Resolve(context.Background(), nil, &fakeResolver{name: "test store"})

		test.EqError(t, err, `koanfsecrets: resolver name "test store" is invalid: it must be one or `+
			`more non-empty segments separated by "/", using only A-Z a-z 0-9 - . _ ~`)
	})

	t.Run("errors", func(t *testing.T) {
		t.Run("rejects invalid secret references", func(t *testing.T) {
			tests := []struct {
				name     string
				input    map[string]any
				resolver koanfsecrets.Resolver
				contains string
			}{
				{
					name:     "unknown resolver",
					input:    map[string]any{"value": "secret://unknown/key"},
					resolver: &fakeResolver{name: "test"},
					contains: "no matching resolver",
				},
				{
					name:     "missing reference",
					input:    map[string]any{"value": "secret://test"},
					resolver: &fakeResolver{name: "test"},
					contains: "missing its backend reference",
				},
				{
					name:     "non-string object locator",
					input:    map[string]any{"value": map[string]any{"$secret": 42}},
					resolver: &fakeResolver{name: "test"},
					contains: "non-string locator",
				},
				{
					name:     "non-string object locator in a typed map of plain data",
					input:    map[string]any{"value": map[string]int{"$secret": 42}},
					resolver: &fakeResolver{name: "test"},
					contains: "non-string locator",
				},
				{
					name:     "non-object result",
					input:    map[string]any{"value": map[string]any{"$secret": "test/scalar"}},
					resolver: &fakeResolver{name: "test", values: map[string]any{"scalar": "value"}},
					contains: "want a map with string keys",
				},
				{
					name:     "object result with non-string keys",
					input:    map[string]any{"value": map[string]any{"$secret": "test/object"}},
					resolver: &fakeResolver{name: "test", values: map[string]any{"object": map[int]string{1: "a"}}},
					contains: "want a map with string keys",
				},
				{
					name:     "object result with keys that convert to the same string",
					input:    map[string]any{"value": map[string]any{"$secret": "test/object"}},
					resolver: &fakeResolver{name: "test", values: map[string]any{"object": map[any]any{1: "a", "1": "b"}}},
					contains: "resolved to a map with keys that convert to the same string",
				},
				{
					name:     "local secret object with keys that convert to the same string",
					input:    map[string]any{"value": map[any]any{"$secret": "test/object", 1: "a", "1": "b"}},
					resolver: &fakeResolver{name: "test", values: map[string]any{"object": map[string]any{}}},
					contains: "has keys that convert to the same string",
				},
				{
					name:     "non-string key that prints as $secret",
					input:    map[string]any{"value": map[any]any{markerLookalike("$secret"): "test/object"}},
					resolver: &fakeResolver{name: "test", values: map[string]any{"object": map[string]any{}}},
					contains: "has a $secret key of type koanfsecrets_test.markerLookalike, which must be a string",
				},
			}

			for _, tt := range tests {
				t.Run(tt.name, func(t *testing.T) {
					_, err := koanfsecrets.Resolve(context.Background(), tt.input, tt.resolver)

					must.Error(t, err)
					test.StrContains(t, err.Error(), tt.contains)
				})
			}
		})

		t.Run("keeps backend error details out of the message", func(t *testing.T) {
			const secret = "not-for-logs"
			resolver := &fakeResolver{name: "test", err: errors.New(secret)}

			_, err := koanfsecrets.Resolve(context.Background(), map[string]any{
				"password": "secret://test/private/reference",
			}, resolver)

			must.ErrorContains(t, err, `cannot resolve config path "password" with resolver "test"`)
			test.StrNotContains(t, err.Error(), secret)
			test.StrNotContains(t, err.Error(), "private/reference")
		})

		t.Run("returns a ResolveError naming the config path and resolver", func(t *testing.T) {
			resolver := &fakeResolver{name: "test", err: errors.New("backend failure")}

			_, err := koanfsecrets.Resolve(context.Background(), map[string]any{
				"database": map[string]any{"password": "secret://test/password"},
			}, resolver)

			var resolveErr *koanfsecrets.ResolveError
			must.True(t, errors.As(err, &resolveErr))
			test.EqOp(t, "database.password", resolveErr.Path)
			test.EqOp(t, "test", resolveErr.Resolver)
		})

		t.Run("reports the object's path in a ResolveError when a $secret lookup fails", func(t *testing.T) {
			tests := []struct {
				name     string
				input    map[string]any
				wantPath string
			}{
				{name: "top-level object", input: map[string]any{"$secret": "test/root"}, wantPath: "<root>"},
				{
					name:     "nested object",
					input:    map[string]any{"database": map[string]any{"$secret": "test/database"}},
					wantPath: "database",
				},
			}

			for _, tt := range tests {
				t.Run(tt.name, func(t *testing.T) {
					cause := errors.New("backend failure")

					_, err := koanfsecrets.Resolve(context.Background(), tt.input, &fakeResolver{name: "test", err: cause})

					resolveErr, ok := errors.AsType[*koanfsecrets.ResolveError](err)
					must.True(t, ok)
					test.EqOp(t, tt.wantPath, resolveErr.Path)
					test.EqOp(t, "test", resolveErr.Resolver)
					test.ErrorIs(t, err, cause)
				})
			}
		})

		t.Run("exposes the backend error through Unwrap", func(t *testing.T) {
			cause := errors.New("backend failure")
			resolver := &fakeResolver{name: "test", err: cause}

			_, err := koanfsecrets.Resolve(context.Background(), map[string]any{
				"password": "secret://test/password",
			}, resolver)

			test.True(t, errors.Is(err, cause))
		})

		t.Run("tells structured error loggers not to log the backend error", func(t *testing.T) {
			resolver := &fakeResolver{name: "test", err: errors.New("backend failure")}

			_, err := koanfsecrets.Resolve(context.Background(), map[string]any{
				"password": "secret://test/password",
			}, resolver)

			var opaque interface{ LogOpaque() bool }
			must.True(t, errors.As(err, &opaque))
			test.True(t, opaque.LogOpaque())
		})
	})
}
