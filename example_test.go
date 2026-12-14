package koanfsecrets_test

import (
	"context"
	"errors"
	"fmt"

	"github.com/knadh/koanf/parsers/json"
	"github.com/knadh/koanf/providers/rawbytes"
	"github.com/knadh/koanf/v2"
	"github.com/seeruk/koanfsecrets"
)

func ExampleResolve_overlappingNames() {
	// When resolver names overlap, the longest matching name wins.
	general := mapResolver{name: "aws", secrets: map[string]any{
		"secretsmanager/key": "from aws",
	}}
	specific := mapResolver{name: "aws/secretsmanager", secrets: map[string]any{
		"key": "from aws/secretsmanager",
	}}

	resolved, err := koanfsecrets.Resolve(context.Background(), map[string]any{
		"value": "secret://aws/secretsmanager/key",
	}, general, specific)
	if err != nil {
		panic(err)
	}

	fmt.Println(resolved["value"])

	// Output:
	// from aws/secretsmanager
}

func ExampleResolveError() {
	resolver := mapResolver{name: "vault", secrets: map[string]any{}}

	_, err := koanfsecrets.Resolve(context.Background(), map[string]any{
		"database": map[string]any{"password": "secret://vault/apps/example/db-password"},
	}, resolver)

	if resolveErr, ok := errors.AsType[*koanfsecrets.ResolveError](err); ok {
		fmt.Println(resolveErr.Path, resolveErr.Resolver)
	}
	// The resolver's own error is left out of the message, in case it contains secret material.
	fmt.Println(err)

	// Output:
	// database.password vault
	// koanfsecrets: cannot resolve config path "database.password" with resolver "vault"
}

func ExampleNewParser() {
	resolver := mapResolver{name: "vault", secrets: map[string]any{
		"apps/example/db-password": "s3cr3t",
	}}
	parser, err := koanfsecrets.NewParser(context.Background(), json.Parser(), resolver)
	if err != nil {
		panic(err)
	}

	data := []byte(`{"database": {"password": "secret://vault/apps/example/db-password"}}`)
	config := koanf.New(".")
	if err := config.Load(rawbytes.Provider(data), parser); err != nil {
		panic(err)
	}

	fmt.Println(config.String("database.password"))

	// Output:
	// s3cr3t
}

func ExampleNewProvider() {
	data := []byte(`{"database": {"$secret": "vault/apps/example/database", "port": 5433}}`)
	config := koanf.New(".")
	if err := config.Load(rawbytes.Provider(data), json.Parser()); err != nil {
		panic(err)
	}

	resolver := mapResolver{name: "vault", secrets: map[string]any{
		"apps/example/database": map[string]any{"host": "db.internal", "port": 5432},
	}}
	provider, err := koanfsecrets.NewProvider(context.Background(), config, resolver)
	if err != nil {
		panic(err)
	}
	if err := config.Load(provider, nil, koanfsecrets.WithReplace()); err != nil {
		panic(err)
	}

	fmt.Println(config.String("database.host"), config.Int("database.port"))
	fmt.Println(config.Exists("database.$secret"))

	// Output:
	// db.internal 5433
	// false
}
