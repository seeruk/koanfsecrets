package koanfsecrets_test

import (
	"context"
	"fmt"
	"os"

	"github.com/seeruk/koanfsecrets"
)

// envResolver reads secrets from environment variables, so "secret://env/DB_PASSWORD" resolves to
// the value of DB_PASSWORD.
type envResolver struct{}

func (envResolver) Name() string {
	return "env"
}

func (envResolver) Resolve(_ context.Context, reference string) (any, error) {
	value, ok := os.LookupEnv(reference)
	if !ok {
		return nil, fmt.Errorf("environment variable %q is not set", reference)
	}
	return value, nil
}

func ExampleResolver() {
	if err := os.Setenv("KOANFSECRETS_EXAMPLE_PASSWORD", "s3cr3t"); err != nil {
		panic(err)
	}
	defer func() { _ = os.Unsetenv("KOANFSECRETS_EXAMPLE_PASSWORD") }()

	resolved, err := koanfsecrets.Resolve(context.Background(), map[string]any{
		"database": map[string]any{
			"user":     "app",
			"password": "secret://env/KOANFSECRETS_EXAMPLE_PASSWORD",
		},
	}, envResolver{})
	if err != nil {
		panic(err)
	}

	fmt.Println(resolved["database"])

	// Output:
	// map[password:s3cr3t user:app]
}
