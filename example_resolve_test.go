package koanfsecrets_test

import (
	"context"
	"fmt"

	"github.com/seeruk/koanfsecrets"
)

// mapResolver serves secrets from a map, which is handy in tests. A real resolver would fetch them
// from a secret store such as Vault or AWS Secrets Manager.
type mapResolver struct {
	name    string
	secrets map[string]any
}

func (r mapResolver) Name() string {
	return r.name
}

func (r mapResolver) Resolve(_ context.Context, reference string) (any, error) {
	secret, ok := r.secrets[reference]
	if !ok {
		return nil, fmt.Errorf("secret %q not found", reference)
	}
	return secret, nil
}

func ExampleResolve() {
	resolver := mapResolver{name: "vault", secrets: map[string]any{
		"apps/example/database": map[string]any{
			"host":     "db.internal",
			"password": "s3cr3t",
			"port":     5432,
		},
	}}

	// Object secrets are merged into the object containing $secret. Local keys take precedence,
	// so port here overrides the port stored in the secret.
	resolved, err := koanfsecrets.Resolve(context.Background(), map[string]any{
		"database": map[string]any{
			"$secret": "vault/apps/example/database",
			"port":    5433,
		},
	}, resolver)
	if err != nil {
		panic(err)
	}

	fmt.Println(resolved["database"])

	// Output:
	// map[host:db.internal password:s3cr3t port:5433]
}
