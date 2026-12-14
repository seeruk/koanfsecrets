package koanfsecrets

import (
	"context"
	"errors"
	"maps"

	"github.com/knadh/koanf/v2"
)

var _ koanf.Provider = (*Provider)(nil)

// Provider resolves secrets from the current state of a Koanf instance.
type Provider struct {
	ctx      context.Context
	config   *koanf.Koanf
	registry *registry
}

// NewProvider returns a provider that resolves the current Koanf configuration. Each Read takes a
// deep copy of the whole configuration under Koanf's lock (via Koanf.Raw, which keeps value types),
// so Read doesn't race with changes made concurrently through Koanf's own methods. Loading the
// provider with WithReplace does lose them, though: it replaces the whole configuration with the
// snapshot taken at the start of Read, so any change made while that Load is in progress is
// discarded. ctx is kept and passed to resolvers on every later call to Read, so don't cancel it
// while the provider is in use.
func NewProvider(ctx context.Context, config *koanf.Koanf, resolvers ...Resolver) (*Provider, error) {
	if ctx == nil {
		return nil, errors.New("koanfsecrets: context is nil")
	}
	if config == nil {
		return nil, errors.New("koanfsecrets: config is nil")
	}

	registry, err := newRegistry(resolvers)
	if err != nil {
		return nil, err
	}

	return &Provider{
		ctx:      ctx,
		config:   config,
		registry: registry,
	}, nil
}

// Read snapshots the current configuration and resolves its secret references.
func (p *Provider) Read() (map[string]any, error) {
	return p.registry.resolve(p.ctx, p.config.Raw())
}

// ReadBytes is not supported by the secrets provider.
func (p *Provider) ReadBytes() ([]byte, error) {
	return nil, errors.New("koanfsecrets: byte reads are not supported")
}

// WithReplace returns a Koanf option that replaces, rather than merges, configuration. It must be
// used when loading Provider output back into its source configuration.
func WithReplace() koanf.Option {
	return koanf.WithMergeFunc(func(source map[string]any, destination map[string]any) error {
		// A normal merge cannot remove $secret keys from the configuration that the Provider read.
		// Replacing the copied destination removes the markers without exposing a partially updated
		// Koanf instance.
		clear(destination)
		maps.Copy(destination, source)
		return nil
	})
}
