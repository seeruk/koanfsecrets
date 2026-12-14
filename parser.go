package koanfsecrets

import (
	"context"
	"errors"

	"github.com/knadh/koanf/v2"
)

var _ koanf.Parser = (*Parser)(nil)

// Parser resolves secrets after another Koanf parser unmarshals configuration.
type Parser struct {
	ctx      context.Context
	parser   koanf.Parser
	registry *registry
}

// NewParser returns a parser that resolves secrets from parser output. ctx is kept and passed to
// resolvers on every later call to Unmarshal, so don't cancel it while the parser is in use.
func NewParser(ctx context.Context, parser koanf.Parser, resolvers ...Resolver) (*Parser, error) {
	if ctx == nil {
		return nil, errors.New("koanfsecrets: context is nil")
	}
	if isNil(parser) {
		return nil, errors.New("koanfsecrets: parser is nil")
	}

	registry, err := newRegistry(resolvers)
	if err != nil {
		return nil, err
	}

	return &Parser{
		ctx:      ctx,
		parser:   parser,
		registry: registry,
	}, nil
}

// Unmarshal parses configuration and resolves its secret references.
func (p *Parser) Unmarshal(data []byte) (map[string]any, error) {
	values, err := p.parser.Unmarshal(data)
	if err != nil {
		return nil, err
	}
	return p.registry.resolve(p.ctx, values)
}

// Marshal delegates configuration marshalling to the wrapped parser.
func (p *Parser) Marshal(values map[string]any) ([]byte, error) {
	return p.parser.Marshal(values)
}
