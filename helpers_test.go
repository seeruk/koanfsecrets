package koanfsecrets_test

import (
	"context"
	"errors"
	"slices"
)

type fakeResolver struct {
	name    string
	values  map[string]any
	calls   []string
	err     error
	resolve func(context.Context, string) (any, error)
}

func (r *fakeResolver) Name() string {
	return r.name
}

func (r *fakeResolver) Resolve(ctx context.Context, reference string) (any, error) {
	r.calls = append(r.calls, reference)
	if r.resolve != nil {
		return r.resolve(ctx, reference)
	}
	if r.err != nil {
		return nil, r.err
	}
	return r.values[reference], nil
}

type fakeParser struct {
	values       map[string]any
	marshaled    []byte
	unmarshaled  []byte
	marshalInput map[string]any
	err          error
}

func (p *fakeParser) Unmarshal(data []byte) (map[string]any, error) {
	p.unmarshaled = slices.Clone(data)
	return p.values, p.err
}

func (p *fakeParser) Marshal(values map[string]any) ([]byte, error) {
	p.marshalInput = values
	return p.marshaled, nil
}

type mapProvider struct {
	values map[string]any
}

func (p *mapProvider) Read() (map[string]any, error) {
	return p.values, nil
}

func (p *mapProvider) ReadBytes() ([]byte, error) {
	return nil, errors.New("not supported")
}
