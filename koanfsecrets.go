// Package koanfsecrets resolves secret references in Koanf configuration.
//
// A reference is either a string value of the form "secret://resolver/ref", which is replaced with
// the fetched secret, or a "$secret" key in an object, whose value ("resolver/ref" or
// "secret://resolver/ref") names an object secret to deep-merge into that object. Local keys set
// alongside a $secret key take precedence over the fetched fields.
//
// The resolver part of a reference picks a registered Resolver by name. Names may contain "/", and
// the longest matching name wins, so "secret://aws/secretsmanager/key" goes to an
// "aws/secretsmanager" resolver rather than an "aws" one.
//
// Fetched values aren't searched for further references by the resolution that fetched them. A
// Provider, though, resolves the whole merged configuration, including secrets that a Parser or an
// earlier Provider load has already resolved, so a fetched string starting with "secret://", or a
// fetched object with a "$secret" key, is treated as a reference again. Don't load a Provider over
// configuration that already holds resolved secrets, or make sure secret values can't look like
// references.
//
// There are three entry points:
//
//   - Parser wraps another koanf.Parser and resolves references in one source as it's loaded. Use
//     it when the references all live in a single source, such as a config file.
//   - Provider resolves references across everything already loaded into a koanf.Koanf, such as
//     files and environment variables together. Load it back into the same instance with
//     WithReplace.
//   - Resolve resolves references in a plain map[string]any, outside of Koanf's loading.
package koanfsecrets

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
)

const (
	secretKey    = "$secret"
	secretScheme = "secret://"
)

// Resolver retrieves secrets for a named reference prefix.
type Resolver interface {
	// Name returns the resolver's case-sensitive name, which picks it for references that start
	// with the name followed by "/". A name is one or more non-empty segments separated by "/",
	// and segments may only contain A-Z, a-z, 0-9, "-", ".", "_" and "~", e.g. "vault" or
	// "aws/secretsmanager". When names overlap, the longest matching name wins.
	Name() string

	// Resolve retrieves a secret using the reference after the resolver name.
	//
	// A "secret://" string reference is replaced with whatever value is returned. A $secret object
	// locator needs a map whose keys are strings (any key type with an underlying string type) or
	// interfaces such as map[any]any. Interface keys are converted with fmt.Sprint, as Koanf does,
	// and the map is returned to the configuration as a map[string]any. A nil map has no fields.
	// Returned values are used as they are: the resolution that fetched them doesn't search them
	// for further secret references. A later Provider load does, though, so see the package
	// documentation if a secret's value could look like a reference.
	Resolve(context.Context, string) (any, error)
}

// Resolve returns a resolved copy of input using resolvers.
func Resolve(ctx context.Context, input map[string]any, resolvers ...Resolver) (map[string]any, error) {
	if ctx == nil {
		return nil, errors.New("koanfsecrets: context is nil")
	}

	registry, err := newRegistry(resolvers)
	if err != nil {
		return nil, err
	}
	return registry.resolve(ctx, input)
}

type namedResolver struct {
	name     string
	resolver Resolver
}

type registry struct {
	resolvers []namedResolver
}

func newRegistry(resolvers []Resolver) (*registry, error) {
	named := make([]namedResolver, 0, len(resolvers))
	seen := make(map[string]struct{}, len(resolvers))

	for index, resolver := range resolvers {
		if isNil(resolver) {
			return nil, fmt.Errorf("koanfsecrets: resolver at index %d is nil", index)
		}

		name := resolver.Name()
		if !validResolverName(name) {
			return nil, fmt.Errorf("koanfsecrets: resolver name %q is invalid: %s", name, resolverNameRule)
		}
		if _, exists := seen[name]; exists {
			return nil, fmt.Errorf("koanfsecrets: resolver name %q is duplicated", name)
		}

		seen[name] = struct{}{}
		named = append(named, namedResolver{name: name, resolver: resolver})
	}

	// Resolver names may overlap. Checking longest names first makes a specific resolver such as
	// aws/secretsmanager win over a general aws resolver.
	slices.SortFunc(named, func(left namedResolver, right namedResolver) int {
		if byLength := len(right.name) - len(left.name); byLength != 0 {
			return byLength
		}
		return strings.Compare(left.name, right.name)
	})

	return &registry{resolvers: named}, nil
}

func (r *registry) resolve(ctx context.Context, input map[string]any) (map[string]any, error) {
	walker := walker{
		ctx:      ctx,
		registry: r,
		cache:    make(map[lookupKey]any),
	}

	resolved, err := walker.resolveMap(input, "")
	if err != nil {
		return nil, err
	}
	return resolved, nil
}

func (r *registry) match(locator string, path string) (namedResolver, string, error) {
	for _, resolver := range r.resolvers {
		if locator == resolver.name {
			return namedResolver{}, "", fmt.Errorf("koanfsecrets: secret reference at config path %q is missing its backend reference", displayPath(path))
		}

		prefix := resolver.name + "/"
		if after, ok := strings.CutPrefix(locator, prefix); ok {
			if after == "" {
				return namedResolver{}, "", fmt.Errorf("koanfsecrets: secret reference at config path %q is missing its backend reference", displayPath(path))
			}
			return resolver, after, nil
		}
	}

	return namedResolver{}, "", fmt.Errorf("koanfsecrets: secret reference at config path %q has no matching resolver", displayPath(path))
}

type lookupKey struct {
	resolver  string
	reference string
}

type walker struct {
	ctx      context.Context
	registry *registry
	cache    map[lookupKey]any
}

func (w *walker) resolveValue(value any, path string) (any, error) {
	if err := w.ctx.Err(); err != nil {
		return nil, fmt.Errorf("koanfsecrets: resolution canceled at config path %q: %w", displayPath(path), err)
	}

	switch typed := value.(type) {
	case map[string]any:
		return w.resolveMap(typed, path)
	case []any:
		resolved := make([]any, len(typed))
		for index, item := range typed {
			value, err := w.resolveValue(item, indexPath(path, index))
			if err != nil {
				return nil, err
			}
			resolved[index] = value
		}
		return resolved, nil
	case string:
		if after, ok := strings.CutPrefix(typed, secretScheme); ok {
			return w.lookup(after, path)
		}
		return typed, nil
	default:
		return w.resolveReflected(typed, path)
	}
}

// resolveReflected walks typed containers, such as []string or map[string]string, and resolves
// named string types, which callers or custom decoders may supply. Containers and named strings
// keep their type, so a resolved value that cannot be stored as that type is an error rather than
// being silently dropped. Containers of plain data, such as []byte, can't hold references, so
// they're returned unchanged without visiting each element, as are other values, such as structs
// and pointers.
func (w *walker) resolveReflected(value any, path string) (any, error) {
	if value == nil {
		return nil, nil
	}

	reflected := reflect.ValueOf(value)
	switch reflected.Kind() {
	case reflect.String:
		return w.resolveNamedString(reflected, path)
	case reflect.Slice:
		if reflected.IsNil() {
			return value, nil
		}
		if isPlainData(reflected.Type().Elem()) {
			return clone(value), nil
		}
		resolved := reflect.MakeSlice(reflected.Type(), reflected.Len(), reflected.Len())
		for index := range reflected.Len() {
			if err := w.resolveElement(reflected.Index(index), resolved.Index(index), indexPath(path, index)); err != nil {
				return nil, err
			}
		}
		return resolved.Interface(), nil
	case reflect.Array:
		if isPlainData(reflected.Type().Elem()) {
			return clone(value), nil
		}
		resolved := reflect.New(reflected.Type()).Elem()
		for index := range reflected.Len() {
			if err := w.resolveElement(reflected.Index(index), resolved.Index(index), indexPath(path, index)); err != nil {
				return nil, err
			}
		}
		return resolved.Interface(), nil
	case reflect.Map:
		if reflected.IsNil() {
			return value, nil
		}
		isSecretObject, err := hasSecretKey(reflected, path)
		if err != nil {
			return nil, err
		}
		if isSecretObject {
			// A typed secret object is resolved like a map[string]any one, since the fetched secret
			// object is merged with it and may not fit the original value type.
			object, ok := toStringKeyedMap(reflected)
			if !ok {
				return nil, fmt.Errorf("koanfsecrets: secret object at config path %q has keys that convert to the same string", displayPath(path))
			}
			return w.resolveMap(object, path)
		}
		if isPlainData(reflected.Type().Elem()) {
			return clone(value), nil
		}

		// Entries are collected with MapRange rather than looked up by key, because a NaN float
		// key never equals itself, so MapIndex can't find its value.
		type mapEntry struct {
			key   reflect.Value
			value reflect.Value
		}
		entries := make([]mapEntry, 0, reflected.Len())
		iter := reflected.MapRange()
		for iter.Next() {
			entries = append(entries, mapEntry{key: iter.Key(), value: iter.Value()})
		}
		// Stable traversal makes resolver calls and fail-fast errors deterministic.
		slices.SortFunc(entries, func(left mapEntry, right mapEntry) int {
			return strings.Compare(fmt.Sprint(left.key.Interface()), fmt.Sprint(right.key.Interface()))
		})

		resolved := reflect.MakeMapWithSize(reflected.Type(), reflected.Len())
		for _, entry := range entries {
			element := reflect.New(reflected.Type().Elem()).Elem()
			if err := w.resolveElement(entry.value, element, childPath(path, fmt.Sprint(entry.key.Interface()))); err != nil {
				return nil, err
			}
			resolved.SetMapIndex(entry.key, element)
		}
		return resolved.Interface(), nil
	default:
		return value, nil
	}
}

// resolveNamedString resolves a reference held in a named string type, such as
// type secretString string, converting a resolved string back to that type.
func (w *walker) resolveNamedString(reflected reflect.Value, path string) (any, error) {
	after, ok := strings.CutPrefix(reflected.String(), secretScheme)
	if !ok {
		return reflected.Interface(), nil
	}

	value, err := w.lookup(after, path)
	if err != nil {
		return nil, err
	}
	resolved := reflect.ValueOf(value)
	if resolved.Kind() != reflect.String {
		return nil, fmt.Errorf("koanfsecrets: value at config path %q resolved to %T, which cannot be stored in %s", displayPath(path), value, reflected.Type())
	}
	return resolved.Convert(reflected.Type()).Interface(), nil
}

// resolveElement resolves source and stores the result in destination, which must be settable.
func (w *walker) resolveElement(source reflect.Value, destination reflect.Value, path string) error {
	value, err := w.resolveValue(source.Interface(), path)
	if err != nil {
		return err
	}
	if value == nil {
		if !isNilable(destination.Kind()) {
			return fmt.Errorf("koanfsecrets: value at config path %q resolved to nil, which cannot be stored in %s", displayPath(path), destination.Type())
		}
		destination.SetZero()
		return nil
	}

	resolved := reflect.ValueOf(value)
	if resolved.Kind() == reflect.String && destination.Kind() == reflect.String {
		resolved = resolved.Convert(destination.Type())
	}
	if !resolved.Type().AssignableTo(destination.Type()) {
		return fmt.Errorf("koanfsecrets: value at config path %q resolved to %T, which cannot be stored in %s", displayPath(path), value, destination.Type())
	}
	destination.Set(resolved)
	return nil
}

func (w *walker) resolveMap(input map[string]any, path string) (map[string]any, error) {
	resolved := make(map[string]any, len(input))

	if locator, exists := input[secretKey]; exists {
		locator, ok := locator.(string)
		if !ok {
			return nil, fmt.Errorf("koanfsecrets: secret object at config path %q has a non-string locator", displayPath(path))
		}

		value, err := w.lookup(strings.TrimPrefix(locator, secretScheme), path)
		if err != nil {
			return nil, err
		}
		object, err := secretObject(value, path)
		if err != nil {
			return nil, err
		}
		// Start with the fetched object without walking it: secret data is opaque and must not
		// trigger transitive lookups or introduce resolution cycles. A nil object has no fields to
		// keep, and is left as the allocated map so that local fields can still be merged into it.
		if object != nil {
			resolved = object
		}
	}

	// Stable traversal makes resolver calls and fail-fast errors deterministic.
	keys := make([]string, 0, len(input))
	for key := range input {
		if key != secretKey {
			keys = append(keys, key)
		}
	}
	slices.Sort(keys)

	local := make(map[string]any, len(keys))
	for _, key := range keys {
		value, err := w.resolveValue(input[key], childPath(path, key))
		if err != nil {
			return nil, err
		}
		local[key] = value
	}

	// Applying the resolved local map last gives local configuration precedence while retaining
	// unrelated fields from the secret object.
	merge(local, resolved)
	return resolved, nil
}

// hasSecretKey reports whether a string- or interface-keyed map is a secret object. An interface
// key that only prints as "$secret" is rejected rather than ignored: Koanf would convert it to a
// "$secret" key later on, which a Provider would then treat as a secret object.
func hasSecretKey(reflected reflect.Value, path string) (bool, error) {
	keyType := reflected.Type().Key()
	switch keyType.Kind() {
	case reflect.String:
		return reflected.MapIndex(reflect.ValueOf(secretKey).Convert(keyType)).IsValid(), nil
	case reflect.Interface:
		found := false
		for _, key := range reflected.MapKeys() {
			if fmt.Sprint(key.Interface()) != secretKey {
				continue
			}
			if _, isString := reflect.TypeAssert[string](key); !isString {
				return false, fmt.Errorf("koanfsecrets: object at config path %q has a %s key of type %T, which must be a string", displayPath(path), secretKey, key.Interface())
			}
			found = true
		}
		return found, nil
	default:
		return false, nil
	}
}

// secretObject returns the fields of a value fetched for a $secret object locator.
func secretObject(value any, path string) (map[string]any, error) {
	if object, ok := value.(map[string]any); ok {
		return object, nil
	}

	reflected := reflect.ValueOf(value)
	if !hasConvertibleKeys(reflected) {
		return nil, fmt.Errorf("koanfsecrets: secret object at config path %q resolved to %T, want a map with string keys", displayPath(path), value)
	}
	object, ok := toStringKeyedMap(reflected)
	if !ok {
		return nil, fmt.Errorf("koanfsecrets: secret object at config path %q resolved to a map with keys that convert to the same string", displayPath(path))
	}
	return object, nil
}

func hasConvertibleKeys(reflected reflect.Value) bool {
	if reflected.Kind() != reflect.Map {
		return false
	}
	keyKind := reflected.Type().Key().Kind()
	return keyKind == reflect.String || keyKind == reflect.Interface
}

// toStringKeyedMap shallow-copies a string- or interface-keyed map into a map[string]any, using
// fmt.Sprint for keys like Koanf's maps.IntfaceKeysToStrings. It reports false if two keys convert
// to the same string, since keeping either value would silently drop the other.
func toStringKeyedMap(reflected reflect.Value) (map[string]any, bool) {
	converted := make(map[string]any, reflected.Len())
	iter := reflected.MapRange()
	for iter.Next() {
		key := fmt.Sprint(iter.Key().Interface())
		if _, exists := converted[key]; exists {
			return nil, false
		}
		converted[key] = iter.Value().Interface()
	}
	return converted, true
}

func (w *walker) lookup(locator string, path string) (any, error) {
	resolver, reference, err := w.registry.match(locator, path)
	if err != nil {
		return nil, err
	}

	key := lookupKey{resolver: resolver.name, reference: reference}
	if cached, exists := w.cache[key]; exists {
		return clone(cached), nil
	}

	if err := w.ctx.Err(); err != nil {
		return nil, fmt.Errorf("koanfsecrets: resolution canceled at config path %q: %w", displayPath(path), err)
	}

	value, err := resolver.resolver.Resolve(w.ctx, reference)
	if err != nil {
		return nil, &ResolveError{
			Path:     displayPath(path),
			Resolver: resolver.name,
			cause:    err,
		}
	}

	// Cache our own copy, then clone for every insertion. This prevents two occurrences of one
	// object secret from sharing mutable maps or slices.
	w.cache[key] = clone(value)
	return clone(w.cache[key]), nil
}

// ResolveError is returned when a Resolver fails to resolve a secret reference. Resolver errors may
// contain secret material, so the cause is available through Unwrap (for errors.Is and errors.As)
// but is left out of Error.
type ResolveError struct {
	// Path is the config path of the reference, such as "database.password" or "hosts[0]", or
	// "<root>" for the top-level object.
	Path string
	// Resolver is the name of the Resolver that failed.
	Resolver string

	cause error
}

// Error describes the failure without the resolver's error text.
func (e *ResolveError) Error() string {
	return fmt.Sprintf("koanfsecrets: cannot resolve config path %q with resolver %q", e.Path, e.Resolver)
}

// Unwrap returns the error returned by the Resolver.
func (e *ResolveError) Unwrap() error {
	return e.cause
}

// LogOpaque tells structured error loggers (e.g. errslog) not to log the cause, for the same reason
// that Error leaves it out.
func (e *ResolveError) LogOpaque() bool {
	return true
}

const resolverNameRule = `it must be one or more non-empty segments separated by "/", using only A-Z a-z 0-9 - . _ ~`

func validResolverName(name string) bool {
	if name == "" {
		return false
	}

	for segment := range strings.SplitSeq(name, "/") {
		if segment == "" {
			return false
		}
		for _, char := range segment {
			if !isUnreserved(char) {
				return false
			}
		}
	}
	return true
}

func isUnreserved(char rune) bool {
	return char >= 'a' && char <= 'z' ||
		char >= 'A' && char <= 'Z' ||
		char >= '0' && char <= '9' ||
		strings.ContainsRune("-._~", char)
}

func isNil(value any) bool {
	if value == nil {
		return true
	}

	reflected := reflect.ValueOf(value)
	return isNilable(reflected.Kind()) && reflected.IsNil()
}

func isNilable(kind reflect.Kind) bool {
	switch kind {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return true
	default:
		return false
	}
}

// clone deep-copies maps, slices and arrays (of any element type, including []byte and typed
// maps) so that every occurrence of a resolved value is independent. Other values, such as
// pointers and structs, are returned as they are.
func clone(value any) any {
	if value == nil {
		return nil
	}
	return cloneValue(reflect.ValueOf(value)).Interface()
}

func cloneValue(value reflect.Value) reflect.Value {
	switch value.Kind() {
	case reflect.Interface:
		if value.IsNil() {
			return value
		}
		cloned := reflect.New(value.Type()).Elem()
		cloned.Set(cloneValue(value.Elem()))
		return cloned
	case reflect.Map:
		if value.IsNil() {
			return value
		}
		cloned := reflect.MakeMapWithSize(value.Type(), value.Len())
		iter := value.MapRange()
		for iter.Next() {
			cloned.SetMapIndex(iter.Key(), cloneValue(iter.Value()))
		}
		return cloned
	case reflect.Slice:
		if value.IsNil() {
			return value
		}
		cloned := reflect.MakeSlice(value.Type(), value.Len(), value.Len())
		cloneElements(cloned, value)
		return cloned
	case reflect.Array:
		cloned := reflect.New(value.Type()).Elem()
		cloneElements(cloned, value)
		return cloned
	default:
		return value
	}
}

// cloneElements deep-copies the elements of a slice or array into destination, which must be
// settable and the same length.
func cloneElements(destination reflect.Value, source reflect.Value) {
	if isPlainData(source.Type().Elem()) {
		reflect.Copy(destination, source)
		return
	}
	for index := range source.Len() {
		destination.Index(index).Set(cloneValue(source.Index(index)))
	}
}

// isPlainData reports whether values of typ can't hold strings, interfaces, maps or slices, so
// there's nothing in them to resolve or deep-copy. Structs and pointers count as plain data because
// neither resolution nor clone looks inside them.
func isPlainData(typ reflect.Type) bool {
	switch typ.Kind() {
	case reflect.String, reflect.Interface, reflect.Map, reflect.Slice:
		return false
	case reflect.Array:
		return isPlainData(typ.Elem())
	default:
		return true
	}
}

func merge(source map[string]any, destination map[string]any) {
	for key, sourceValue := range source {
		destinationValue, exists := destination[key]
		if !exists {
			destination[key] = sourceValue
			continue
		}

		sourceMap, sourceIsMap := mergeableMap(sourceValue)
		destinationMap, destinationIsMap := mergeableMap(destinationValue)
		// A nil destination map can't be written to, so it's replaced rather than merged into.
		if sourceIsMap && destinationIsMap && destinationMap != nil {
			merge(sourceMap, destinationMap)
			destination[key] = destinationMap
			continue
		}

		destination[key] = sourceValue
	}
}

// mergeableMap returns value as a map[string]any if it can be deep-merged, so that typed maps (e.g.
// map[any]any from some parsers) are merged with fetched fields instead of replacing them.
func mergeableMap(value any) (map[string]any, bool) {
	if object, ok := value.(map[string]any); ok {
		return object, true
	}

	reflected := reflect.ValueOf(value)
	if !hasConvertibleKeys(reflected) || reflected.IsNil() {
		return nil, false
	}
	return toStringKeyedMap(reflected)
}

func childPath(path string, key string) string {
	if path == "" {
		return key
	}
	return path + "." + key
}

func indexPath(path string, index int) string {
	return fmt.Sprintf("%s[%d]", path, index)
}

func displayPath(path string) string {
	if path == "" {
		return "<root>"
	}
	return path
}
