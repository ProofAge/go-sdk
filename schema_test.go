package proofage

import (
	"encoding/json"
	"fmt"
	"math"
	"reflect"
	"regexp"
	"sort"
	"strings"
)

// validateSchema checks an instance against the small subset of JSON Schema (draft
// 2020-12) that the standard's schemas use: type, properties, required,
// additionalProperties, items, enum, const, oneOf, $ref to #/$defs, pattern, minItems,
// minLength and minimum. A keyword outside the subset is an error of its own, so a schema
// that grows is noticed instead of silently ignored. Instances are decoded with
// json.Decoder.UseNumber.
func validateSchema(instance any, schema, root map[string]any) []string {
	return validateNode(instance, schema, root, "$")
}

var ignoredSchemaKeywords = map[string]bool{"$schema": true, "$id": true, "$defs": true, "title": true, "description": true}

var knownSchemaKeywords = map[string]bool{
	"type": true, "properties": true, "required": true, "additionalProperties": true, "items": true,
	"enum": true, "const": true, "oneOf": true, "$ref": true, "pattern": true, "minItems": true,
	"minLength": true, "minimum": true,
}

func schemaTypeOK(instance any, name string) bool {
	switch name {
	case "object":
		_, ok := instance.(map[string]any)
		return ok
	case "array":
		_, ok := instance.([]any)
		return ok
	case "string":
		_, ok := instance.(string)
		return ok
	case "boolean":
		_, ok := instance.(bool)
		return ok
	case "null":
		return instance == nil
	case "integer":
		f, ok := schemaNumber(instance)
		return ok && f == math.Trunc(f)
	case "number":
		_, ok := schemaNumber(instance)
		return ok
	}
	return false
}

func schemaNumber(v any) (float64, bool) {
	switch n := v.(type) {
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	case float64:
		return n, true
	}
	return 0, false
}

func schemaEqual(a, b any) bool {
	fa, aok := schemaNumber(a)
	fb, bok := schemaNumber(b)
	if aok || bok {
		return aok && bok && fa == fb
	}
	switch av := a.(type) {
	case map[string]any:
		bv, ok := b.(map[string]any)
		if !ok || len(av) != len(bv) {
			return false
		}
		for k, v := range av {
			w, ok := bv[k]
			if !ok || !schemaEqual(v, w) {
				return false
			}
		}
		return true
	case []any:
		bv, ok := b.([]any)
		if !ok || len(av) != len(bv) {
			return false
		}
		for i := range av {
			if !schemaEqual(av[i], bv[i]) {
				return false
			}
		}
		return true
	}
	return reflect.DeepEqual(a, b)
}

func validateNode(instance any, schema, root map[string]any, path string) []string {
	var errs []string
	for kw := range schema {
		if !knownSchemaKeywords[kw] && !ignoredSchemaKeywords[kw] {
			return []string{fmt.Sprintf("%s: the schema uses the keyword %q, which this validator does not support", path, kw)}
		}
	}
	if ref, ok := schema["$ref"].(string); ok {
		name, found := strings.CutPrefix(ref, "#/$defs/")
		defs, _ := root["$defs"].(map[string]any)
		target, _ := defs[name].(map[string]any)
		if !found || target == nil {
			return []string{path + ": unsupported $ref " + ref}
		}
		errs = append(errs, validateNode(instance, target, root, path)...)
	}
	if t, ok := schema["type"]; ok {
		var names []string
		switch v := t.(type) {
		case string:
			names = []string{v}
		case []any:
			for _, n := range v {
				names = append(names, fmt.Sprint(n))
			}
		}
		matched := false
		for _, n := range names {
			if schemaTypeOK(instance, n) {
				matched = true
			}
		}
		if !matched {
			return append(errs, fmt.Sprintf("%s: expected type %s", path, strings.Join(names, " or ")))
		}
	}
	if c, ok := schema["const"]; ok && !schemaEqual(instance, c) {
		errs = append(errs, fmt.Sprintf("%s: expected the constant %v", path, c))
	}
	if e, ok := schema["enum"].([]any); ok {
		found := false
		for _, v := range e {
			if schemaEqual(instance, v) {
				found = true
			}
		}
		if !found {
			errs = append(errs, fmt.Sprintf("%s: expected one of %v", path, e))
		}
	}
	if branches, ok := schema["oneOf"].([]any); ok {
		n := 0
		for _, b := range branches {
			if bm, ok := b.(map[string]any); ok && len(validateNode(instance, bm, root, path)) == 0 {
				n++
			}
		}
		if n != 1 {
			errs = append(errs, fmt.Sprintf("%s: matches %d of the oneOf branches, expected exactly 1", path, n))
		}
	}
	if s, ok := instance.(string); ok {
		if p, ok := schema["pattern"].(string); ok && !regexp.MustCompile(p).MatchString(s) {
			errs = append(errs, fmt.Sprintf("%s: does not match the pattern %q", path, p))
		}
		if m, ok := schemaNumber(schema["minLength"]); ok && float64(len([]rune(s))) < m {
			errs = append(errs, fmt.Sprintf("%s: shorter than %v characters", path, m))
		}
	}
	if f, ok := schemaNumber(instance); ok {
		if m, ok := schemaNumber(schema["minimum"]); ok && f < m {
			errs = append(errs, fmt.Sprintf("%s: below the minimum %v", path, m))
		}
	}
	if arr, ok := instance.([]any); ok {
		if m, ok := schemaNumber(schema["minItems"]); ok && float64(len(arr)) < m {
			errs = append(errs, fmt.Sprintf("%s: fewer than %v items", path, m))
		}
		if items, ok := schema["items"].(map[string]any); ok {
			for i, v := range arr {
				errs = append(errs, validateNode(v, items, root, fmt.Sprintf("%s[%d]", path, i))...)
			}
		}
	}
	if obj, ok := instance.(map[string]any); ok {
		if req, ok := schema["required"].([]any); ok {
			for _, k := range req {
				if _, present := obj[fmt.Sprint(k)]; !present {
					errs = append(errs, fmt.Sprintf("%s: missing the required key %q", path, k))
				}
			}
		}
		props, _ := schema["properties"].(map[string]any)
		keys := make([]string, 0, len(obj))
		for k := range obj {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			child := path + "." + k
			if ps, ok := props[k].(map[string]any); ok {
				errs = append(errs, validateNode(obj[k], ps, root, child)...)
				continue
			}
			switch ap := schema["additionalProperties"].(type) {
			case bool:
				if !ap {
					errs = append(errs, fmt.Sprintf("%s: the key %q is not allowed", path, k))
				}
			case map[string]any:
				errs = append(errs, validateNode(obj[k], ap, root, child)...)
			}
		}
	}
	return errs
}
