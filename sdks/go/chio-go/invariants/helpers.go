package invariants

import (
	"encoding/json"
	"fmt"
	"strconv"
)

func copyWithoutKey(input map[string]any, excludedKey string) map[string]any {
	output := make(map[string]any, len(input))
	for key, value := range input {
		if key == excludedKey {
			continue
		}
		output[key] = value
	}
	return output
}

func mapField(input map[string]any, key string) (map[string]any, error) {
	value, ok := input[key]
	if !ok {
		return nil, fmt.Errorf("missing field %q", key)
	}
	result, ok := value.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("field %q must be an object", key)
	}
	return result, nil
}

func stringField(input map[string]any, key string) (string, error) {
	value, ok := input[key]
	if !ok {
		return "", fmt.Errorf("missing field %q", key)
	}
	result, ok := value.(string)
	if !ok {
		return "", fmt.Errorf("field %q must be a string", key)
	}
	return result, nil
}

func int64Field(input map[string]any, key string) (int64, error) {
	value, ok := input[key]
	if !ok {
		return 0, fmt.Errorf("missing field %q", key)
	}
	switch typed := value.(type) {
	case json.Number:
		return typed.Int64()
	case int64:
		return typed, nil
	case int:
		return int64(typed), nil
	case float64:
		return int64(typed), nil
	default:
		return 0, fmt.Errorf("field %q must be an integer", key)
	}
}

func uint64Field(input map[string]any, key string) (uint64, error) {
	value, ok := input[key]
	if !ok {
		return 0, newInvariantError("json", "missing field "+key)
	}
	switch typed := value.(type) {
	case json.Number:
		parsed, err := strconv.ParseUint(typed.String(), 10, 64)
		if err != nil {
			return 0, newInvariantError("json", "field "+key+" must be an unsigned integer")
		}
		return parsed, nil
	case uint64:
		return typed, nil
	case int64:
		if typed < 0 {
			return 0, newInvariantError("json", "field "+key+" must be an unsigned integer")
		}
		return uint64(typed), nil
	case int:
		if typed < 0 {
			return 0, newInvariantError("json", "field "+key+" must be an unsigned integer")
		}
		return uint64(typed), nil
	default:
		return 0, newInvariantError("json", "field "+key+" must be an unsigned integer")
	}
}
