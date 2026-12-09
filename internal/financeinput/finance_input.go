// Package financeinput projects a proposed finance Run input onto Data Agent's
// existing typed preflight wire shape. It does not authorize or execute a query.
package financeinput

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"unicode/utf8"
)

const Schema = "data-agent.finance-query.v1"

var ErrInvalid = errors.New("invalid finance query input")

// Decode accepts only the proposed envelope and returns a detached query JSON
// value. Semantic validation and authorization remain with Data Agent. The
// caller must load the envelope from the durable Run, not an external callback.
func Decode(raw []byte) (json.RawMessage, error) {
	if len(raw) == 0 || len(raw) > 16<<10 || !utf8.Valid(raw) {
		return nil, ErrInvalid
	}
	fields, err := object(raw)
	if err != nil || len(fields) != 2 || fields["query"] == nil {
		return nil, ErrInvalid
	}
	var schema string
	if json.Unmarshal(fields["schema"], &schema) != nil || schema != Schema {
		return nil, ErrInvalid
	}
	query := fields["query"]
	q, err := object(query)
	if err != nil || len(q) != 8 {
		return nil, ErrInvalid
	}
	for _, key := range []string{"semanticRelease", "definitionHash", "contextProjectionDigest", "metricIds", "groupBy", "filters", "periodStart", "periodEnd"} {
		if q[key] == nil || bytes.Equal(bytes.TrimSpace(q[key]), []byte("null")) {
			return nil, ErrInvalid
		}
	}
	for _, key := range []string{"semanticRelease", "definitionHash", "contextProjectionDigest", "periodStart", "periodEnd"} {
		var value string
		if json.Unmarshal(q[key], &value) != nil || value == "" {
			return nil, ErrInvalid
		}
	}
	for _, key := range []string{"metricIds", "groupBy"} {
		var values []json.RawMessage
		if json.Unmarshal(q[key], &values) != nil || values == nil || (key == "metricIds" && len(values) == 0) {
			return nil, ErrInvalid
		}
		for _, rawValue := range values {
			var value string
			if json.Unmarshal(rawValue, &value) != nil || value == "" {
				return nil, ErrInvalid
			}
		}
	}
	filters, err := object(q["filters"])
	if err != nil {
		return nil, ErrInvalid
	}
	for _, rawValue := range filters {
		var value string
		if json.Unmarshal(rawValue, &value) != nil || value == "" {
			return nil, ErrInvalid
		}
	}
	return append(json.RawMessage(nil), query...), nil
}

func object(raw []byte) (map[string]json.RawMessage, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	start, err := d.Token()
	if err != nil || start != json.Delim('{') {
		return nil, ErrInvalid
	}
	fields := make(map[string]json.RawMessage)
	for d.More() {
		token, err := d.Token()
		key, ok := token.(string)
		if err != nil || !ok || fields[key] != nil {
			return nil, ErrInvalid
		}
		var value json.RawMessage
		if d.Decode(&value) != nil {
			return nil, ErrInvalid
		}
		fields[key] = value
	}
	end, err := d.Token()
	if err != nil || end != json.Delim('}') {
		return nil, ErrInvalid
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, ErrInvalid
	}
	return fields, nil
}
