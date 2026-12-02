package contract

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"
	bundle "github.com/shift-sec-ai/shiftsec-collector/contract"
)

// Kind identifies a contract message.
type Kind string

const (
	KindHeartbeat Kind = "heartbeat"
	KindSnapshot  Kind = "inventory-snapshot"
)

var (
	heartbeatSchema = compileSchema("heartbeat.schema.json")
	snapshotSchema  = compileSchema("inventory-snapshot.schema.json")
)

func compileSchema(filename string) func() (*jsonschema.Schema, error) {
	return sync.OnceValues(func() (*jsonschema.Schema, error) {
		data, err := bundle.ReadSchema(filename)
		if err != nil {
			return nil, err
		}
		document, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
		if err != nil {
			return nil, fmt.Errorf("decode schema %s: %w", filename, err)
		}
		compiler := jsonschema.NewCompiler()
		compiler.AssertFormat()
		url := "https://shiftsec.ai/contracts/0.1.0/" + filename
		if err := compiler.AddResource(url, document); err != nil {
			return nil, err
		}
		return compiler.Compile(url)
	})
}

// Validate checks a JSON message against its embedded contract 0.1.0 schema.
func Validate(kind Kind, data []byte) error {
	var load func() (*jsonschema.Schema, error)
	switch kind {
	case KindHeartbeat:
		load = heartbeatSchema
	case KindSnapshot:
		load = snapshotSchema
	default:
		return fmt.Errorf("unknown contract message kind %q", kind)
	}

	schema, err := load()
	if err != nil {
		return err
	}
	if !json.Valid(data) {
		return fmt.Errorf("invalid %s JSON", kind)
	}
	message, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("decode %s: %w", kind, err)
	}
	return schema.Validate(message)
}
