package contract

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func readExample(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "contract", "0.1.0", "examples", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestExampleRoundTrip(t *testing.T) {
	tests := []struct {
		name    string
		kind    Kind
		message any
	}{
		{"heartbeat.json", KindHeartbeat, &Heartbeat{}},
		{"inventory-complete.json", KindSnapshot, &Snapshot{}},
		{"inventory-partial.json", KindSnapshot, &Snapshot{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data := readExample(t, tt.name)
			if err := Validate(tt.kind, data); err != nil {
				t.Fatalf("validate example: %v", err)
			}
			decoder := json.NewDecoder(bytes.NewReader(data))
			decoder.DisallowUnknownFields()
			if err := decoder.Decode(tt.message); err != nil {
				t.Fatalf("decode example: %v", err)
			}
			encoded, err := json.Marshal(tt.message)
			if err != nil {
				t.Fatalf("re-encode example: %v", err)
			}
			if err := Validate(tt.kind, encoded); err != nil {
				t.Fatalf("validate re-encoded example: %v", err)
			}
		})
	}
}

func TestValidateRejectsInvalidMessages(t *testing.T) {
	tests := []struct {
		name        string
		example     string
		kind        Kind
		old         string
		replacement string
	}{
		{"complete with issues", "inventory-partial.json", KindSnapshot, `"partial"`, `"complete"`},
		{"partial without issues", "inventory-complete.json", KindSnapshot, `"status": "complete", "issues"`, `"status": "partial", "issues"`},
		{"label outside allowlist", "inventory-complete.json", KindSnapshot, `"com.docker.compose.project"`, `"custom.label"`},
		{"extra field", "heartbeat.json", KindHeartbeat, `"sent_at":`, `"extra": true, "sent_at":`},
		{"invalid date-time", "heartbeat.json", KindHeartbeat, `2026-12-01T10:10:00Z`, `yesterday`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			original := readExample(t, tt.example)
			data := bytes.Replace(original, []byte(tt.old), []byte(tt.replacement), 1)
			if bytes.Equal(data, original) || !json.Valid(data) {
				t.Fatal("test mutation must change the example and preserve valid JSON")
			}
			if err := Validate(tt.kind, data); err == nil {
				t.Fatal("expected validation to fail")
			}
		})
	}
}
