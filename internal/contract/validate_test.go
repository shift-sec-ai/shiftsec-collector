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

func TestHeartbeatLastSnapshotIDRoundTrip(t *testing.T) {
	const uuid = `"6f1d2c3b-4a59-4e7d-8c1b-2a3f4e5d6c7b"`
	tests := []struct {
		name  string
		value string
	}{
		{"omitted", ""},
		{"null", "null"},
		{"UUID", uuid},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var fields map[string]json.RawMessage
			if err := json.Unmarshal(readExample(t, "heartbeat.json"), &fields); err != nil {
				t.Fatal(err)
			}
			if tt.value == "" {
				delete(fields, "last_snapshot_id")
			} else {
				fields["last_snapshot_id"] = json.RawMessage(tt.value)
			}
			data, err := json.Marshal(fields)
			if err != nil {
				t.Fatal(err)
			}
			if err := Validate(KindHeartbeat, data); err != nil {
				t.Fatalf("validate input: %v", err)
			}
			var heartbeat Heartbeat
			decoder := json.NewDecoder(bytes.NewReader(data))
			decoder.DisallowUnknownFields()
			if err := decoder.Decode(&heartbeat); err != nil {
				t.Fatal(err)
			}
			encoded, err := json.Marshal(heartbeat)
			if err != nil {
				t.Fatal(err)
			}
			if err := Validate(KindHeartbeat, encoded); err != nil {
				t.Fatalf("validate re-encoded heartbeat: %v", err)
			}
			var result map[string]json.RawMessage
			if err := json.Unmarshal(encoded, &result); err != nil {
				t.Fatal(err)
			}
			if got := string(result["last_snapshot_id"]); got != tt.value {
				t.Errorf("last_snapshot_id after round trip = %q, want %q (empty means omitted)", got, tt.value)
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
