package transport

import (
	"bytes"
	"context"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/shift-sec-ai/shiftsec-collector/internal/contract"
)

func TestSendInventoryRetriesOriginalSnapshot(t *testing.T) {
	body, err := os.ReadFile("../../contract/0.1.0/examples/inventory-complete.json")
	if err != nil {
		t.Fatal(err)
	}
	const token = "test-collector-token"
	requests := make(chan struct{}, 2)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/api/collector/inventory" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer "+token || r.Header.Get("Content-Type") != "application/json" {
			t.Error("unexpected authorization or content type")
		}
		data, err := io.ReadAll(r.Body)
		if err != nil {
			t.Error(err)
		} else if err := contract.Validate(contract.KindSnapshot, data); err != nil {
			t.Error(err)
		} else if !bytes.Equal(data, body) {
			t.Error("inventory request changed the original snapshot")
		}
		switch len(requests) {
		case 0:
			requests <- struct{}{}
			w.WriteHeader(http.StatusServiceUnavailable)
		case 1:
			requests <- struct{}{}
			w.WriteHeader(http.StatusAccepted)
		default:
			t.Error("unexpected extra inventory request")
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer server.Close()

	client, err := New(server.URL, token, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	var waits []time.Duration
	client.wait = func(_ context.Context, delay time.Duration) error {
		waits = append(waits, delay)
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := client.SendInventory(ctx, body); err != nil {
		t.Fatal(err)
	}
	if len(requests) != 2 || len(waits) != 1 || waits[0] != 30*time.Second {
		t.Fatalf("got %d requests and retry delays %v", len(requests), waits)
	}
}
