package transport

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shift-sec-ai/shiftsec-collector/internal/contract"
)

func TestNewEndpointTransport(t *testing.T) {
	tests := []struct {
		url      string
		rejected bool
	}{
		{url: "https://platform.example.com"},
		{url: "http://localhost:8080"},
		{url: "http://127.0.0.1:8080"},
		{url: "http://[::1]:8080"},
		{url: "http://platform.example.com", rejected: true},
		{url: "http://localhost.example.com", rejected: true},
		{url: "http://192.168.1.1:8080", rejected: true},
	}
	for _, tt := range tests {
		t.Run(tt.url, func(t *testing.T) {
			client, err := New(tt.url, "test-collector-token", log.New(io.Discard, "", 0))
			if tt.rejected {
				if client != nil || err == nil || !strings.Contains(err.Error(), "must use HTTPS") {
					t.Fatalf("expected HTTPS requirement error, got %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestLocalHTTPHeartbeatBypassesProxy(t *testing.T) {
	const token = "test-collector-token"
	var proxyRequests atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		proxyRequests.Add(1)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer proxy.Close()
	proxyURL, err := url.Parse(proxy.URL)
	if err != nil {
		t.Fatal(err)
	}

	var localRequests atomic.Int32
	local := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		localRequests.Add(1)
		if r.Header.Get("Authorization") != "Bearer "+token {
			t.Error("incorrect Authorization header")
		}
		w.WriteHeader(http.StatusAccepted)
	}))
	defer local.Close()

	// Simulate an environment proxy without relying on process-wide proxy caching.
	original := http.DefaultTransport
	configured := original.(*http.Transport).Clone()
	configured.Proxy = http.ProxyURL(proxyURL)
	endpoint := strings.Replace(local.URL, "127.0.0.1", "LoCaLhOsT", 1)
	http.DefaultTransport = configured
	defer func() {
		http.DefaultTransport = original
		configured.CloseIdleConnections()
	}()

	client, err := New(endpoint, token, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	defer client.http.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := client.SendHeartbeat(ctx, []byte("{}")); err != nil {
		t.Fatal(err)
	}
	if got := proxyRequests.Load(); got != 0 {
		t.Errorf("proxy received %d heartbeat requests", got)
	}
	if got := localRequests.Load(); got != 1 {
		t.Errorf("local server received %d heartbeat requests, want 1", got)
	}
}

func TestLocalHTTPDialRejectsNonLoopbackAddress(t *testing.T) {
	client, err := New("http://LoCaLhOsT:8080", "test-collector-token", log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	dial := client.http.Transport.(*http.Transport).DialContext
	for _, address := range []string{"192.0.2.1:8080", "[2001:db8::1]:8080"} {
		t.Run(address, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			// A numeric destination reaches the same socket check as a resolver result.
			conn, err := dial(ctx, "tcp", address)
			if conn != nil {
				conn.Close()
			}
			if !errors.Is(err, errNonLoopbackDial) {
				t.Fatalf("expected loopback dial rejection, got %v", err)
			}
		})
	}
}

func TestSendHeartbeat(t *testing.T) {
	body, err := os.ReadFile("../../contract/0.1.0/examples/heartbeat.json")
	if err != nil {
		t.Fatal(err)
	}
	const token = "test-collector-token"
	for _, tc := range []struct {
		name      string
		statuses  []int
		wantWaits []time.Duration
	}{
		{
			name:      "retries service unavailable and rate limiting up to the delay cap",
			statuses:  []int{503, 429, 503, 503, 503, 503, 503, 202},
			wantWaits: []time.Duration{30 * time.Second, time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 10 * time.Minute, 10 * time.Minute},
		},
		{name: "does not retry unauthorized", statuses: []int{401}},
		{name: "does not retry bad request", statuses: []int{400}},
		{name: "does not retry payload too large", statuses: []int{413}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			requests := make(chan struct{}, len(tc.statuses))
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				attempt := len(requests)
				if attempt >= len(tc.statuses) {
					t.Error("unexpected retry")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				requests <- struct{}{}
				if r.Method != http.MethodPost || r.URL.Path != "/api/collector/heartbeat" {
					t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
				}
				if r.Header.Get("Authorization") != "Bearer "+token {
					t.Error("incorrect Authorization header")
				}
				if r.Header.Get("Content-Type") != "application/json" {
					t.Error("incorrect Content-Type header")
				}
				data, err := io.ReadAll(r.Body)
				if err != nil {
					t.Error(err)
				} else if err := contract.Validate(contract.KindHeartbeat, data); err != nil {
					t.Error(err)
				} else if !bytes.Equal(data, body) {
					t.Error("unexpected heartbeat payload")
				}
				status := tc.statuses[attempt]
				w.WriteHeader(status)
				if status != http.StatusAccepted {
					fmt.Fprint(w, token)
				}
			}))
			defer server.Close()

			var logs bytes.Buffer
			client, err := New(server.URL, token, log.New(&logs, "", 0))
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
			err = client.SendHeartbeat(ctx, body)
			finalStatus := tc.statuses[len(tc.statuses)-1]
			if finalStatus == http.StatusAccepted {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), fmt.Sprint(finalStatus)) {
				t.Errorf("expected HTTP %d error, got %v", finalStatus, err)
			}
			if len(requests) != len(tc.statuses) || !reflect.DeepEqual(waits, tc.wantWaits) {
				t.Errorf("got %d requests and delays %v, want %d requests and delays %v", len(requests), waits, len(tc.statuses), tc.wantWaits)
			}
			if strings.Contains(logs.String(), token) || (err != nil && strings.Contains(err.Error(), token)) {
				t.Error("token appeared in a log or error")
			}
		})
	}
}
