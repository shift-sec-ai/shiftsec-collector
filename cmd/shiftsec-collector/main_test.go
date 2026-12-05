package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"strings"
	"testing"
	"time"

	"github.com/shift-sec-ai/shiftsec-collector/internal/contract"
	"github.com/shift-sec-ai/shiftsec-collector/internal/snapshot"
)

func TestRunHeartbeatsAtStartupAndEveryTenMinutes(t *testing.T) {
	if heartbeatInterval != 10*time.Minute {
		t.Fatalf("heartbeat interval is %s", heartbeatInterval)
	}
	start := time.Date(2026, 12, 1, 10, 0, 0, 0, time.FixedZone("UTC+2", 2*60*60))
	now := start
	ticks := make(chan time.Time, 2)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var logs bytes.Buffer
	logger := log.New(&logs, "", 0)
	collector := contract.Collector{Version: version, OS: "linux", Arch: "amd64"}
	var sentAt []string
	runHeartbeats(ctx, collector, func() time.Time { return now }, ticks, func(_ context.Context, body []byte) error {
		if err := contract.Validate(contract.KindHeartbeat, body); err != nil {
			t.Fatal(err)
		}
		var heartbeat contract.Heartbeat
		if err := json.Unmarshal(body, &heartbeat); err != nil {
			t.Fatal(err)
		}
		if !heartbeat.LastSnapshotID.Present || heartbeat.LastSnapshotID.Value != nil {
			t.Fatal("expected an explicit null last_snapshot_id")
		}
		sentAt = append(sentAt, heartbeat.SentAt)
		switch len(sentAt) {
		case 1:
			now = now.Add(heartbeatInterval)
			ticks <- now
			return errors.New("heartbeat returned HTTP 401")
		case 2:
			now = now.Add(heartbeatInterval)
			ticks <- now
		case 3:
			cancel()
		}
		return nil
	}, logger, func() *string { return nil })

	want := "2026-12-01T08:00:00Z,2026-12-01T08:10:00Z,2026-12-01T08:20:00Z"
	if got := strings.Join(sentAt, ","); got != want {
		t.Errorf("heartbeat timestamps = %s, want %s", got, want)
	}
	if !strings.Contains(logs.String(), "HTTP 401") {
		t.Error("expected rejected heartbeat to be logged")
	}
}

func TestSendHeartbeatRejectsInvalidCollectorMetadata(t *testing.T) {
	collector := contract.Collector{Version: version, OS: "linux", Arch: "unsupported"}
	err := sendHeartbeat(context.Background(), collector, time.Now(), func(context.Context, []byte) error {
		t.Fatal("sent a heartbeat that failed schema validation")
		return nil
	}, nil)
	if err == nil {
		t.Fatal("expected a schema validation error")
	}
}

func TestHeartbeatIncludesLastSnapshotID(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	collector := contract.Collector{Version: version, OS: "linux", Arch: "amd64"}
	var accepted contract.Snapshot
	inventory := &snapshot.Loop{
		Builder: snapshot.Builder{
			Collector: collector,
			Host: func() (contract.Host, []contract.Issue) {
				return contract.Host{Hostname: "test-host"}, nil
			},
			Inventory: func(context.Context) ([]contract.Container, []contract.Image, []contract.Issue) {
				return nil, nil, nil
			},
		},
		Send: func(_ context.Context, body []byte) error {
			defer cancel()
			return json.Unmarshal(body, &accepted)
		},
		Logger: log.New(io.Discard, "", 0),
	}
	inventory.Run(ctx, nil)
	if accepted.SnapshotID == "" {
		t.Fatal("no snapshot was accepted")
	}

	heartbeatCtx, stopHeartbeat := context.WithCancel(context.Background())
	defer stopHeartbeat()
	runHeartbeats(heartbeatCtx, collector, time.Now, nil, func(_ context.Context, body []byte) error {
		defer stopHeartbeat()
		var heartbeat contract.Heartbeat
		if err := json.Unmarshal(body, &heartbeat); err != nil {
			t.Fatal(err)
		}
		id := heartbeat.LastSnapshotID
		if !id.Present || id.Value == nil || *id.Value != accepted.SnapshotID {
			t.Errorf("heartbeat did not include accepted snapshot ID %s", accepted.SnapshotID)
		}
		return nil
	}, log.New(io.Discard, "", 0), inventory.LastSnapshotID)
}
