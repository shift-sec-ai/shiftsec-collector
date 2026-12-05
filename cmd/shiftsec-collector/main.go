package main

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/shift-sec-ai/shiftsec-collector/internal/contract"
	"github.com/shift-sec-ai/shiftsec-collector/internal/docker"
	"github.com/shift-sec-ai/shiftsec-collector/internal/host"
	"github.com/shift-sec-ai/shiftsec-collector/internal/sbom"
	"github.com/shift-sec-ai/shiftsec-collector/internal/snapshot"
	"github.com/shift-sec-ai/shiftsec-collector/internal/transport"
)

const (
	version           = "0.1.0-dev"
	heartbeatInterval = 10 * time.Minute
)

func main() {
	client, err := clientFromEnv()
	if err != nil {
		log.Fatal(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ticker := time.NewTicker(heartbeatInterval)
	defer ticker.Stop()
	collector := contract.Collector{Version: version, OS: runtime.GOOS, Arch: runtime.GOARCH}
	engine := docker.NewClient()
	inventory := &snapshot.Loop{
		Builder: snapshot.Builder{Collector: collector, Host: host.Collect, Inventory: engine.Inventory, Scan: sbom.Scan},
		Send:    client.SendInventory,
		Logger:  log.Default(),
	}
	changes := make(chan struct{})
	go watchContainerChanges(ctx, engine, changes)
	inventoryDone := make(chan struct{})
	go func() {
		defer close(inventoryDone)
		inventory.Run(ctx, changes)
	}()
	runHeartbeats(ctx, collector, time.Now, ticker.C, client.SendHeartbeat, log.Default(), inventory.LastSnapshotID)
	<-inventoryDone
}

func watchContainerChanges(ctx context.Context, engine *docker.Client, changes chan<- struct{}) {
	defer close(changes)
	for ctx.Err() == nil {
		err := engine.SubscribeEvents(ctx, func(docker.Event) {
			select {
			case changes <- struct{}{}:
			case <-ctx.Done():
			}
		})
		if ctx.Err() != nil {
			return
		}
		log.Printf("Docker event stream ended: %v", err)

		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second):
		}
	}
}

func clientFromEnv() (*transport.Client, error) {
	apiURL := strings.TrimSpace(os.Getenv("SHIFTSEC_API_URL"))
	if apiURL == "" {
		return nil, errors.New("SHIFTSEC_API_URL is required")
	}
	token := os.Getenv("SHIFTSEC_TOKEN")
	if path := os.Getenv("SHIFTSEC_TOKEN_FILE"); path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, errors.New("could not read SHIFTSEC_TOKEN_FILE")
		}
		token = string(data)
	}
	return transport.New(apiURL, strings.TrimSpace(token), log.Default())
}

func runHeartbeats(ctx context.Context, collector contract.Collector, now func() time.Time, ticks <-chan time.Time,
	send func(context.Context, []byte) error, logger *log.Logger, lastSnapshotID func() *string,
) {
	for ctx.Err() == nil {
		err := sendHeartbeat(ctx, collector, now(), send, lastSnapshotID())
		if err != nil && ctx.Err() == nil {
			logger.Printf("Heartbeat failed: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticks:
		}
	}
}

func sendHeartbeat(ctx context.Context, collector contract.Collector, now time.Time, send func(context.Context, []byte) error, lastSnapshotID *string) error {
	body, err := json.Marshal(contract.Heartbeat{
		SchemaVersion:  "0.1.0",
		SentAt:         now.UTC().Format(time.RFC3339),
		Collector:      collector,
		LastSnapshotID: contract.LastSnapshotID{Present: true, Value: lastSnapshotID},
	})
	if err != nil {
		return err
	}
	if err := contract.Validate(contract.KindHeartbeat, body); err != nil {
		return err
	}
	return send(ctx, body)
}
