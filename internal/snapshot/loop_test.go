package snapshot

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"sync"
	"testing"
	"time"

	"github.com/shift-sec-ai/shiftsec-collector/internal/contract"
)

type fakeTimer struct {
	at time.Time
	ch chan time.Time
}

type fakeClock struct {
	mu     sync.Mutex
	now    time.Time
	timers []fakeTimer
}

func (c *fakeClock) time() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) after(delay time.Duration) <-chan time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	ch := make(chan time.Time, 1)
	c.timers = append(c.timers, fakeTimer{at: c.now.Add(delay), ch: ch})
	return ch
}

func (c *fakeClock) advance(delta time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(delta)
	for len(c.timers) > 0 && !c.timers[0].at.After(c.now) {
		timer := c.timers[0]
		timer.ch <- timer.at
		c.timers = c.timers[1:]
	}
}

func TestSnapshotTriggersDuringStartupRetry(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	clock := &fakeClock{now: start}
	ticks := make(chan time.Time, 1)
	changes := make(chan struct{})
	timerReady := make(chan time.Duration)
	delivered := make(chan contract.Snapshot, 8)
	loop := &Loop{
		Builder: testBuilder(),
		Send: func(ctx context.Context, body []byte) error {
			var payload contract.Snapshot
			if err := json.Unmarshal(body, &payload); err != nil {
				return err
			}
			delivered <- payload
			if payload.Trigger == "startup" {
				// Keep the initial delivery in retry backoff until shutdown.
				<-ctx.Done()
				return ctx.Err()
			}
			return nil
		},
		Logger: log.New(io.Discard, "", 0),
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		loop.run(ctx, changes, ticks, clock.time, func(delay time.Duration) <-chan time.Time {
			timer := clock.after(delay)
			select {
			case timerReady <- delay:
			case <-ctx.Done():
			}
			return timer
		})
	}()
	defer func() {
		cancel()
		<-done
	}()

	seen := make(map[string]bool)
	expect := func(trigger string, at time.Time) {
		t.Helper()
		select {
		case payload := <-delivered:
			if payload.Trigger != trigger || payload.CollectedAt != at.Format(time.RFC3339) || seen[payload.SnapshotID] {
				t.Fatalf("unexpected snapshot: %+v", payload)
			}
			seen[payload.SnapshotID] = true
		case <-ctx.Done():
			t.Fatalf("timed out waiting for %s", trigger)
		}
	}
	change := func() {
		t.Helper()
		select {
		case changes <- struct{}{}:
		case <-ctx.Done():
			t.Fatal("timed out sending a change")
		}
		select {
		case delay := <-timerReady:
			if delay != 30*time.Second {
				t.Fatalf("debounce delay = %s", delay)
			}
		case <-ctx.Done():
			t.Fatal("timed out waiting for the debounce timer")
		}
	}

	expect("startup", start)
	clock.advance(time.Hour)
	ticks <- clock.time()
	expect("scheduled", start.Add(time.Hour))

	change()
	clock.advance(15 * time.Second)
	change()
	// The first event's timer has expired by this point. Only the second
	// event's timer can release a container-change snapshot.
	clock.advance(30 * time.Second)
	expect("containers_changed", start.Add(time.Hour+45*time.Second))

	clock.advance(time.Hour - 45*time.Second)
	ticks <- clock.time()
	expect("scheduled", start.Add(2*time.Hour))
	cancel()
	<-done
	if len(delivered) != 0 {
		t.Fatal("unexpected extra snapshot")
	}
}
