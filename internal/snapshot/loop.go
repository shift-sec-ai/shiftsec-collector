package snapshot

import (
	"context"
	"log"
	"slices"
	"sync/atomic"
	"time"
)

const (
	scheduleInterval = time.Hour
	debounceDelay    = 30 * time.Second
)

type Loop struct {
	Builder Builder
	Send    func(context.Context, []byte) error
	Logger  *log.Logger

	lastID atomic.Pointer[string]
}

func (l *Loop) LastSnapshotID() *string {
	return l.lastID.Load()
}

// Run queues startup, hourly, and debounced container-change snapshots until cancellation.
func (l *Loop) Run(ctx context.Context, changes <-chan struct{}) {
	ticker := time.NewTicker(scheduleInterval)
	defer ticker.Stop()
	l.run(ctx, changes, ticker.C, time.Now, time.After)
}

func (l *Loop) run(ctx context.Context, changes <-chan struct{}, ticks <-chan time.Time,
	now func() time.Time, after func(time.Duration) <-chan time.Time,
) {
	jobs := make(chan string)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for trigger := range jobs {
			id, err := l.Builder.deliver(ctx, now(), trigger, l.Send)
			if err == nil {
				l.lastID.Store(&id)
			} else if ctx.Err() == nil {
				l.Logger.Printf("Inventory snapshot (%s) failed: %v", trigger, err)
			}
		}
	}()
	defer func() {
		close(jobs)
		<-done
	}()

	// Keep processing events during collection and retries, with at most one
	// pending snapshot per trigger.
	pending := []string{"startup"}
	var debounce <-chan time.Time
	for ctx.Err() == nil {
		var dispatch chan<- string
		var trigger string
		if len(pending) > 0 {
			dispatch, trigger = jobs, pending[0]
		}

		select {
		case <-ctx.Done():
			return
		case dispatch <- trigger:
			pending = pending[1:]
		case <-ticks:
			if !slices.Contains(pending, "scheduled") {
				pending = append(pending, "scheduled")
			}
		case _, ok := <-changes:
			if !ok {
				changes = nil
				continue
			}
			// A new event also supersedes a debounced job still waiting for delivery.
			pending = slices.DeleteFunc(pending, func(trigger string) bool { return trigger == "containers_changed" })
			debounce = after(debounceDelay)
		case <-debounce:
			debounce = nil
			pending = append(pending, "containers_changed")
		}
	}
}
