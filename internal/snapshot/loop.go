package snapshot

import (
	"context"
	"log"
	"sync"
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

// Run starts startup, hourly, and debounced container-change snapshots until cancellation.
func (l *Loop) Run(ctx context.Context, changes <-chan struct{}) {
	ticker := time.NewTicker(scheduleInterval)
	defer ticker.Stop()
	l.run(ctx, changes, ticker.C, time.Now, time.After)
}

func (l *Loop) run(ctx context.Context, changes <-chan struct{}, ticks <-chan time.Time,
	now func() time.Time, after func(time.Duration) <-chan time.Time,
) {
	var snapshots sync.WaitGroup
	defer snapshots.Wait()

	// Each trigger collects and delivers independently so a retry cannot
	// delay collection for a later trigger.
	start := func(trigger string) {
		collectedAt := now()
		snapshots.Add(1)
		go func() {
			defer snapshots.Done()
			id, err := l.Builder.deliver(ctx, collectedAt, trigger, l.Send)
			if err == nil {
				l.lastID.Store(&id)
			} else if ctx.Err() == nil {
				l.Logger.Printf("Inventory snapshot (%s) failed: %v", trigger, err)
			}
		}()
	}

	if ctx.Err() != nil {
		return
	}
	start("startup")
	var debounce <-chan time.Time
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
			return
		case <-ticks:
			start("scheduled")
		case _, ok := <-changes:
			if !ok {
				changes = nil
				continue
			}
			debounce = after(debounceDelay)
		case <-debounce:
			debounce = nil
			start("containers_changed")
		}
	}
}
