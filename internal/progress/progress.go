// Package progress tells the user that a long step is still working. It writes
// only when a writer was put in the context, so library and MCP use stay quiet.
package progress

import (
	"context"
	"fmt"
	"io"
	"sync"
	"time"
)

type key struct{}

// writeMu serialises every line written by a step. Steps run side by side,
// and a writer such as a strings.Builder is not safe for concurrent use.
var writeMu sync.Mutex

func emit(w io.Writer, format string, args ...any) {
	writeMu.Lock()
	defer writeMu.Unlock()
	fmt.Fprintf(w, format, args...)
}

// every is how often a running step repeats that it is alive.
var every = 10 * time.Second

// With returns a context whose steps are reported to w.
func With(ctx context.Context, w io.Writer) context.Context {
	return context.WithValue(ctx, key{}, w)
}

// Start announces a step and repeats it while it runs. Call the returned
// function once with the outcome, such as "done" or "failed".
func Start(ctx context.Context, label string) func(outcome string) {
	w, ok := ctx.Value(key{}).(io.Writer)
	if !ok {
		return func(string) {}
	}
	start := time.Now()
	took := func() time.Duration { return time.Since(start).Round(time.Second) }
	emit(w, "%s...\n", label)
	stop, stopped := make(chan struct{}), make(chan struct{})
	tick := time.NewTicker(every)
	go func() {
		defer close(stopped)
		defer tick.Stop()
		for {
			select {
			case <-stop:
				return
			case <-tick.C:
				emit(w, "%s still running (%s)\n", label, took())
			}
		}
	}()
	return func(outcome string) {
		close(stop)
		<-stopped
		emit(w, "%s %s (%s)\n", label, outcome, took())
	}
}
