package app

import (
	"context"
	"sync"
	"time"

	"agent_ssh/internal/telemetry"
)

func monitorTraffic(ctx context.Context, m *telemetry.Metrics, mu *sync.Mutex, status *Status) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	last := time.Now()
	var read, written uint64
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			r, w := m.Read.Load(), m.Written.Load()
			elapsed := now.Sub(last).Seconds()
			mu.Lock()
			status.Metrics.Received = r
			status.Metrics.Sent = w
			status.Metrics.ReceiveRate = float64(r-read) / elapsed
			status.Metrics.SendRate = float64(w-written) / elapsed
			mu.Unlock()
			read, written, last = r, w, now
		}
	}
}
