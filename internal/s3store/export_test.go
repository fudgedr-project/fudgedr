package s3store

import (
	"context"
	"net/http"
	"time"
)

// HeartbeatTicker is a test-visible alias for the heartbeat ticker abstraction.
type HeartbeatTicker = heartbeatTicker

func HTTPTransportForTest(store *Store) *http.Transport {
	if store == nil || store.client == nil {
		return nil
	}
	client, ok := store.client.Options().HTTPClient.(*http.Client)
	if !ok {
		return nil
	}
	transport, _ := client.Transport.(*http.Transport)
	return transport
}

// SetHeartbeatHooksForTest replaces heartbeat ticker and backoff hooks until restore is called.
func SetHeartbeatHooksForTest(ticker func(time.Duration) HeartbeatTicker, sleep func(context.Context, time.Duration) bool) func() {
	oldTicker, oldSleep := newHeartbeatTicker, heartbeatBackoff
	if ticker != nil {
		newHeartbeatTicker = ticker
	}
	if sleep != nil {
		heartbeatBackoff = sleep
	}
	return func() {
		newHeartbeatTicker = oldTicker
		heartbeatBackoff = oldSleep
	}
}
