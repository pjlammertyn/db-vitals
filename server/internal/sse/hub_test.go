package sse

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestHubPublishAndMaxClients(t *testing.T) {
	h := NewHub(1)
	ctx, cancel := context.WithCancel(context.Background())
	req := httptest.NewRequest("GET", "/api/v1/targets/t1/stream", nil).WithContext(ctx)
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.ServeHTTP(rec, req, "t1")
	}()
	time.Sleep(25 * time.Millisecond)

	// Second client hits maxClients.
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, httptest.NewRequest("GET", "/api/v1/targets/t1/stream", nil), "t1")
	if rec2.Code != 429 {
		t.Fatalf("expected 429 when max clients reached, got %d", rec2.Code)
	}

	h.Publish("t1", Event{Type: "snapshot", ID: 123, Data: map[string]any{"cpuPct": 42}})
	time.Sleep(25 * time.Millisecond)
	cancel()
	<-done
	if !strings.Contains(rec.Body.String(), "event: snapshot") {
		t.Fatalf("expected snapshot event in SSE body, got %q", rec.Body.String())
	}
}
