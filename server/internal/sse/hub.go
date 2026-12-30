package sse

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"
)

type Event struct {
	Type string
	ID   int64
	Data any
}

type subscriber struct {
	targetID string
	ch       chan []byte
}

// Hub fans out typed SSE events (snapshot, alarm, collector_status, blocking)
// while enforcing max concurrent clients and 15-second heartbeats.
type Hub struct {
	mu         sync.RWMutex
	maxClients int
	clients    map[*subscriber]struct{}
}

func NewHub(maxClients int) *Hub {
	if maxClients < 1 {
		maxClients = 50
	}
	return &Hub{
		maxClients: maxClients,
		clients:    make(map[*subscriber]struct{}),
	}
}

func (h *Hub) ClientCount() int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.clients)
}

func (h *Hub) Publish(targetID string, ev Event) {
	payload, err := json.Marshal(ev.Data)
	if err != nil {
		return
	}
	if ev.ID == 0 {
		ev.ID = time.Now().UnixMilli()
	}
	frame := []byte(fmt.Sprintf("event: %s\nid: %d\ndata: %s\n\n", ev.Type, ev.ID, payload))

	h.mu.RLock()
	defer h.mu.RUnlock()
	for sub := range h.clients {
		if sub.targetID != "" && targetID != "" && sub.targetID != targetID {
			continue
		}
		select {
		case sub.ch <- frame:
		default:
			// Drop slow client frames rather than blocking collectors.
		}
	}
}

// ServeHTTP streams events to one client until disconnect.
func (h *Hub) ServeHTTP(w http.ResponseWriter, r *http.Request, targetID string) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, `{"error":"streaming unsupported"}`, http.StatusInternalServerError)
		return
	}

	sub := &subscriber{targetID: targetID, ch: make(chan []byte, 64)}
	h.mu.Lock()
	if len(h.clients) >= h.maxClients {
		h.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`{"error":"max SSE clients reached"}`))
		return
	}
	h.clients[sub] = struct{}{}
	h.mu.Unlock()

	defer func() {
		h.mu.Lock()
		delete(h.clients, sub)
		h.mu.Unlock()
	}()

	// Exempt SSE stream from http.Server.WriteTimeout.
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})

	wh := w.Header()
	wh.Set("Content-Type", "text/event-stream")
	wh.Set("Cache-Control", "no-cache, no-transform")
	wh.Set("Connection", "keep-alive")
	wh.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(": connected\n\n"))
	flusher.Flush()

	ping := time.NewTicker(15 * time.Second)
	defer ping.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case msg := <-sub.ch:
			if _, err := w.Write(msg); err != nil {
				return
			}
			flusher.Flush()
		case <-ping.C:
			if _, err := w.Write([]byte(": ping\n\n")); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}
