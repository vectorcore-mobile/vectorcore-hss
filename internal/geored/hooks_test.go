package geored

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"go.uber.org/zap"
)

// PCRF-5: a gx_session_del from a peer (the CCR-T reached that node) is
// passed to the hook, which aborts the Rx sessions this node holds
// (TS 29.214 §4.4.6.1).
func TestGxSessionDelFromPeerCallsHook(t *testing.T) {
	store := newNode(t, "b", 1)
	hooks := &Hooks{}
	var got []string
	hooks.OnGxSessionDeleted(func(id string) { got = append(got, id) })

	body, _ := json.Marshal(Batch{Source: "node-a", Events: []Event{
		newEvent(EventGxSessionDel, PayloadGxSessionDel{PCRFSessionID: "pgw.example;1;2"}),
	}})
	rec := httptest.NewRecorder()
	eventsHandler("node-b", store, zap.NewNop(), hooks)(rec,
		httptest.NewRequest(http.MethodPost, "/geored/v1/events", bytes.NewReader(body)))
	if rec.Code != http.StatusOK {
		t.Fatalf("events: %d", rec.Code)
	}
	if len(got) != 1 || got[0] != "pgw.example;1;2" {
		t.Fatalf("hook got %q, want [pgw.example;1;2]", got)
	}
}

// Without a hook (no Diameter server yet, or nil Hooks) the event is
// still applied.
func TestGxSessionDelWithoutHook(t *testing.T) {
	store := newNode(t, "b", 1)
	e := wire(t, newEvent(EventGxSessionDel, PayloadGxSessionDel{PCRFSessionID: "s"}))
	applyEvent(context.Background(), store, e, zap.NewNop(), nil)
	applyEvent(context.Background(), store, e, zap.NewNop(), &Hooks{})
}
