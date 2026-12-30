package ausf

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

const testSNN = "5G:mnc001.mcc001.3gppnetwork.org"

func mustAdd(t *testing.T, s *contextStore, supi string) *authContext {
	t.Helper()
	c, err := s.add(supi, testSNN, []byte("x"), []byte("k"))
	if err != nil {
		t.Fatalf("add %s: %v", supi, err)
	}
	return c
}

func TestStoreExpiry(t *testing.T) {
	s := newContextStore(30*time.Millisecond, 10)
	lost := mustAdd(t, s, "imsi-001010000000001")
	done := mustAdd(t, s, "imsi-001010000000002")
	done.event.id = "7"
	s.confirmed(done)
	if _, ok := s.get(lost.id); !ok {
		t.Fatal("context missing before its expiry")
	}

	deadline := time.Now().Add(5 * time.Second)
	for {
		_, a := s.get(lost.id)
		_, b := s.get(done.id)
		if !a && !b {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("contexts did not expire")
		}
		time.Sleep(5 * time.Millisecond)
	}
	if r, ok := s.record(done.id); !ok || r.event.id != "7" {
		t.Errorf("the record of a success must outlive the context: %+v %v", r, ok)
	}
	if _, ok := s.record(lost.id); ok {
		t.Error("an unconfirmed context must leave no record")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.byUE) != 1 {
		t.Errorf("UE index has %d entries, want 1", len(s.byUE))
	}
}

func TestStoreLimit(t *testing.T) {
	s := newContextStore(time.Minute, 2)
	mustAdd(t, s, "imsi-001010000000001")
	second := mustAdd(t, s, "imsi-001010000000002")
	if !s.full() {
		t.Error("full() is false at the limit")
	}
	if _, err := s.add("imsi-001010000000003", testSNN, nil, nil); err != errStoreFull {
		t.Errorf("third context: %v, want errStoreFull", err)
	}
	// The same UE again needs no extra place.
	mustAdd(t, s, "imsi-001010000000002")
	if _, ok := s.get(second.id); ok {
		t.Error("the replaced context is still there")
	}
}

func TestStoreOnePerUEAndServingNetwork(t *testing.T) {
	s := newContextStore(time.Minute, 10)
	first := mustAdd(t, s, "imsi-001010000000001")
	s.confirmed(first)
	other, err := s.add("imsi-001010000000001", "5G:mnc002.mcc001.3gppnetwork.org", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	second := mustAdd(t, s, "imsi-001010000000001")
	if first.id == second.id {
		t.Error("ids must differ")
	}
	if _, ok := s.get(first.id); ok {
		t.Error("older context of the same UE and network still there")
	}
	if _, ok := s.record(first.id); ok {
		t.Error("older record of the same UE and network still there")
	}
	if _, ok := s.get(other.id); !ok {
		t.Error("context in another serving network was removed")
	}
	// A late result of the replaced context must not come back.
	s.confirmed(first)
	if _, ok := s.record(first.id); ok {
		t.Error("record stored for a replaced context")
	}
}

func TestStoreRecordLimit(t *testing.T) {
	s := newContextStore(time.Minute, 1000)
	s.maxRecords = 3
	var ids []string
	for i := 0; i < 50; i++ {
		c := mustAdd(t, s, fmt.Sprintf("imsi-0010100000%05d", i))
		s.confirmed(c)
		ids = append(ids, c.id)
	}
	if len(s.records) != 3 || len(s.order) > 22 {
		t.Errorf("%d records, %d in order", len(s.records), len(s.order))
	}
	if _, ok := s.record(ids[49]); !ok {
		t.Error("the newest record was dropped")
	}
	if _, ok := s.record(ids[0]); ok {
		t.Error("the oldest record was kept")
	}
}

func TestStoreConcurrentUse(t *testing.T) {
	const limit = 50
	s := newContextStore(2*time.Millisecond, limit)
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()
			for i := 0; i < 500; i++ {
				c, err := s.add(fmt.Sprintf("imsi-00101%010d", (g*i)%97), testSNN, nil, nil)
				if err != nil {
					continue
				}
				s.get(c.id)
				if i%3 == 0 {
					s.confirmed(c)
					s.record(c.id)
				}
				if i%5 == 0 {
					s.remove(c.id)
				}
				s.mu.Lock()
				if len(s.pending) > limit {
					t.Errorf("%d contexts, limit %d", len(s.pending), limit)
				}
				s.mu.Unlock()
			}
		}(g)
	}
	wg.Wait()
}
