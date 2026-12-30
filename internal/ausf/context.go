package ausf

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"sync"
	"time"
)

// errStoreFull means the maximum number of authentications in progress is
// reached.
var errStoreFull = errors.New("ausf: too many authentication contexts")

// ueKey identifies the one context a UE may have in a serving network.
type ueKey struct{ supi, snn string }

// authContext is one authentication, from the challenge until its
// result is no longer needed.
type authContext struct {
	id  string
	key ueKey

	// mu serialises the confirmations of this context, so that the second of
	// two gets the stored result of the first.
	mu       sync.Mutex
	xresStar []byte
	kausf    []byte
	eap      *eapSession // nil for 5G AKA
	outcome  outcome
	udm      string      // API root of the UDM that gave the vector
	event    storedEvent // the reported result
	when     time.Time   // time of the authentication, as reported to the UDM
}

type outcome int

const (
	outcomeNone    outcome = iota // no confirmation yet
	outcomeFailed                 // wrong or no answer of the UE
	outcomeMatched                // the answer matched, the UDM does not know it (yet)
	outcomeSuccess                // the answer matched and reported to the UDM
)

// authType is the method of the authentication.
func (c *authContext) authType() string {
	if c.eap != nil {
		return authTypeEAPAKAPrime
	}
	return authType5GAKA
}

// authRecord is what stays of a successful authentication for the later
// removal of its result (TS 29.509 §5.2.2.2.5 and §5.2.2.2.6). It has no keys.
type authRecord struct {
	id       string
	key      ueKey
	authType string
	event    storedEvent
	when     time.Time
}

// contextStore keeps the authentication contexts in memory. An expired
// context is gone: TS 33.501 §6.1.3.2.0 step 11, "If the 5G AV has expired,
// the AUSF may consider the authentication as unsuccessful".
type contextStore struct {
	ttl        time.Duration
	max        int // authentications in progress
	maxRecords int // finished ones

	mu      sync.Mutex
	pending map[string]*pendingEntry
	records map[string]*authRecord
	order   []string // record ids, oldest first; may hold removed ids
	byUE    map[ueKey]string
}

type pendingEntry struct {
	ctx   *authContext
	timer *time.Timer
}

func newContextStore(ttl time.Duration, max int) *contextStore {
	return &contextStore{
		ttl:        ttl,
		max:        max,
		maxRecords: 10 * max,
		pending:    make(map[string]*pendingEntry),
		records:    make(map[string]*authRecord),
		byUE:       make(map[ueKey]string),
	}
}

// full reports whether a new context would be refused. It is checked before
// the UDM is asked for a vector; add checks again.
func (s *contextStore) full() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.pending) >= s.max
}

// add stores a new context and returns it with its random id. TS 29.509
// §5.2.2.2.2 step 2a: "There shall be only one sub-resource
// "5g-aka-confirmation" per UE per Serving Network", §5.2.2.2.3.2 the same for
// "eap-session", so it replaces an earlier context or record of the same SUPI and serving network.
func (s *contextStore) add(supi, snn string, xresStar, kausf []byte) (*authContext, error) {
	id, err := newContextID()
	if err != nil {
		return nil, err
	}
	c := &authContext{id: id, key: ueKey{supi, snn}, xresStar: xresStar, kausf: kausf}

	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.byUE[c.key]
	if _, replaces := s.pending[old]; !replaces && len(s.pending) >= s.max {
		return nil, errStoreFull
	}
	s.removeLocked(old)
	s.pending[id] = &pendingEntry{ctx: c, timer: time.AfterFunc(s.ttl, func() { s.expire(id) })}
	s.byUE[c.key] = id
	return c, nil
}

func (s *contextStore) get(id string) (*authContext, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.pending[id]
	if !ok {
		return nil, false
	}
	return e.ctx, true
}

// confirmed keeps the record of a successful context, for a later removal.
// The context itself stays until it expires, for a repeated confirmation.
func (s *contextStore) confirmed(c *authContext) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.byUE[c.key] != c.id {
		return // replaced by a newer authentication in the meantime
	}
	if _, ok := s.records[c.id]; !ok {
		s.order = append(s.order, c.id)
	}
	s.records[c.id] = &authRecord{id: c.id, key: c.key, authType: c.authType(), event: c.event, when: c.when}
	for len(s.records) > s.maxRecords {
		s.removeLocked(s.order[0])
		s.order = s.order[1:]
	}
	if len(s.order) > 2*s.maxRecords+16 {
		kept := make([]string, 0, len(s.records))
		for _, id := range s.order {
			if _, ok := s.records[id]; ok {
				kept = append(kept, id)
			}
		}
		s.order = kept
	}
}

// record returns the record of a successful authentication.
func (s *contextStore) record(id string) (authRecord, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	r, ok := s.records[id]
	if !ok {
		return authRecord{}, false
	}
	return *r, true
}

func (s *contextStore) remove(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.removeLocked(id)
}

func (s *contextStore) removeLocked(id string) {
	var key ueKey
	if e, ok := s.pending[id]; ok {
		e.timer.Stop()
		key = e.ctx.key
		delete(s.pending, id)
	}
	if r, ok := s.records[id]; ok {
		key = r.key
		delete(s.records, id)
	}
	if s.byUE[key] == id {
		delete(s.byUE, key)
	}
}

// clearKeys drops the contexts of the successful authentications of a UE, with
// their keys, and reports whether it knows any such authentication. The records
// have no keys and stay, for the removal of the result. An authentication that
// is not confirmed yet is not a stale one and goes on.
func (s *contextStore) clearKeys(supi string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	found := false
	for id, r := range s.records {
		if r.key.supi != supi {
			continue
		}
		found = true
		if e, ok := s.pending[id]; ok {
			e.timer.Stop()
			delete(s.pending, id)
		}
	}
	return found
}

// expire drops the context, with its keys. The record of a success stays.
func (s *contextStore) expire(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.pending[id]
	if !ok {
		return
	}
	delete(s.pending, id)
	if _, hasRecord := s.records[id]; !hasRecord && s.byUE[e.ctx.key] == id {
		delete(s.byUE, e.ctx.key)
	}
}

// newContextID returns 128 random bits: knowing the id is what lets a peer
// confirm the authentication.
func newContextID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}
