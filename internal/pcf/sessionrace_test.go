package pcf

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"path"
	"strings"
	"sync"
	"testing"

	"github.com/go-chi/chi/v5"
)

// hookBody runs hook at the second read. sbi.CheckBody makes the first one,
// before the handler; the handler looks up the app session and then reads on.
type hookBody struct {
	*strings.Reader
	reads int
	hook  func()
}

func (b *hookBody) Read(p []byte) (int, error) {
	if b.reads++; b.reads == 1 {
		return b.Reader.Read(p[:1])
	}
	if b.reads == 2 {
		b.hook()
	}
	return b.Reader.Read(p)
}

func patchWithHook(s *Server, id, body string, hook func()) int {
	r := chi.NewRouter()
	s.mountRoutes(r)
	req := httptest.NewRequest(http.MethodPatch, appSessionsPath+"/"+id, &hookBody{Reader: strings.NewReader(body), hook: hook})
	req.Header.Set("Content-Type", "application/merge-patch+json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w.Code
}

// A session that is deleted while it is changed stays deleted.
func TestPatchDuringDelete(t *testing.T) {
	const patch = `{"ascReqData":{"medComponents":{"1":{"medCompN":1,"fStatus":"DISABLED"}}}}`
	for _, what := range []string{"by the AF", "with its PDU session, which came back"} {
		t.Run(what, func(t *testing.T) {
			l, s, _ := newN5LabServer(t)
			policy := l.createSMPolicy(ueA, "ims", "/smf")
			id := l.createAppSession("mo_invite.json")
			l.expectSMF()
			code := patchWithHook(s, id, patch, func() {
				if what == "by the AF" {
					l.deleteAppSession(id)
					l.expectSMF()
					return
				}
				l.deleteSMPolicy(policy)
				mustReceiveCallback(t, l.af)
				l.createSMPolicy(ueA, "ims", "/smf2")
			})
			if code != http.StatusNotFound {
				t.Errorf("PATCH: %d, want 404", code)
			}
			if _, ok := s.getAppSession(id); ok {
				t.Error("the app session is back")
			}
			expectNone(t, l.smf, "SMF")
		})
	}
}

func TestStoreAppSession(t *testing.T) {
	l, s, _ := newN5LabServer(t)
	a := path.Base(l.createSMPolicy(ueA, "ims", "/smf"))
	id := l.createAppSession("mo_invite.json")
	old, _ := s.getAppSession(id)
	changed := *old
	changed.SMPolicyID = "gone"
	if s.storeAppSession(&changed, false) {
		t.Error("moved to a policy that is gone")
	}
	if cur, _ := s.getAppSession(id); cur != old {
		t.Error("not as it was, the deletion of its policy would not find it")
	}
	for policy, want := range map[string]bool{a: true, "gone": false} {
		sess := &appSession{ID: "new-" + policy, SMPolicyID: policy}
		if got := s.storeAppSession(sess, true); got != want {
			t.Errorf("new session: %v, want %v", got, want)
		}
		if _, ok := s.getAppSession(sess.ID); ok != want {
			t.Errorf("new session stored: %v, want %v", ok, want)
		}
	}
}

// Sessions are made while the PDU session ends: each is refused, or its AF is
// told. None is left.
func TestCreateDuringPolicyDelete(t *testing.T) {
	l, s, _ := newN5LabServer(t)
	f, url := startAF(t, smfAnswer{status: http.StatusNoContent})
	l.afURL = url
	body := fmt.Sprintf(`{"ascReqData":{"notifUri":%q,"suppFeat":"0","ueIpv4":%q,"dnn":"ims"}}`, url+"/n5", ueA)
	created := 0
	for range 40 {
		policy := l.createSMPolicy(ueA, "ims", "/smf")
		codes := make([]int, 8)
		var wg sync.WaitGroup
		for i := range codes {
			wg.Go(func() { codes[i], _, _ = l.do(http.MethodPost, appSessionsPath, "application/json", body) })
		}
		l.deleteSMPolicy(policy)
		wg.Wait()
		for _, c := range codes {
			switch c {
			case http.StatusCreated:
				created++
			case http.StatusInternalServerError:
			default:
				t.Fatal(c)
			}
		}
	}
	s.appMu.Lock()
	left := len(s.appSessions)
	s.appMu.Unlock()
	if left != 0 {
		t.Errorf("%d app sessions left without a PDU session", left)
	}
	eventually(t, "each AF is told", func() bool { return f.count() == created })
}
