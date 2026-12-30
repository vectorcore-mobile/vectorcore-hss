package pcf

import (
	"net/http"
	"path"
	"regexp"
	"strings"
	"testing"
)

// The IDs must not be guessable, and must not be used again after a restart:
// the second lab is a PCF that starts with empty stores.
func TestContextIDsAreRandom(t *testing.T) {
	random := regexp.MustCompile(`^[0-9a-f]{32}$`)
	seen := map[string]bool{}
	for _, run := range []string{"first", "restarted"} {
		t.Run(run, func(t *testing.T) {
			l := newN5Lab(t)
			ids := []string{
				path.Base(l.createSMPolicy(ueA, "ims", "/smf")),
				path.Base(l.createSMPolicy(ueB, "ims", "/smf")),
				l.createAppSession("mo_invite.json"),
				l.createAppSession("mo_invite.json"),
			}
			code, hdr, raw := l.do(http.MethodPost, "/npcf-am-policy-control/v1/policies", "application/json", `{}`)
			if code != http.StatusCreated {
				t.Fatalf("AM policy: %d %s", code, raw)
			}
			ids = append(ids, path.Base(hdr.Get("Location")))
			for _, id := range ids {
				if !random.MatchString(id) || seen[id] {
					t.Errorf("context ID %q is not random or was used before", id)
				}
				seen[id] = true
			}
		})
	}
}

// Two PDU sessions with the same address: the newest is bound, also after the
// older one was updated.
func TestN5BindsNewestSMPolicy(t *testing.T) {
	l := newN5Lab(t)
	old := l.createSMPolicy(ueA, "ims", "/old")
	l.createSMPolicy(ueA, "ims", "/new")
	if code, _, raw := l.do(http.MethodPost, strings.TrimPrefix(old, l.pcfURL)+"/update", "application/json", `{}`); code != http.StatusOK {
		t.Fatalf("update: %d %s", code, raw)
	}
	l.expectSMF() // the answer repeated as a notification
	l.createAppSession("mo_invite.json")
	if n := l.expectSMF(); n.path != "/new/update" {
		t.Fatalf("bound to %s, want /new/update", n.path)
	}
}
