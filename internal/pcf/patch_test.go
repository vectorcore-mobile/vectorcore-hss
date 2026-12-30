package pcf

import (
	"encoding/json"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

// The test cases of RFC 7396 Appendix A.
func TestMergePatchRFC7396(t *testing.T) {
	for _, c := range [][3]string{
		{`{"a":"b"}`, `{"a":"c"}`, `{"a":"c"}`},
		{`{"a":"b"}`, `{"b":"c"}`, `{"a":"b","b":"c"}`},
		{`{"a":"b"}`, `{"a":null}`, `{}`},
		{`{"a":"b","b":"c"}`, `{"a":null}`, `{"b":"c"}`},
		{`{"a":["b"]}`, `{"a":"c"}`, `{"a":"c"}`},
		{`{"a":"c"}`, `{"a":["b"]}`, `{"a":["b"]}`},
		{`{"a":{"b":"c"}}`, `{"a":{"b":"d","c":null}}`, `{"a":{"b":"d"}}`},
		{`{"a":[{"b":"c"}]}`, `{"a":[1]}`, `{"a":[1]}`},
		{`["a","b"]`, `["c","d"]`, `["c","d"]`},
		{`{"a":"b"}`, `["c"]`, `["c"]`},
		{`{"a":"foo"}`, `null`, `null`},
		{`{"a":"foo"}`, `"bar"`, `"bar"`},
		{`{"e":null}`, `{"a":1}`, `{"e":null,"a":1}`},
		{`[1,2]`, `{"a":"b","c":null}`, `{"a":"b"}`},
		{`{}`, `{"a":{"bb":{"ccc":null}}}`, `{"a":{"bb":{}}}`},
	} {
		var v [3]any
		for i := range c {
			if err := json.Unmarshal([]byte(c[i]), &v[i]); err != nil {
				t.Fatal(err)
			}
		}
		if got := mergePatch(v[0], v[1]); !reflect.DeepEqual(got, v[2]) {
			t.Errorf("%s patched with %s: got %v, want %s", c[0], c[1], got, c[2])
		}
	}
}

func medPatch(component string) string {
	return `{"ascReqData":{"medComponents":{"1":` + component + `}}}`
}

// TS 29.514 §4.2.3.2: what a PATCH leaves out stays.
func TestN5PartialPatch(t *testing.T) {
	l := newN5Lab(t)
	l.createSMPolicy(ueA, "ims", "/smf")
	id := l.create(l.vcCall(`,"marBwDl":"40 Kbps","marBwUl":"40 Kbps"`, "", ""))
	l.expectSMF()
	rule := "n5-" + id + "-1"

	// Hold with nothing but the status: flows and media type stay.
	l.patch(id, medPatch(`{"medCompN":1,"fStatus":"DISABLED"}`))
	n := l.expectGates(id, map[string]string{"1": "DISABLED 2", "1-2": "ENABLED 2"})
	if q := n.SmPolicyDecision.QosDecs[rule]; q.MaxbrDl != "40 Kbps" {
		t.Fatalf("qos %+v, want the 40 Kbps of the create", q)
	}
	// A null attribute is removed: the default status, and no RTCP flow.
	l.patch(id, medPatch(`{"medCompN":1,"fStatus":null,"marBwDl":"20 Kbps","medSubComps":{"2":null}}`))
	n = l.expectGates(id, map[string]string{"1": "ENABLED 2", "1-2": "removed"})
	if q := n.SmPolicyDecision.QosDecs[rule]; q.MaxbrDl != "20 Kbps" || q.MaxbrUl != "40 Kbps" {
		t.Fatalf("qos %+v, want DL 20 Kbps, UL 40 Kbps", q)
	}
	// Removed flows are gone for later patches (§5.6.3.12).
	l.patch(id, medPatch(`{"medCompN":1,"fStatus":"REMOVED"}`))
	l.expectGates(id, map[string]string{"1": "removed"})
	l.patch(id, medPatch(`{"medCompN":1,"fStatus":"ENABLED"}`))
	expectNone(t, l.smf, "SMF")
}

// §4.2.3.2: "evSubsc" set to null removes the subscription, else it is merged.
func TestN5PatchEventSubscription(t *testing.T) {
	l := newN5Lab(t)
	l.createSMPolicy(ueA, "ims", "/smf")
	id := l.createAppSession("mo_invite.json")
	l.expectSMF()
	stored := func() string {
		_, _, raw := l.do(http.MethodGet, appSessionsPath+"/"+id, "", "")
		var asc appSessionContext
		if err := json.Unmarshal(raw, &asc); err != nil {
			t.Fatal(err)
		}
		return string(asc.AscReqData.EvSubsc)
	}
	l.patch(id, `{"ascReqData":{"evSubsc":{"events":[{"event":"CHARGING_CORRELATION"}]}}}`)
	if got := stored(); got != `{"events":[{"event":"CHARGING_CORRELATION"}]}` {
		t.Fatalf("evSubsc %s", got)
	}
	l.patch(id, `{"ascReqData":{"evSubsc":null}}`)
	if got := stored(); got != "" {
		t.Fatalf("evSubsc %s, want none", got)
	}
	expectNone(t, l.smf, "SMF")
}

// A bad PATCH changes nothing.
func TestN5BadPatch(t *testing.T) {
	l := newN5Lab(t)
	l.createSMPolicy(ueA, "ims", "/smf")
	id := l.create(l.vcCall("", "", ""))
	l.expectSMF()
	_, _, before := l.do(http.MethodGet, appSessionsPath+"/"+id, "", "")
	for _, body := range []string{`{`, `{"ascReqData":{"medComponents":"x"}}`, `{"ascReqData":{"notifUri":null}}`,
		`{"ascReqData":{"sipForkInd":1}}`, medPatch(`{"medCompN":1,"marBwDl":"fast"}`)} {
		if code, _, raw := l.do(http.MethodPatch, appSessionsPath+"/"+id, "application/merge-patch+json", body); code != http.StatusBadRequest {
			t.Errorf("%s: got %d %s, want 400", body, code, raw)
		}
	}
	expectNone(t, l.smf, "SMF")
	if _, _, after := l.do(http.MethodGet, appSessionsPath+"/"+id, "", ""); string(after) != string(before) || !strings.Contains(string(after), "fDescs") {
		t.Errorf("session changed: %s", after)
	}
}
