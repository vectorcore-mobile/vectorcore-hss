package ausf

// EAP-AKA' with a UE side that shares no code with the server side: it makes and
// reads the packets, and calculates the keys, on its own.

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/emakeev/milenage"

	"github.com/svinson1121/vectorcore-hss/internal/models"
)

// RFC 5448 Appendix C case 1.
const (
	testRES     = "28d7b0f2a2ec3de5"
	testCKPrime = "0093962d0dd84aa5684b045c9edffa04"
	testIKPrime = "ccfc230ca74fcc96c0a5d61164f5a76c"
)

func goodEAPVector() string {
	return `{"authType":"EAP_AKA_PRIME","supi":"` + testSUPI + `","authenticationVector":{"avType":"EAP_AKA_PRIME","rand":"` + testRAND +
		`","autn":"` + testAUTN + `","xres":"` + testRES + `","ckPrime":"` + testCKPrime + `","ikPrime":"` + testIKPrime + `"}}`
}

func newEAPE2E(t *testing.T) *e2e {
	t.Helper()
	e := newE2E(t)
	e.setMethod("EAP_AKA_PRIME")
	return e
}

func (e *e2e) setMethod(m string) {
	e.t.Helper()
	if err := e.db.Model(&models.AUC{}).Where("1 = 1").Update("authentication_method", m).Error; err != nil {
		e.t.Fatal(err)
	}
	e.store.InvalidateCache("001010000000001")
}

// eapUE is the UE side of one EAP session.
type eapUE struct {
	e          *e2e
	href       string
	id         byte
	rand, autn []byte
	res, kAut  []byte
	kseaf      []byte
	sqn        uint64
}

func (e *e2e) startEAP(ue string) *eapUE {
	e.t.Helper()
	code, h, res := e.call("POST", e.ausf.URL+"/nausf-auth/v1/ue-authentications", map[string]any{"supiOrSuci": ue, "servingNetworkName": testSNN})
	if code != 201 || res["authType"] != "EAP_AKA_PRIME" || h.Get("Content-Type") != "application/3gppHal+json" {
		e.t.Fatalf("%s: %d %v %s", ue, code, res["authType"], h.Get("Content-Type"))
	}
	links := res["_links"].(map[string]any)
	u := &eapUE{e: e, href: links["eap-session"].(map[string]any)["href"].(string)}
	if len(links) != 1 || u.href != h.Get("Location")+"/eap-session" {
		e.t.Errorf("links %v", links)
	}
	u.receive(res["5gAuthData"], ue)
	return u
}

// receive is what a UE does with an EAP-Request/AKA'-Challenge.
func (u *eapUE) receive(payload any, ue string) {
	t := u.e.t
	t.Helper()
	p, err := base64.StdEncoding.DecodeString(payload.(string))
	if err != nil || len(p) < 8 || p[0] != 1 || int(p[2])<<8|int(p[3]) != len(p) || p[4] != 50 || p[5] != 1 {
		t.Fatalf("not a challenge: %x %v", p, err)
	}
	u.id = p[1]
	at := map[byte][]byte{}
	macAt := 0
	for i := 8; i < len(p); i += 4 * int(p[i+1]) {
		at[p[i]] = p[i+2 : i+4*int(p[i+1])]
		if p[i] == 11 {
			macAt = i + 4
		}
	}
	u.rand, u.autn = at[1][2:], at[2][2:]
	if n := int(at[23][0])<<8 | int(at[23][1]); string(at[23][2:2+n]) != testSNN {
		t.Errorf("network name %q", at[23][2:2+n])
	}
	if !bytes.Equal(at[24], []byte{0, 1}) {
		t.Errorf("AT_KDF %x", at[24])
	}

	k, opc := unhex(t, e2eK), unhex(t, e2eOPc)
	res, ak, err1 := milenage.F2F5(k, u.rand, opc)
	ck, err2 := milenage.F3(k, u.rand, opc)
	ik, err3 := milenage.F4(k, u.rand, opc)
	if err := errors.Join(err1, err2, err3); err != nil {
		t.Fatal(err)
	}
	sqn := make([]byte, 8)
	for i := 0; i < 6; i++ {
		sqn[2+i] = u.autn[i] ^ ak[i]
	}
	macA, _, err := milenage.F1(k, sqn[2:], u.rand, opc, u.autn[6:8])
	if err != nil || !bytes.Equal(macA, u.autn[8:]) || u.autn[6]&0x80 == 0 {
		t.Fatal("UE: AUTN is wrong")
	}
	u.sqn = binary.BigEndian.Uint64(sqn)
	prime := ueKDF(append(ck, ik...), 0x20, []byte(testSNN), u.autn[:6])
	imsi := "001010000000001"
	if strings.Contains(ue, "274") {
		imsi = suciIMSI
	}
	var mk, last []byte
	for n := byte(1); len(mk) < 208; n++ {
		m := hmac.New(sha256.New, append(append([]byte{}, prime[16:]...), prime[:16]...))
		m.Write(last)
		m.Write([]byte("EAP-AKA'" + imsi))
		m.Write([]byte{n})
		last = m.Sum(nil)
		mk = append(mk, last...)
	}
	u.res, u.kAut, u.kseaf = res, mk[16:48], ueKDF(mk[144:176], 0x6C, []byte(testSNN))

	got := append([]byte{}, p[macAt:macAt+16]...)
	clear(p[macAt : macAt+16])
	if m := hmac.New(sha256.New, u.kAut); true {
		m.Write(p)
		if !bytes.Equal(m.Sum(nil)[:16], got) {
			t.Fatal("UE: AT_MAC is wrong")
		}
	}
}

// packet is an EAP-Response/AKA', with a MAC if withMAC.
func (u *eapUE) packet(subtype byte, withMAC bool, attributes ...byte) []byte {
	p := append([]byte{2, u.id, 0, 0, 50, subtype, 0, 0}, attributes...)
	if withMAC {
		p = append(p, 11, 5, 0, 0)
		p = append(p, make([]byte, 16)...)
	}
	p[3] = byte(len(p))
	if withMAC {
		m := hmac.New(sha256.New, u.kAut)
		m.Write(p)
		copy(p[len(p)-16:], m.Sum(nil))
	}
	return p
}

func (u *eapUE) good() []byte {
	return u.packet(1, true, append([]byte{3, 3, 0, 64}, u.res...)...)
}

func (u *eapUE) post(payload []byte) (int, http.Header, map[string]any) {
	var v any
	if payload != nil {
		v = base64.StdEncoding.EncodeToString(payload)
	}
	return u.e.call("POST", u.href, map[string]any{"eapPayload": v})
}

// want posts and checks result and packet: the code of a Success or Failure, or
// the subtype of a new request.
func (u *eapUE) want(what string, payload []byte, result string, code, subtype byte) map[string]any {
	t := u.e.t
	t.Helper()
	status, h, res := u.post(payload)
	s, _ := res["eapPayload"].(string)
	p, err := base64.StdEncoding.DecodeString(s)
	if status != 200 || res["authResult"] != "AUTHENTICATION_"+result || err != nil || len(p) < 4 {
		t.Fatalf("%s: %d %v %v", what, status, res["authResult"], res["cause"])
	}
	ctype, members := "application/json", 2
	if result == "ONGOING" {
		ctype, members = "application/3gppHal+json", 3
		if href := res["_links"].(map[string]any)["eap-session"].(map[string]any)["href"]; href != u.href {
			t.Errorf("%s: link %v", what, href)
		}
		if len(p) < 8 || p[1] != u.id+1 || p[5] != subtype {
			t.Fatalf("%s: request %x after identifier %d", what, p, u.id)
		}
	} else if p[1] != u.id || len(p) != 4 {
		t.Errorf("%s: %x for identifier %d", what, p, u.id)
	}
	if result == "SUCCESS" {
		members = len(res) // checked by the caller
	}
	if p[0] != code || h.Get("Content-Type") != ctype || len(res) != members {
		t.Errorf("%s: EAP code %d, %s, %d members", what, p[0], h.Get("Content-Type"), len(res))
	}
	return res
}

// notified expects the general failure notification and answers it.
func (u *eapUE) notified(what string, payload []byte) {
	u.e.t.Helper()
	res := u.want(what, payload, "ONGOING", 1, 12)
	if p, _ := base64.StdEncoding.DecodeString(res["eapPayload"].(string)); !bytes.Equal(p[8:], []byte{12, 1, 0x40, 0}) {
		u.e.t.Errorf("%s: notification %x", what, p)
	}
	u.id++
	u.want(what+", after the notification", u.packet(12, false), "FAILURE", 4, 0)
}

func (e *e2e) wantEvents(what string, want ...string) {
	e.t.Helper()
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.events) != len(want) {
		e.t.Fatalf("%s: events %q", what, e.events)
	}
	for i, w := range want {
		if !strings.Contains(e.events[i], w) || !strings.Contains(e.events[i], `"authType":"EAP_AKA_PRIME"`) {
			e.t.Errorf("%s: event %q, want %q", what, e.events[i], w)
		}
	}
	e.events = nil
}

func TestEAPSuccess(t *testing.T) {
	e := newEAPE2E(t)
	for name, c := range map[string]struct{ ue, supi string }{
		"SUPI":             {testSUPI, ""}, // no SUPI in the answer then
		"null scheme SUCI": {testSUCI, testSUPI},
		"profile A SUCI":   {"suci-0-274-012-0-1-27-" + profileAOut, "imsi-" + suciIMSI},
	} {
		u := e.startEAP(c.ue)
		good := u.good()
		check := func() {
			res := u.want(name, good, "SUCCESS", 3, 0)
			supi, _ := res["supi"].(string)
			if supi != c.supi || res["kSeaf"] != hex.EncodeToString(u.kseaf) {
				t.Errorf("%s: SUPI %q, or a wrong KSEAF", name, supi)
			}
		}
		check()
		e.wantEvents(name, `"success":true`)
		check() // the same POST again: the same answer, no second report
		e.wantEvents(name)
		if code, _, res := u.post(u.packet(1, false)); code != 404 || res["cause"] != "CONTEXT_NOT_FOUND" {
			t.Errorf("another POST after the end: %d %v", code, res["cause"])
		}
		other := strings.Replace(u.href, "eap-session", "5g-aka-confirmation", 1)
		if code, _, _ := e.call("DELETE", other, nil); code != 404 {
			t.Errorf("DELETE of a 5g-aka-confirmation: %d", code)
		}
		if code, _, _ := e.call("PUT", other, map[string]any{"resStar": wrong}); code != 404 {
			t.Errorf("PUT of a 5g-aka-confirmation: %d", code)
		}
		if code, _, _ := e.call("DELETE", u.href, nil); code != 204 {
			t.Errorf("DELETE: %d", code)
		}
		e.wantEvents(name, `"authRemovalInd":true`)
		if code, _, _ := e.call("DELETE", u.href, nil); code != 404 {
			t.Errorf("DELETE again: %d", code)
		}
	}
}

func TestEAPFailure(t *testing.T) {
	e := newEAPE2E(t)
	res := func(u *eapUE) []byte { return append([]byte{3, 3, 0, 64}, u.res...) }
	for name, p := range map[string]func(*eapUE) []byte{
		"wrong RES":         func(u *eapUE) []byte { return u.packet(1, true, 3, 3, 0, 64, 1, 2, 3, 4, 5, 6, 7, 8) },
		"no MAC":            func(u *eapUE) []byte { return u.packet(1, false, res(u)...) },
		"wrong MAC":         func(u *eapUE) []byte { p := u.good(); p[len(p)-1] ^= 1; return p },
		"AT_KDF we sent":    func(u *eapUE) []byte { return u.packet(1, true, append(res(u), 24, 1, 0, 1)...) },
		"AT_KDF negotiated": func(u *eapUE) []byte { return u.packet(1, false, 24, 1, 0, 2) },
		"unknown attribute": func(u *eapUE) []byte { return u.packet(1, true, append(res(u), 99, 1, 0, 0)...) },
		"no attributes":     func(u *eapUE) []byte { return []byte{2, u.id, 0, 5, 50} },
		"identity":          func(u *eapUE) []byte { return u.packet(5, false) },
		"notification":      func(u *eapUE) []byte { return u.packet(12, false) },
		"no AUTS":           func(u *eapUE) []byte { return u.packet(4, false) },
	} {
		u := e.startEAP(testSUCI)
		u.notified(name, p(u))
		e.wantEvents(name, `"success":false`) // once
		if code, _, _ := u.post(u.good()); code != 404 {
			t.Errorf("%s: the right answer after the end: %d", name, code)
		}
		if code, _, _ := e.call("DELETE", u.href, nil); code != 204 {
			t.Errorf("%s: DELETE: %d", name, code)
		}
		e.wantEvents(name)
	}
	for name, p := range map[string]func(*eapUE) []byte{
		"authentication reject": func(u *eapUE) []byte { return u.packet(2, false) },
		"client error":          func(u *eapUE) []byte { return u.packet(14, false, 22, 1, 0, 0) },
		"nak":                   func(u *eapUE) []byte { return []byte{2, u.id, 0, 6, 3, 0} },
		"null":                  func(u *eapUE) []byte { return nil },
	} {
		u := e.startEAP(testSUCI)
		u.want(name, p(u), "FAILURE", 4, 0)
		u.want(name+" again", p(u), "FAILURE", 4, 0)
		e.wantEvents(name, `"success":false`)
	}

	// The right answer after the notification does not help.
	u := e.startEAP(testSUCI)
	u.want("wrong", u.packet(1, false), "ONGOING", 1, 12)
	u.id++
	u.want("right after the notification", u.good(), "FAILURE", 4, 0)
}

// What is refused changes nothing: the right answer is still accepted.
func TestEAPBadRequests(t *testing.T) {
	e := newEAPE2E(t)
	u := e.startEAP(testSUCI)
	b64 := base64.StdEncoding.EncodeToString
	other := u.good()
	other[1]++
	md5 := []byte{2, u.id, 0, 5, 4}
	request := u.good()
	request[0] = 1
	for name, c := range map[string]struct {
		body  map[string]any
		cause string
	}{
		"no eapPayload":      {map[string]any{}, "MANDATORY_IE_MISSING"},
		"a number":           {map[string]any{"eapPayload": 1}, "MANDATORY_IE_INCORRECT"},
		"empty":              {map[string]any{"eapPayload": ""}, "MANDATORY_IE_INCORRECT"},
		"not base64":         {map[string]any{"eapPayload": "%"}, "MANDATORY_IE_INCORRECT"},
		"too short":          {map[string]any{"eapPayload": b64([]byte{2, 1})}, "MANDATORY_IE_INCORRECT"},
		"cut off":            {map[string]any{"eapPayload": b64(u.good()[:20])}, "MANDATORY_IE_INCORRECT"},
		"another identifier": {map[string]any{"eapPayload": b64(other)}, "MANDATORY_IE_INCORRECT"},
		"another type":       {map[string]any{"eapPayload": b64(md5)}, "MANDATORY_IE_INCORRECT"},
		"a request":          {map[string]any{"eapPayload": b64(request)}, "MANDATORY_IE_INCORRECT"},
	} {
		code, _, res := e.call("POST", u.href, c.body)
		if code != 400 || res["cause"] != c.cause {
			t.Errorf("%s: %d %v", name, code, res["cause"])
		}
	}
	e.wantEvents("bad requests")
	u.want("good", u.good(), "SUCCESS", 3, 0)

	if code, _, res := e.call("POST", e.ausf.URL+"/nausf-auth/v1/ue-authentications/x/eap-session", map[string]any{"eapPayload": nil}); code != 404 || res["cause"] != "CONTEXT_NOT_FOUND" {
		t.Errorf("unknown context: %d %v", code, res["cause"])
	}
	e.setMethod("5G_AKA")
	c := e.challenge(testSUCI, nil)
	if code, _, _ := e.call("POST", strings.Replace(c.href, "5g-aka-confirmation", "eap-session", 1), map[string]any{"eapPayload": nil}); code != 404 {
		t.Errorf("eap-session of a 5G AKA authentication: %d", code)
	}
	if code, _, _ := e.call("DELETE", strings.Replace(c.href, "5g-aka-confirmation", "eap-session", 1), nil); code != 404 {
		t.Errorf("DELETE of it: %d", code)
	}
	e.confirmOK(c, testSUPI)
}

func (u *eapUE) syncFailure(sqnMS uint64) []byte {
	return u.packet(4, false, append([]byte{4, 4}, u.e.auts(u.rand, sqnMS)...)...)
}

func TestEAPResync(t *testing.T) {
	e := newEAPE2E(t)
	u := e.startEAP(testSUCI)
	sqnMS, first := u.sqn+1<<20, u.syncFailure(u.sqn+1<<20)
	res := u.want("synchronisation failure", first, "ONGOING", 1, 1)
	again := u.want("the same again", first, "ONGOING", 1, 1)
	if res["eapPayload"] != again["eapPayload"] {
		t.Error("the same POST has another answer")
	}
	old := u.good()
	u.receive(res["eapPayload"], testSUCI)
	if u.sqn <= sqnMS {
		t.Errorf("SQN %d after the resynchronisation, the USIM has %d", u.sqn, sqnMS)
	}
	e.checkSQNs(2, u.sqn)
	if code, _, _ := u.post(old); code != 400 {
		t.Errorf("answer to the first challenge: %d", code)
	}
	r := u.want("after it", u.good(), "SUCCESS", 3, 0)
	if r["kSeaf"] != hex.EncodeToString(u.kseaf) {
		t.Error("KSEAF is not that of the second challenge")
	}
	e.wantEvents("resync", `"success":true`)

	// Only once.
	u = e.startEAP(testSUCI)
	u.receive(u.want("first", u.syncFailure(u.sqn+1<<20), "ONGOING", 1, 1)["eapPayload"], testSUCI)
	u.notified("second", u.syncFailure(u.sqn+1<<20))
	e.wantEvents("second", `"success":false`)

	// The operator changes the method in between.
	u = e.startEAP(testSUCI)
	e.setMethod("5G_AKA")
	u.notified("5G AKA now", u.syncFailure(u.sqn+1<<20))
	e.wantEvents("5G AKA now", `"success":false`)
}

// With a UDM that fails: the session stays, and a repeated POST tries again.
func TestEAPUDMFails(t *testing.T) {
	s, f, h, _ := newTestServer(t, testConfig())
	f.eap = true
	rec := do(h, "POST", "/nausf-auth/v1/ue-authentications", infoBody(testSUCI, testSNN))
	var ctx struct {
		Links map[string]link `json:"_links"`
	}
	json.Unmarshal(rec.Body.Bytes(), &ctx)
	href := ctx.Links["eap-session"].Href
	id := href[strings.Index(href, "ue-authentications/")+len("ue-authentications/") : strings.LastIndex(href, "/")]
	path := href[strings.Index(href, "/nausf-auth"):]
	c, ok := s.store.get(id)
	if !ok {
		t.Fatal(rec.Code, rec.Body)
	}
	u := &eapUE{id: c.eap.id(), kAut: c.eap.kAut, res: c.eap.xres}
	post := func(p []byte) (int, string) {
		rec := do(h, "POST", path, `{"eapPayload":"`+base64.StdEncoding.EncodeToString(p)+`"}`)
		return rec.Code, rec.Body.String()
	}

	sync := u.packet(4, false, append([]byte{4, 4}, make([]byte, 14)...)...)
	f.authErr = noAnswer()
	if code, body := post(sync); code != 504 || !strings.Contains(body, "UPSTREAM_SERVER_ERROR") {
		t.Errorf("%d %s", code, body)
	}
	f.authErr = nil
	if code, body := post(sync); code != 200 || !strings.Contains(body, "AUTHENTICATION_ONGOING") {
		t.Errorf("%d %s", code, body)
	}
	last := f.requests[len(f.requests)-1]
	if last.ResynchronizationInfo == nil || last.ResynchronizationInfo.Rand != testRAND || last.ResynchronizationInfo.Auts != strings.Repeat("0", 28) {
		t.Errorf("request %+v", last)
	}

	u.id++
	f.reportErr = noAnswer()
	if code, body := post(u.good()); code != 200 || !strings.Contains(body, "AUTHENTICATION_SUCCESS") {
		t.Errorf("%d %s", code, body)
	}
	f.reportErr = nil
	for range 2 {
		if code, _ := post(u.good()); code != 200 {
			t.Error(code)
		}
	}
	if len(f.reports) != 1 || !f.reports[0].Success || f.reports[0].AuthType != "EAP_AKA_PRIME" {
		t.Errorf("reports %+v", f.reports)
	}
}

func TestEAPNoSecretsInLog(t *testing.T) {
	s, f, h, logs := newTestServer(t, testConfig())
	f.eap = true
	do(h, "POST", "/nausf-auth/v1/ue-authentications", infoBody(testSUCI, testSNN))
	for id, p := range s.store.pending {
		e := p.ctx.eap
		secrets := []string{testRES, testCKPrime, testIKPrime, hex.EncodeToString(e.kAut), hex.EncodeToString(e.kausf)}
		u := &eapUE{id: e.id(), kAut: e.kAut, res: e.xres}
		body := `{"eapPayload":"` + base64.StdEncoding.EncodeToString(u.good()) + `"}`
		rec := do(h, "POST", "/nausf-auth/v1/ue-authentications/"+id+"/eap-session", body)
		var a eapAnswer
		json.Unmarshal(rec.Body.Bytes(), &a)
		if len(a.Kseaf) != 64 {
			t.Fatal(rec.Code, rec.Body)
		}
		if e.kAut != nil || e.xres != nil || e.kausf != nil {
			t.Error("the keys stay after the end")
		}
		for _, l := range logs.All() {
			line, _ := json.Marshal(l.ContextMap())
			for _, x := range append(secrets, a.Kseaf) {
				if strings.Contains(strings.ToLower(string(line)+l.Message), x) {
					t.Errorf("a secret in the log: %s", l.Message)
				}
			}
		}
	}
	if logs.Len() < 2 {
		t.Error("nothing logged")
	}
}
