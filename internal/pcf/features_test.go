package pcf

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// TS 29.571 §5.2.2 SupportedFeatures: hexadecimal, features 1-4 in the last
// character; TS 29.500 §6.6.2: the common set.
func TestNegotiateFeatures(t *testing.T) {
	for offered, want := range map[string]string{
		"":        "0",
		"0":       "0",
		"2":       "0",  // SponsoredConnectivity only (the Kamailio fixtures)
		"10":      "10", // IMS_SBI
		"50":      "10", // IMS_SBI + ProvAFsignalFlow (vectorcore-IMS, signalling)
		"1F0":     "10",
		"ef":      "0",
		"x10":     "10",
		"40000":   "0",
		"8000000": "8000000", // PatchCorrection
		"FFFFFFF": "8000010",
	} {
		if got := negotiateFeatures(offered, paFeatures); got != want {
			t.Errorf("negotiateFeatures(%q) = %q, want %q", offered, got, want)
		}
	}
}

// secondDialogue is the service information of another forked early
// dialogue: other callee ports and bandwidth.
func secondDialogue(body, bw string) string {
	r := strings.NewReplacer("10.46.0.27 40000", "10.46.0.27 40010", "10.46.0.27 40001", "10.46.0.27 40011",
		`"38 Kbps"`, `"`+bw+`"`)
	return r.Replace(body)
}

func withForkInd(body, ind string) string {
	return strings.Replace(body, `"dnn": "ims",`, `"dnn": "ims", "sipForkInd": `+ind+`,`, 1)
}

// TS 29.514 §4.2.3.16, Annex B.3.1 and B.3.2, with IMS_SBI negotiated.
func TestN5SIPForking(t *testing.T) {
	l := newN5Lab(t)
	l.createSMPolicy(ueA, "ims", "/smf")
	call := strings.Replace(l.fixture("mo_invite.json"), `"suppFeat": "2"`, `"suppFeat": "10"`, 1)

	code, hdr, raw := l.do(http.MethodPost, appSessionsPath, "application/json", call)
	if code != http.StatusCreated {
		t.Fatalf("create: %d %s", code, raw)
	}
	var created appSessionContext
	if err := json.Unmarshal(raw, &created); err != nil || created.AscRespData == nil || created.AscRespData.SuppFeat != "10" {
		t.Fatalf("ascRespData.suppFeat: %s, want \"10\" (IMS_SBI)", raw)
	}
	loc := hdr.Get("Location")
	id := loc[strings.LastIndex(loc, "/")+1:]
	rule := "n5-" + id + "-1"
	l.expectSMF()

	// B.3.1: a second early dialogue adds its flows and the higher QoS.
	two := withForkInd(secondDialogue(call, "64 Kbps"), `"SEVERAL_DIALOGUES"`)
	if code, _, raw := l.do(http.MethodPatch, appSessionsPath+"/"+id, "application/merge-patch+json", two); code != http.StatusOK {
		t.Fatalf("PATCH several: %d %s", code, raw)
	}
	n := l.expectSMF()
	pcc, q := n.SmPolicyDecision.PccRules[rule], n.SmPolicyDecision.QosDecs[rule]
	if pcc == nil || len(pcc.FlowInfos) != 8 {
		t.Fatalf("SEVERAL_DIALOGUES: want both dialogues' 8 flows, got %s", n.raw)
	}
	if q.MaxbrDl != "64 Kbps" || q.GbrUl != "64 Kbps" {
		t.Fatalf("SEVERAL_DIALOGUES: qos %+v, want the higher 64 Kbps", q)
	}

	// Still forking (merge-patch: no sipForkInd, unchanged): the first
	// dialogue again, lower bandwidth, changes nothing.
	if code, _, raw := l.do(http.MethodPatch, appSessionsPath+"/"+id, "application/merge-patch+json",
		strings.Replace(call, `"38 Kbps"`, `"20 Kbps"`, -1)); code != http.StatusOK {
		t.Fatalf("PATCH: %d %s", code, raw)
	}
	expectNone(t, l.smf, "SMF")

	// B.3.2: the final answer (sipForkInd null) keeps only its dialogue.
	final := withForkInd(secondDialogue(call, "30 Kbps"), `null`)
	if code, _, raw := l.do(http.MethodPatch, appSessionsPath+"/"+id, "application/merge-patch+json", final); code != http.StatusOK {
		t.Fatalf("PATCH final: %d %s", code, raw)
	}
	n = l.expectSMF()
	pcc, q = n.SmPolicyDecision.PccRules[rule], n.SmPolicyDecision.QosDecs[rule]
	if pcc == nil || len(pcc.FlowInfos) != 4 || !strings.Contains(pcc.FlowInfos[0].FlowDescription, "40010") {
		t.Fatalf("final answer: want the second dialogue's 4 flows only, got %s", n.raw)
	}
	if q.MaxbrDl != "30 Kbps" {
		t.Fatalf("final answer: qos %+v, want 30 Kbps", q)
	}
}

// Without IMS_SBI (Kamailio offers suppFeat "2"), sipForkInd is not
// applied: TS 29.500 §6.6.2, procedures of a feature "shall only be
// applied if the corresponding feature is supported".
func TestN5SIPForkingNeedsIMSSBI(t *testing.T) {
	l := newN5Lab(t)
	l.createSMPolicy(ueA, "ims", "/smf")
	call := l.fixture("mo_invite.json")
	id := l.createAppSession("mo_invite.json")
	rule := "n5-" + id + "-1"
	l.expectSMF()

	two := withForkInd(secondDialogue(call, "64 Kbps"), `"SEVERAL_DIALOGUES"`)
	if code, _, raw := l.do(http.MethodPatch, appSessionsPath+"/"+id, "application/merge-patch+json", two); code != http.StatusOK {
		t.Fatalf("PATCH: %d %s", code, raw)
	}
	n := l.expectSMF()
	if pcc := n.SmPolicyDecision.PccRules[rule]; pcc == nil || len(pcc.FlowInfos) != 4 {
		t.Fatalf("want the update's 4 flows only, got %s", n.raw)
	}
}

// TS 29.500 §6.6.2: only features that both sides have, and we have none of TS
// 29.512 table 5.8-1. An update has no suppFeat, so there it is ignored.
func TestSMPolicyFeatures(t *testing.T) {
	l := newN5Lab(t)
	for _, offer := range []string{"", `"suppFeat":"",`, `"suppFeat":"0",`, `"suppFeat":"4000000",`, `"suppFeat":"1FFFFFFFFFFFFFFFFFF",`} {
		body := `{` + offer + `"supi":"imsi-001010000000001","pduSessionId":5,"pduSessionType":"IPV4","dnn":"ims","notificationUri":"http://smf.example.org/x","sliceInfo":{"sst":1}}`
		code, hdr, raw := l.do(http.MethodPost, "/npcf-smpolicycontrol/v1/sm-policies", "application/json", body)
		check := func(what string, code, want int, raw []byte) {
			t.Helper()
			var d struct {
				SuppFeat *string `json:"suppFeat"`
			}
			if err := json.Unmarshal(raw, &d); err != nil || code != want || d.SuppFeat == nil || *d.SuppFeat != "0" {
				t.Errorf("%s, offer %q: %d %s", what, offer, code, raw)
			}
		}
		check("create", code, http.StatusCreated, raw)
		loc := strings.TrimPrefix(hdr.Get("Location"), l.pcfURL)
		code, _, raw = l.do(http.MethodPost, loc+"/update", "application/json", `{"suppFeat":"80000"}`)
		check("update", code, http.StatusOK, raw)
		code, _, raw = l.do(http.MethodGet, loc, "", "")
		check("get", code, http.StatusOK, raw)
	}
}
