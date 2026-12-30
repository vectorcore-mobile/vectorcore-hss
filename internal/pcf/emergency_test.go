package pcf

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/svinson1121/vectorcore-hss/internal/config"
	"github.com/svinson1121/vectorcore-hss/internal/models"
)

// newEmergencyLab is a lab with the Emergency DNN "sos": 5QI 5, ARP 2, and a
// PCC rule for the access to the emergency services.
func newEmergencyLab(t *testing.T) *n5Lab {
	t.Helper()
	l, s, db := newN5LabServer(t)
	rule := models.ChargingRule{RuleName: "sos-access", QCI: 5, ARPPriority: 2, Precedence: intPtr(10)}
	mustCreatePCF(t, db, &rule)
	mustCreatePCF(t, db, &models.APN{APN: "sos", APNAMBRDown: 1000000, APNAMBRUp: 1000000, QCI: 5, ARPPriority: 2,
		ARPPreemptionCapability: boolPtr(true), ARPPreemptionVulnerability: boolPtr(false), ChargingRuleList: strPtr("2")})
	s.WithEmergencyDNNs(config.PCRFConfig{EmergencyAPNs: []string{"sos"}}.IsEmergencyAPN)
	return l
}

func boolPtr(v bool) *bool { return &v }

func (l *n5Lab) smPolicy(supi, dnn string) (int, http.Header, []byte) {
	l.t.Helper()
	return l.do(http.MethodPost, "/npcf-smpolicycontrol/v1/sm-policies", "application/json",
		`{"supi":"`+supi+`","dnn":"`+dnn+`","pduSessionId":6,"pduSessionType":"IPV4","sliceInfo":{"sst":1},"ipv4Address":"`+ueA+`","notificationUri":"`+l.smfURL+`/smf",
		"subsSessAmbr":{"uplink":"9 Mbps","downlink":"9 Mbps"},"subsDefQos":{"5qi":9,"arp":{"priorityLevel":15,"preemptCap":"NOT_PREEMPT","preemptVuln":"PREEMPTABLE"}}}`)
}

func withURN(body, urn string) string {
	return strings.Replace(body, `"ascReqData":{`, `"ascReqData":{"servUrn":"`+urn+`",`, 1)
}

// TS 29.512 §4.2.2.9: no subscription check, operator policy only.
func TestSMPolicyEmergencyDNN(t *testing.T) {
	l := newEmergencyLab(t)
	for _, supi := range []string{"imsi-001010000000001", "imsi-001010000000099", "no-supi"} {
		code, _, raw := l.smPolicy(supi, "sos.mnc001.mcc001.gprs")
		if code != http.StatusCreated {
			t.Fatalf("%s: %d %s", supi, code, raw)
		}
		var d smPolicyDecision
		if err := json.Unmarshal(raw, &d); err != nil {
			t.Fatal(err)
		}
		r := d.SessRules[defaultSessRuleID]
		if *r.DefQos.Var5qi != 5 || *r.DefQos.Arp != (arp{2, "MAY_PREEMPT", "NOT_PREEMPTABLE"}) || r.AuthSessAmbr.Uplink != "1 Mbps" {
			t.Errorf("%s: %s, want the APN record's QoS", supi, raw)
		}
		if _, ok := d.PccRules["sos-access"]; !ok {
			t.Errorf("%s: no rule for the emergency services: %s", supi, raw)
		}
	}
	if code, _, _ := l.smPolicy("imsi-001010000000099", "ims"); code == http.StatusCreated {
		t.Error("unknown SUPI accepted on a normal DNN")
	}
}

// TS 29.512 §4.2.3.9.1.
func TestSMPolicyEmergencyRefusesUEResourceRequest(t *testing.T) {
	l := newEmergencyLab(t)
	_, hdr, _ := l.smPolicy("imsi-001010000000099", "sos")
	url := strings.TrimPrefix(hdr.Get("Location"), l.pcfURL) + "/update"
	code, _, raw := l.do(http.MethodPost, url, "application/json", `{"repPolicyCtrlReqTriggers":["RES_MO_RE"]}`)
	if code != http.StatusForbidden || !bytes.Contains(raw, []byte("ERROR_TRAFFIC_MAPPING_INFO_REJECTED")) {
		t.Fatalf("got %d %s", code, raw)
	}
	if code, _, raw := l.do(http.MethodPost, url, "application/json", `{"repPolicyCtrlReqTriggers":["AC_TY_CH"]}`); code != http.StatusOK {
		t.Fatalf("another trigger: %d %s", code, raw)
	}
}

// TS 29.514 §4.2.2.18, Annex B.1.
func TestN5EmergencyCall(t *testing.T) {
	l := newEmergencyLab(t)
	if code, _, raw := l.smPolicy("imsi-001010000000099", "sos"); code != http.StatusCreated {
		t.Fatalf("SM policy: %d %s", code, raw)
	}
	call := l.vcCall("", "", "")
	for _, body := range []string{call, withURN(call, "counseling"), withURN(call, "sosx"), l.fixture("register.json")} {
		body = strings.Replace(body, `"dnn": "ims",`, "", 1)
		code, _, raw := l.do(http.MethodPost, appSessionsPath, "application/json", body)
		if code != http.StatusForbidden || !bytes.Contains(raw, []byte("UNAUTHORIZED_NON_EMERGENCY_SESSION")) {
			t.Errorf("no emergency URN: got %d %s, want 403", code, raw)
		}
	}
	expectNone(t, l.smf, "SMF")
	for _, urn := range []string{"sos", "SOS.police", "urn:service:sos.fire"} {
		id := l.create(withURN(call, urn))
		q := l.expectSMF().SmPolicyDecision.QosDecs["n5-"+id+"-1"]
		if q == nil || *q.Var5qi != 1 || *q.Arp != (arp{2, "MAY_PREEMPT", "NOT_PREEMPTABLE"}) {
			t.Fatalf("%s: qos %+v, want 5QI 1 with the APN record's ARP", urn, q)
		}
		l.patch(id, medPatch(`{"medCompN":1,"fStatus":"DISABLED"}`))
		if q := l.expectSMF().SmPolicyDecision.QosDecs["n5-"+id+"-1"]; q == nil || q.Arp.PriorityLevel != 2 {
			t.Fatalf("%s: qos after the PATCH %+v", urn, q)
		}
	}
}

// On a normal DNN an emergency call keeps the normal priority, as over Rx
// (question 58).
func TestN5EmergencyCallOnNormalDNN(t *testing.T) {
	l := newEmergencyLab(t)
	l.createSMPolicy(ueA, "ims", "/smf")
	id := l.create(withURN(l.vcCall("", "", ""), "sos"))
	if q := l.expectSMF().SmPolicyDecision.QosDecs["n5-"+id+"-1"]; q == nil || q.Arp.PriorityLevel != 14 {
		t.Fatalf("qos %+v, want ARP 14", q)
	}
}
