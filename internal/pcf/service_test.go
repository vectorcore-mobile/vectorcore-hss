package pcf

import (
	"fmt"
	"maps"
	"net/http"
	"strings"
	"testing"
)

// vcCall is the body of a P-CSCF that sends RTP and RTCP as flows 1 and 2 of
// the component, like vectorcore-IMS. media and rtp are extra attributes of
// the component and of the RTP flow, rtcp of the RTCP flow.
func (l *n5Lab) vcCall(media, rtp, rtcp string) string {
	return `{"ascReqData":{"notifUri":"` + l.afURL + `/af","suppFeat":"10","ueIpv4":"` + ueA + `","medComponents":{"1":{
		"medCompN":1,"medType":"AUDIO"` + media + `,"medSubComps":{
		"1":{"fNum":1` + rtp + `,"fDescs":["permit in 17 from 10.46.0.26 50000 to 192.0.2.10 40000","permit out 17 from 192.0.2.10 40000 to 10.46.0.26 50000"]},
		"2":{"fNum":2,"flowUsage":"RTCP"` + rtcp + `,"fDescs":["permit in 17 from 10.46.0.26 50001 to 192.0.2.10 40001","permit out 17 from 192.0.2.10 40001 to 10.46.0.26 50001"]}}}}}}`
}

func (l *n5Lab) create(body string) string {
	l.t.Helper()
	code, hdr, raw := l.do(http.MethodPost, appSessionsPath, "application/json", body)
	if code != http.StatusCreated {
		l.t.Fatalf("create: %d %s", code, raw)
	}
	loc := hdr.Get("Location")
	return loc[strings.LastIndex(loc, "/")+1:]
}

func (l *n5Lab) patch(id, body string) {
	l.t.Helper()
	if code, _, raw := l.do(http.MethodPatch, appSessionsPath+"/"+id, "application/merge-patch+json", body); code != http.StatusOK {
		l.t.Fatalf("PATCH: %d %s", code, raw)
	}
}

// TS 29.513 tables 7.3.3-1 and 7.3.3-2. The rates are worked out by hand.
func TestN5BandwidthPerFlow(t *testing.T) {
	const bw = `,"marBwDl":"40000 bps","marBwUl":"60000 bps"`
	for name, c := range map[string]struct{ media, rtp, rtcp, dl, ul string }{
		"RTCP is 5% of the media":      {bw, "", "", "42 Kbps", "63 Kbps"},
		"rrBw and rsBw":                {bw + `,"rrBw":"3 Kbps","rsBw":"1 Kbps"`, "", "", "44 Kbps", "64 Kbps"},
		"rrBw and rsBw of 0":           {bw + `,"rrBw":"0 bps","rsBw":"0 bps"`, "", "", "40 Kbps", "60 Kbps"},
		"rsBw only, higher than 5%":    {bw + `,"rsBw":"2500 bps"`, "", "", "42500 bps", "63 Kbps"},
		"the flow before the media":    {bw, `,"marBwDl":"20 Kbps"`, "", "22 Kbps", "63 Kbps"},
		"RTCP with a rate of its own":  {bw + `,"rrBw":"3 Kbps","rsBw":"1 Kbps"`, "", `,"marBwDl":"5 Kbps"`, "45 Kbps", "64 Kbps"},
		"none: the operator's, capped": {"", "", "", "128 Kbps", "128 Kbps"},
		"more than the operator's":     {`,"marBwDl":"1 Gbps","marBwUl":"10 Kbps"`, "", "", "128 Kbps", "10500 bps"},
	} {
		t.Run(strings.NewReplacer(" ", "_", "%", "").Replace(name), func(t *testing.T) {
			l := newN5Lab(t)
			l.createSMPolicy(ueA, "ims", "/smf")
			id := l.create(l.vcCall(c.media, c.rtp, c.rtcp))
			q := l.expectSMF().SmPolicyDecision.QosDecs["n5-"+id+"-1"]
			if q == nil || q.MaxbrDl != c.dl || q.MaxbrUl != c.ul || q.GbrDl != c.dl || q.GbrUl != c.ul {
				t.Fatalf("qos %+v, want DL %s, UL %s", q, c.dl, c.ul)
			}
		})
	}
}

// Annex B.3.1: the highest rate of each flow, not the sum of the dialogues.
func TestN5ForkedBandwidth(t *testing.T) {
	l := newN5Lab(t)
	l.createSMPolicy(ueA, "ims", "/smf")
	id := l.create(l.vcCall(`,"marBwDl":"40 Kbps","marBwUl":"20 Kbps"`, "", ""))
	l.expectSMF()
	two := strings.Replace(l.vcCall(`,"marBwDl":"20 Kbps","marBwUl":"60 Kbps"`, "", ""), `"ascReqData":{`, `"ascReqData":{"sipForkInd":"SEVERAL_DIALOGUES",`, 1)
	l.patch(id, strings.ReplaceAll(two, "192.0.2.10", "192.0.2.11"))
	n := l.expectSMF()
	rule := "n5-" + id + "-1"
	if q := n.SmPolicyDecision.QosDecs[rule]; q == nil || q.MaxbrDl != "42 Kbps" || q.MaxbrUl != "63 Kbps" {
		t.Fatalf("qos %+v, want DL 42 Kbps, UL 63 Kbps", q)
	}
	if f := n.SmPolicyDecision.PccRules[rule].FlowInfos; len(f) != 8 {
		t.Fatalf("flows of both dialogues: got %d", len(f))
	}
}

func TestN5BadBandwidth(t *testing.T) {
	l := newN5Lab(t)
	l.createSMPolicy(ueA, "ims", "/smf")
	if code, _, raw := l.do(http.MethodPost, appSessionsPath, "application/json", l.vcCall(`,"rrBw":"fast"`, "", "")); code != http.StatusBadRequest {
		t.Fatalf("got %d %s, want 400", code, raw)
	}
}

// gateList is the gates of a notification: rule name without "n5-<id>-",
// status and number of filters; "removed" for a rule set to null.
func gateList(t *testing.T, id string, n smfNotify) map[string]string {
	t.Helper()
	out := map[string]string{}
	for k, pcc := range n.SmPolicyDecision.PccRules {
		name := strings.TrimPrefix(k, "n5-"+id+"-")
		tc, sent := n.SmPolicyDecision.TraffContDecs[k]
		if !sent {
			t.Errorf("rule %s without traffic control data", name)
			continue
		}
		if pcc == nil {
			if tc != nil {
				t.Errorf("rule %s removed, its traffic control data not", name)
			}
			out[name] = "removed"
			continue
		}
		if tc == nil || len(pcc.RefTcData) != 1 || pcc.RefTcData[0] != tc.TcID {
			t.Fatalf("rule %s: refTcData %v, traffic control data %+v", name, pcc.RefTcData, tc)
		}
		out[name] = fmt.Sprintf("%s %d", tc.FlowStatus, len(pcc.FlowInfos))
	}
	return out
}

func (l *n5Lab) expectGates(id string, want map[string]string) smfNotify {
	l.t.Helper()
	n := l.expectSMF()
	if got := gateList(l.t, id, n); !maps.Equal(got, want) {
		l.t.Fatalf("gates %v, want %v", got, want)
	}
	return n
}

// TS 29.514 §4.2.2.3, §4.2.3.3 and TS 29.512 §4.2.6.2.2: hold and resume.
func TestN5Gates(t *testing.T) {
	const bw = `,"marBwDl":"40 Kbps","marBwUl":"40 Kbps"`
	l := newN5Lab(t)
	smPolicy := l.createSMPolicy(ueA, "ims", "/smf")
	id := l.create(l.vcCall(bw+`,"fStatus":"ENABLED-DOWNLINK"`, "", ""))
	n := l.expectGates(id, map[string]string{"1": "ENABLED-DOWNLINK 2", "1-2": "ENABLED 2"})
	media, rtcp := n.SmPolicyDecision.QosDecs["n5-"+id+"-1"], n.SmPolicyDecision.QosDecs["n5-"+id+"-1-2"]
	if media.MaxbrDl != "40 Kbps" || rtcp.MaxbrDl != "2 Kbps" || *rtcp.Var5qi != *media.Var5qi || *rtcp.Arp != *media.Arp {
		t.Fatalf("media %+v, RTCP %+v: want 40 and 2 Kbps with the same 5QI and ARP", media, rtcp)
	}

	l.patch(id, l.vcCall(bw+`,"fStatus":"ENABLED"`, "", ""))
	l.expectGates(id, map[string]string{"1": "ENABLED 4", "1-2": "removed"})
	l.patch(id, l.vcCall(bw+`,"fStatus":"DISABLED"`, "", ""))
	l.expectGates(id, map[string]string{"1": "DISABLED 2", "1-2": "ENABLED 2"})
	if _, _, raw := l.do(http.MethodGet, strings.TrimPrefix(smPolicy, l.pcfURL), "", ""); !strings.Contains(string(raw), `"flowStatus":"DISABLED"`) {
		t.Errorf("GET SM policy without the gate: %s", raw)
	}
	// The subcomponent's status goes before the component's (§5.6.2.7).
	l.patch(id, l.vcCall(bw+`,"fStatus":"DISABLED"`, `,"fStatus":"ENABLED-UPLINK"`, ""))
	l.expectGates(id, map[string]string{"1": "ENABLED-UPLINK 2"})
	// It stays until it is set to null (RFC 7396): only RTCP is removed.
	l.patch(id, l.vcCall(bw+`,"fStatus":"REMOVED"`, "", ""))
	l.expectGates(id, map[string]string{"1-2": "removed"})
	l.patch(id, l.vcCall(bw+`,"fStatus":"REMOVED"`, `,"fStatus":null`, ""))
	l.expectGates(id, map[string]string{"1": "removed"})
}

// RTCP removed on its own (§5.6.3.12), as for multiplexed RTP and RTCP.
func TestN5RemovedRTCP(t *testing.T) {
	l := newN5Lab(t)
	l.createSMPolicy(ueA, "ims", "/smf")
	id := l.create(l.vcCall(`,"marBwDl":"40 Kbps"`, "", `,"fStatus":"REMOVED"`))
	n := l.expectGates(id, map[string]string{"1": "ENABLED 2"})
	if q := n.SmPolicyDecision.QosDecs["n5-"+id+"-1"]; q.MaxbrDl != "40 Kbps" {
		t.Fatalf("qos %+v, want 40 Kbps without RTCP", q)
	}
}

// Annex B.3.1 and B.3.2: while forking a gate that was open stays open and a
// removed component stays; the final answer decides.
func TestN5ForkedGates(t *testing.T) {
	forked := func(body, ind string) string {
		return strings.Replace(body, `"ascReqData":{`, `"ascReqData":{"sipForkInd":`+ind+`,`, 1)
	}
	l := newN5Lab(t)
	l.createSMPolicy(ueA, "ims", "/smf")
	id := l.create(l.vcCall(`,"fStatus":"ENABLED-DOWNLINK"`, "", ""))
	l.expectGates(id, map[string]string{"1": "ENABLED-DOWNLINK 2", "1-2": "ENABLED 2"})
	for _, status := range []string{"DISABLED", "REMOVED"} {
		l.patch(id, forked(l.vcCall(`,"fStatus":"`+status+`"`, "", ""), `"SEVERAL_DIALOGUES"`))
		expectNone(t, l.smf, "SMF")
	}
	l.patch(id, forked(l.vcCall(`,"fStatus":"ENABLED-UPLINK"`, "", ""), `"SEVERAL_DIALOGUES"`))
	l.expectGates(id, map[string]string{"1": "ENABLED 4", "1-2": "removed"})
	l.patch(id, forked(l.vcCall(`,"fStatus":"DISABLED"`, "", ""), `null`))
	l.expectGates(id, map[string]string{"1": "DISABLED 2", "1-2": "ENABLED 2"})
}
