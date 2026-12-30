package pcf

import (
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
