package rx

import (
	"bytes"
	"strings"
	"testing"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/dict"
	"go.uber.org/zap"

	"github.com/svinson1121/vectorcore-hss/internal/config"
)

// sessionOnlyDict knows Session-Id and nothing else, so that Unmarshal of an
// AAR or STR fails (go-diameter fails only when a field's AVP name is not in
// the dictionary).
const sessionOnlyDict = `<?xml version="1.0" encoding="UTF-8"?>
<diameter>
  <application id="0">
    <avp name="Session-Id" code="263" must="M" may="P" must-not="V" may-encrypt="Y">
      <data type="UTF8String"/>
    </avp>
  </application>
</diameter>`

// HSS-12: a request the PCRF cannot read gets DIAMETER_UNABLE_TO_COMPLY
// (5012) in Result-Code (RFC 6733 §7.1.5), not in Experimental-Result, with
// the request's Session-Id (RFC 6733 §6.2) and Auth-Application-Id (TS
// 29.214 §5.6.2, §5.6.6).
func TestRxUnreadableRequestIsUnableToComplyInResultCode(t *testing.T) {
	loadRxTestDict(t)
	p, err := dict.NewParser()
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Load(strings.NewReader(sessionOnlyDict)); err != nil {
		t.Fatal(err)
	}
	h := NewHandlers(&config.Config{}, nil, zap.NewNop(), nil)
	for name, cmd := range map[string]uint32{"AAR": diam.AA, "STR": diam.SessionTermination} {
		t.Run(name, func(t *testing.T) {
			req := diam.NewRequest(cmd, AppIDRx, p)
			req.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("pcscf;1;unreadable"))
			var ans *diam.Message
			var err error
			if cmd == diam.AA {
				ans, err = h.AAR(nil, req)
			} else {
				ans, err = h.STR(nil, req)
			}
			if err == nil {
				t.Fatal("Unmarshal did not fail; the test does not reach the error path")
			}
			// Read the answer as the AF would, with the full dictionary.
			b, err := ans.Serialize()
			if err != nil {
				t.Fatal(err)
			}
			if ans, err = diam.ReadMessage(bytes.NewReader(b), dict.Default); err != nil {
				t.Fatal(err)
			}
			rc, er := answerCodes(t, ans)
			if rc != diam.UnableToComply || er != 0 {
				t.Fatalf("Result-Code %d, Experimental-Result-Code %d; want Result-Code %d", rc, er, diam.UnableToComply)
			}
			if got := requestSessionID(ans); got != "pcscf;1;unreadable" {
				t.Fatalf("Session-Id %q", got)
			}
		})
	}
}
