package gx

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

// sessionOnlyDict knows only Session-Id, CC-Request-Type and
// CC-Request-Number, so that Unmarshal of a CCR fails (go-diameter fails only
// when a field's AVP name is not in the dictionary).
const sessionOnlyDict = `<?xml version="1.0" encoding="UTF-8"?>
<diameter>
  <application id="0">
    <avp name="Session-Id" code="263" must="M" may="P" must-not="V" may-encrypt="Y">
      <data type="UTF8String"/>
    </avp>
    <avp name="CC-Request-Number" code="415" must="M" may="P" must-not="V" may-encrypt="Y">
      <data type="Unsigned32"/>
    </avp>
    <avp name="CC-Request-Type" code="416" must="M" may="P" must-not="V" may-encrypt="Y">
      <data type="Enumerated"/>
    </avp>
  </application>
</diameter>`

// HSS-12: a CCR the PCRF cannot read gets DIAMETER_UNABLE_TO_COMPLY (5012) in
// Result-Code (RFC 6733 §7.1.5), not in Experimental-Result, in a CCA with
// the request's Session-Id (RFC 6733 §6.2), Auth-Application-Id,
// CC-Request-Type and CC-Request-Number (TS 29.212 §5.6.3).
func TestGxUnreadableCCRIsUnableToComplyInResultCode(t *testing.T) {
	loadGxTestDicts(t)
	p, err := dict.NewParser()
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Load(strings.NewReader(sessionOnlyDict)); err != nil {
		t.Fatal(err)
	}
	h := NewHandlers(&config.Config{}, nil, zap.NewNop(), nil)

	req := diam.NewRequest(diam.CreditControl, AppIDGx, p)
	req.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("pgw;1;unreadable"))
	req.NewAVP(avpCCRequestType, avp.Mbit, 0, datatype.Enumerated(CCRequestTypeUpdate))
	req.NewAVP(avpCCRequestNumber, avp.Mbit, 0, datatype.Unsigned32(7))
	ans, err := h.CCR(nil, req)
	if err == nil {
		t.Fatal("Unmarshal did not fail; the test does not reach the error path")
	}
	// Read the answer as the PCEF would, with the full dictionary.
	b, err := ans.Serialize()
	if err != nil {
		t.Fatal(err)
	}
	if ans, err = diam.ReadMessage(bytes.NewReader(b), dict.Default); err != nil {
		t.Fatal(err)
	}

	if a, _ := ans.FindAVP(avp.ExperimentalResult, 0); a != nil {
		t.Fatalf("Experimental-Result present: %v", a.Data)
	}
	want := map[uint32]datatype.Type{
		avp.ResultCode:        datatype.Unsigned32(diam.UnableToComply),
		avp.SessionID:         datatype.UTF8String("pgw;1;unreadable"),
		avp.AuthApplicationID: datatype.Unsigned32(AppIDGx),
		avpCCRequestType:      datatype.Enumerated(CCRequestTypeUpdate),
		avpCCRequestNumber:    datatype.Unsigned32(7),
	}
	for code, v := range want {
		a, err := ans.FindAVP(code, 0)
		if err != nil || a == nil {
			t.Fatalf("AVP %d missing", code)
		}
		if a.Data != v {
			t.Fatalf("AVP %d = %v, want %v", code, a.Data, v)
		}
	}
}
