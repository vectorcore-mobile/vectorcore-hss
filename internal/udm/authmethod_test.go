package udm

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"

	"github.com/emakeev/milenage"

	"github.com/svinson1121/vectorcore-hss/internal/models"
)

// TS 33.501 §6.1.2 and §6.1.3.1: the UDM chooses the method per subscriber.
func TestAuthenticationMethod(t *testing.T) {
	const snn = "5G:mnc001.mcc001.3gppnetwork.org"
	h, db := newAuthTest(t)
	ask := func() (int, map[string]any) {
		rec := call(h, "POST", "/nudm-ueau/v1/"+authSUPI+"/security-information/generate-auth-data",
			`{"servingNetworkName":"`+snn+`","ausfInstanceId":"11111111-1111-4111-8111-111111111111"}`)
		var out map[string]any
		json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	set := func(v any) {
		if err := db.Model(&models.AUC{}).Where("1 = 1").Update("authentication_method", v).Error; err != nil {
			t.Fatal(err)
		}
	}

	for _, v := range []any{nil, "", "5G_AKA"} {
		set(v)
		code, res := ask()
		av, _ := res["authenticationVector"].(map[string]any)
		if code != 200 || res["authType"] != "5G_AKA" || len(av) != 5 || av["avType"] != "5G_HE_AKA" {
			t.Errorf("%v: %d %v, %d members", v, code, res["authType"], len(av))
		}
	}

	set("EAP_AKA_PRIME")
	code, res := ask()
	av, _ := res["authenticationVector"].(map[string]any)
	if code != 200 || res["authType"] != "EAP_AKA_PRIME" || res["supi"] != authSUPI || len(av) != 6 || av["avType"] != "EAP_AKA_PRIME" {
		t.Fatalf("%d %v %v, %d members", code, res["authType"], res["supi"], len(av))
	}
	b := map[string][]byte{}
	for k, size := range map[string]int{"rand": 16, "xres": 8, "autn": 16, "ckPrime": 16, "ikPrime": 16} {
		v, _ := av[k].(string)
		b[k], _ = hex.DecodeString(v)
		if len(b[k]) != size {
			t.Fatalf("%s has %d bytes", k, len(b[k]))
		}
	}
	if b["autn"][6]&0x80 == 0 {
		t.Error("separation bit is not set")
	}
	k := make([]byte, 16) // Ki and OPc of newAuthTest
	xres, _, err1 := milenage.F2F5(k, b["rand"], k)
	ck, err2 := milenage.F3(k, b["rand"], k)
	ik, err3 := milenage.F4(k, b["rand"], k)
	if err := errors.Join(err1, err2, err3); err != nil {
		t.Fatal(err)
	}
	// TS 33.402 Annex A.2: FC 0x20, P0 the network name, P1 SQN xor AK.
	m := hmac.New(sha256.New, append(ck, ik...))
	m.Write([]byte{0x20})
	m.Write([]byte(snn))
	m.Write([]byte{0, byte(len(snn))})
	m.Write(b["autn"][:6])
	m.Write([]byte{0, 6})
	want := m.Sum(nil)
	if !hmac.Equal(xres, b["xres"]) || !hmac.Equal(want[:16], b["ckPrime"]) || !hmac.Equal(want[16:], b["ikPrime"]) {
		t.Error("XRES, CK' or IK' is wrong")
	}

	set("EAP_TLS")
	if code, res := ask(); code != 500 || res["authenticationVector"] != nil {
		t.Errorf("a method we do not have: %d", code)
	}
}
