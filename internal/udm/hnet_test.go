package udm

import (
	"crypto/ecdh"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/svinson1121/vectorcore-hss/internal/config"
)

// Implementers' test data of TS 33.501 Annex C.4.3.1 (Profile A) and C.4.4.1
// (Profile B): IMSI 274012001002086.
const (
	c43Key    = "c53c22208b61860b06c62e5406a7b330c2b577aa5558981510d128247d38bd1d"
	c43Eph    = "b2e92f836055a255837debf850b528997ce0201cb82adfe4be1f587d07d8457d"
	c43Shared = "028ddf890ec83cdf163947ce45f6ec1a0e3070ea5fe57e2b1f05139f3e82422a"
	c43Keys   = "2ba342cabd2b3b1e5e4e890da11b65f6" + "e2622cb0cdd08204e721c8ea9b95a7c6" + "d9846966fb7cf5fcf11266c5957dea60b83fff2b7c940690a4bfe57b1eb52bd2"
	c43Output = c43Eph + "cb02352410" + "cddd9e730ef3fa87"
	c44Key    = "F1AB1074477EBCC7F554EA1C5FC368B1616730155E0041AC447D6301975FECDA"
	c44Eph    = "039AAB8376597021E855679A9778EA0B67396E68C66DF32C0F41E9ACCA2DA9B9D1"
	c44Shared = "6C7E6518980025B982FBB2FF746E3C2E85A196D252099A7AD23EA7B4C0959CAE"
	c44Keys   = "8A65C3AED80295C12BD55087E965702A" + "EF285B4061C3BAEE858AB6EC68487DAE" + "A5EBAC0BC48D9CF7AE5CE39CD840AC6C761AEC04078FAB954D634F923E901C64"
	c44Output = c44Eph + "46A33FC271" + "6AC7DAE96AA30A4D"
)

func fromHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func annexC4Keys(t *testing.T) *HNetKeyStore {
	t.Helper()
	var cfg []config.HNetKeyConfig
	for i, k := range []struct {
		curve ecdh.Curve
		key   string
	}{{ecdh.X25519(), c43Key}, {ecdh.P256(), c44Key}} {
		priv, err := k.curve.NewPrivateKey(fromHex(t, k.key))
		if err != nil {
			t.Fatal(err)
		}
		der, err := x509.MarshalPKCS8PrivateKey(priv)
		if err != nil {
			t.Fatal(err)
		}
		f := filepath.Join(t.TempDir(), "hnet.key")
		if err := os.WriteFile(f, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg = append(cfg, config.HNetKeyConfig{KeyID: i + 1, Scheme: i + 1, KeyFile: f})
	}
	store, err := LoadHNetKeys(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func TestX963KDFAnnexC4(t *testing.T) {
	for _, c := range []struct{ shared, eph, want string }{{c43Shared, c43Eph, c43Keys}, {c44Shared, c44Eph, c44Keys}} {
		if got := hex.EncodeToString(x963KDF(fromHex(t, c.shared), fromHex(t, c.eph), kdfOutLen)); got != strings.ToLower(c.want) {
			t.Errorf("got  %s\nwant %s", got, strings.ToLower(c.want))
		}
	}
}

func TestSUCIAnnexC4(t *testing.T) {
	keys := annexC4Keys(t)
	for name, suci := range map[string]string{
		"null scheme": "suci-0-274-012-0-0-0-001002086",
		"profile A":   "suci-0-274-012-0-1-1-" + c43Output,
		"profile B":   "suci-0-274-012-0-2-2-" + c44Output,
	} {
		if imsi, err := ParseSUPIWithKeys(suci, keys); err != nil || imsi != "274012001002086" {
			t.Errorf("%s: %q %v", name, imsi, err)
		}
	}
	for name, suci := range map[string]string{
		"A, wrong MAC":        "suci-0-274-012-0-1-1-" + c43Output[:len(c43Output)-1] + "0",
		"A, changed MSIN":     "suci-0-274-012-0-1-1-" + strings.Replace(c43Output, "cb02", "cb03", 1),
		"A, too short":        "suci-0-274-012-0-1-1-" + c43Output[:70],
		"B, wrong MAC":        "suci-0-274-012-0-2-2-" + c44Output[:len(c44Output)-1] + "0",
		"B, not a point":      "suci-0-274-012-0-2-2-05" + c44Output[2:],
		"A output with key B": "suci-0-274-012-0-1-2-" + c43Output,
		"unknown key":         "suci-0-274-012-0-1-9-" + c43Output,
	} {
		if imsi, err := ParseSUPIWithKeys(suci, keys); err == nil {
			t.Errorf("%s: accepted as %q", name, imsi)
		}
	}
}

func TestDecodeMSINBCD(t *testing.T) {
	for in, want := range map[string]string{"00012080f6": "001002086", "2143658709": "1234567890"} {
		if got := decodeMSINBCD(fromHex(t, in)); got != want {
			t.Errorf("%s: %q, want %q", in, got, want)
		}
	}
	if err := validateIMSI("00101" + decodeMSINBCD(fromHex(t, "21f3"))); err != nil {
		t.Errorf("filler in the last octet: %v", err)
	}
	if err := validateIMSI("00101" + decodeMSINBCD(fromHex(t, "f121"))); err == nil {
		t.Error("filler before the last octet accepted")
	}
}
