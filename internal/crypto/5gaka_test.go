package crypto

import (
	"encoding/hex"
	"testing"
)

// TestFiveGAKAKeyDerivation checks the TS 33.501 Annex A.2, A.4, A.5 and A.6
// derivations. The inputs are TS 35.207 Test Set 1. 3GPP publishes no outputs
// for these; the expected values were calculated separately in Python from the
// formulas in the annex, not with this code.
func TestFiveGAKAKeyDerivation(t *testing.T) {
	const (
		snn          = "5G:mnc001.mcc001.3gppnetwork.org"
		sqnXorAK     = "55f328b43577"
		wantKAUSF    = "474698caf02cc715db2ec0726510cfee6caa5bb1a649cb01224f2e23af94de1b"
		wantXRESStar = "f236a7417272bfb2d66d4d670733b527"
		wantHXRES    = "20a71900b01776bfd773e8c15a825446"
		wantKSEAF    = "8dff166c02edd5b177950d50cdd3fe93756cc53951856a95cb5ee9aabd35e220"
	)
	ck, ik := mustDecodeHex(t, ts1CK), mustDecodeHex(t, ts1IK)
	rand, xres := mustDecodeHex(t, ts1RAND), mustDecodeHex(t, ts1XRES)

	check := func(name string, got []byte, want string) {
		t.Helper()
		if hex.EncodeToString(got) != want {
			t.Errorf("%s: got %x, want %s", name, got, want)
		}
	}
	check("KAUSF", deriveKAUSF(ck, ik, snn, mustDecodeHex(t, sqnXorAK)), wantKAUSF)
	check("XRES*", deriveXRESStar(ck, ik, snn, rand, xres), wantXRESStar)
	check("HXRES*", HXRESStar(rand, mustDecodeHex(t, wantXRESStar)), wantHXRES)
	check("KSEAF", KSEAF(mustDecodeHex(t, wantKAUSF), snn), wantKSEAF)
}
