package pcf

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/svinson1121/vectorcore-hss/internal/config"
	"github.com/svinson1121/vectorcore-hss/internal/sbi"
)

// The headers of the two callbacks, direct and through an SCP: TS 29.500
// §6.10.7, §6.10.2.5, §6.10.3.2 and Annex B.
func TestCallbackHeaders(t *testing.T) {
	for _, mode := range []string{"direct", "scp"} {
		t.Run(mode, func(t *testing.T) {
			l, s, _ := newN5LabServer(t)
			toSMF, toAF := l.smf, l.af
			if mode == "scp" {
				scp := make(chan callbackCapture, 16)
				client, err := sbi.NewClient(config.SBIClientConfig{Mode: "scp", SCPAddress: startCallbackServer(t, scp)})
				if err != nil {
					t.Fatal(err)
				}
				s.sbiClient, toSMF, toAF = client, scp, scp
			}
			check := func(cb callbackCapture, path, callback, root, nfType, service string) {
				t.Helper()
				if mode == "direct" {
					root, nfType, service = "", "", ""
				}
				if cb.Path != path {
					t.Errorf("path %s, want %s", cb.Path, path)
				}
				for name, want := range map[string]string{
					"3gpp-Sbi-Callback":                 callback,
					"3gpp-Sbi-Target-apiRoot":           root,
					"3gpp-Sbi-Discovery-target-nf-type": nfType,
					"3gpp-Sbi-Discovery-service-names":  service,
				} {
					if got := strings.Join(cb.Header.Values(name), ","); got != want {
						t.Errorf("%s %s: %q, want %q", path, name, got, want)
					}
				}
				if !strings.HasPrefix(cb.UserAgent, "PCF-") {
					t.Errorf("User-Agent %q", cb.UserAgent)
				}
			}

			policy := l.createSMPolicy(ueA, "ims", "/smf")
			l.createAppSession("mo_invite.json")
			check(mustReceiveCallback(t, toSMF), "/smf/update", "Npcf_SMPolicyControl_SmPolicyUpdateNotification", l.smfURL, "SMF", "nsmf-pdusession")

			if code, _, raw := l.do(http.MethodPost, strings.TrimPrefix(policy, l.pcfURL)+"/delete", "", ""); code != http.StatusNoContent {
				t.Fatalf("SM policy delete: %d %s", code, raw)
			}
			check(mustReceiveCallback(t, toAF), "/terminate", "Npcf_PolicyAuthorization_terminationRequest", l.afURL, "", "")
			if mode == "scp" {
				expectNone(t, l.smf, "direct SMF")
				expectNone(t, l.af, "direct AF")
			}
		})
	}
}

// Requests that are no callbacks do not have the header.
func TestNoCallbackHeaderOnRequests(t *testing.T) {
	c, err := sbi.NewClient(config.SBIClientConfig{Mode: "scp", SCPAddress: "http://scp.example.org"})
	if err != nil {
		t.Fatal(err)
	}
	req, err := c.NewRequestWithOptions(httptest.NewRequest("GET", "/", nil).Context(), "GET", "http://nrf.example.org/x", nil, sbi.RequestOptions{TargetNFType: "NRF"})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := req.Header[http.CanonicalHeaderKey("3gpp-Sbi-Callback")]; ok {
		t.Error("3gpp-Sbi-Callback on a request")
	}
}
