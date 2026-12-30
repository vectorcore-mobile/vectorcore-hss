package ausf

// A simulated AMF and UE against the real AUSF and our real UDM handlers, over
// HTTP/2 on both N12 and N13.

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/emakeev/milenage"
	"github.com/go-chi/chi/v5"
	"go.uber.org/zap"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"

	"github.com/svinson1121/vectorcore-hss/internal/config"
	"github.com/svinson1121/vectorcore-hss/internal/geored"
	"github.com/svinson1121/vectorcore-hss/internal/models"
	pgstore "github.com/svinson1121/vectorcore-hss/internal/repository/postgres"
	"github.com/svinson1121/vectorcore-hss/internal/sbi"
	"github.com/svinson1121/vectorcore-hss/internal/udm"
)

const (
	// TS 35.207 Test Set 1.
	e2eK   = "465b5ce8b199b49faa5f0a2ee238a6bc"
	e2eOPc = "cd63cb71954a9f4e48a5994e37a02baf"

	// TS 33.501 Annex C.4.3.1 and C.4.4.1: IMSI 274012001002086.
	suciIMSI    = "274012001002086"
	profileAKey = "c53c22208b61860b06c62e5406a7b330c2b577aa5558981510d128247d38bd1d"
	profileAOut = "b2e92f836055a255837debf850b528997ce0201cb82adfe4be1f587d07d8457dcb02352410cddd9e730ef3fa87"
	profileBKey = "F1AB1074477EBCC7F554EA1C5FC368B1616730155E0041AC447D6301975FECDA"
	profileBOut = "039AAB8376597021E855679A9778EA0B67396E68C66DF32C0F41E9ACCA2DA9B9D146A33FC2716AC7DAE96AA30A4D"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func hnetKeyFile(t *testing.T, curve ecdh.Curve, key string) string {
	t.Helper()
	priv, err := curve.NewPrivateKey(unhex(t, key))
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
	return f
}

type e2e struct {
	ausfServer *Server
	t          *testing.T
	ausf       *httptest.Server
	db         *gorm.DB
	store      *pgstore.Store

	mu     sync.Mutex
	events []string // auth-events bodies seen by the UDM
	sqns   sqnRecorder
}

// sqnRecorder keeps what the UDM sends to the other GeoRed nodes.
type sqnRecorder struct {
	geored.NoopTypedPublisher
	mu   sync.Mutex
	sent []int64
}

func (r *sqnRecorder) PublishSQNUpdate(_ int, sqn int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.sent = append(r.sent, sqn)
}

// checkSQNs: n values sent so far, the last one being the SEQ after the one of
// the last challenge. A node that takes it cannot use a SQN again.
func (e *e2e) checkSQNs(n int, used uint64) {
	e.t.Helper()
	e.sqns.mu.Lock()
	defer e.sqns.mu.Unlock()
	if len(e.sqns.sent) != n || e.sqns.sent[n-1] != int64(used)+32 {
		e.t.Errorf("SQNs sent to GeoRed %v, want %d ending with %d", e.sqns.sent, n, used+32)
	}
}

func newE2E(t *testing.T) *e2e {
	t.Helper()
	return newE2EWith(t, func(*config.UDMConfig, *config.AUSFConfig) {})
}

// newE2EWith changes the settings of the UDM and the AUSF first.
func newE2EWith(t *testing.T, change func(*config.UDMConfig, *config.AUSFConfig)) *e2e {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(filepath.Join(t.TempDir(), "hss.db")+"?_busy_timeout=5000&_txlock=immediate"), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(models.AllModels()...); err != nil {
		t.Fatal(err)
	}
	for _, imsi := range []string{"001010000000001", suciIMSI} {
		auc := models.AUC{Ki: e2eK, OPc: e2eOPc, AMF: "0000", SQN: 100, IMSI: &imsi}
		if err := db.Create(&auc).Error; err != nil {
			t.Fatal(err)
		}
		if err := db.Create(&models.Subscriber{IMSI: imsi, AUCID: auc.AUCID}).Error; err != nil {
			t.Fatal(err)
		}
	}

	e := &e2e{t: t, db: db, store: pgstore.New(db, 2)}
	cfg := testConfig()
	udmCfg := config.UDMConfig{SUCIDecryptionKeys: []config.HNetKeyConfig{
		{KeyID: 27, Scheme: 1, KeyFile: hnetKeyFile(t, ecdh.X25519(), profileAKey)},
		{KeyID: 28, Scheme: 2, KeyFile: hnetKeyFile(t, ecdh.P256(), profileBKey)},
	}}
	change(&udmCfg, &cfg)
	udmSrv := udm.New(udmCfg, e.store, zap.NewNop()).WithGeored(&e.sqns)
	ur := chi.NewRouter()
	ur.Use(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.Contains(r.URL.Path, "/auth-events") {
				b, _ := io.ReadAll(r.Body)
				e.mu.Lock()
				e.events = append(e.events, r.Method+" "+r.URL.Path+" "+string(b))
				e.mu.Unlock()
				r.Body = io.NopCloser(bytes.NewReader(b))
			}
			next.ServeHTTP(w, r)
		})
	})
	udmSrv.MountRoutes(ur)

	cfg.AdvertiseAddress = "" // URIs then have the address of the test server
	cfg.UDMAddress = newH2CServer(t, ur).URL
	s, err := New(cfg, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	e.ausfServer = s
	ar := chi.NewRouter()
	s.MountRoutes(ar)
	e.ausf = newH2CServer(t, ar)
	return e
}

func (e *e2e) withoutTokenCheck() {
	e.t.Helper()
	tokens, err := sbi.NewTokenCheck(false, false, "", "", zap.NewNop())
	if err != nil {
		e.t.Fatal(err)
	}
	*e.ausfServer.tokens = *tokens
}

func (e *e2e) call(method, url string, body any) (int, http.Header, map[string]any) {
	e.t.Helper()
	b, _ := json.Marshal(body)
	req, err := http.NewRequest(method, url, bytes.NewReader(b))
	if err != nil {
		e.t.Fatal(err)
	}
	resp, err := newTestClient("").client.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, resp.Header, out
}

type challenge struct {
	href             string
	rand, autn, hres []byte
}

func (e *e2e) challenge(ue string, resync map[string]string) challenge {
	e.t.Helper()
	req := map[string]any{"supiOrSuci": ue, "servingNetworkName": testSNN}
	if resync != nil {
		req["resynchronizationInfo"] = resync
	}
	code, _, res := e.call("POST", e.ausf.URL+"/nausf-auth/v1/ue-authentications", req)
	if code != http.StatusCreated {
		e.t.Fatalf("%s: %d %v", ue, code, res)
	}
	data := res["5gAuthData"].(map[string]any)
	if len(data) != 3 {
		e.t.Errorf("5gAuthData has members other than rand, autn and hxresStar: %d", len(data))
	}
	href := res["_links"].(map[string]any)["5g-aka"].(map[string]any)["href"].(string)
	return challenge{href, unhex(e.t, data["rand"].(string)), unhex(e.t, data["autn"].(string)), unhex(e.t, data["hxresStar"].(string))}
}

// ueKDF is written again here so that the UE side does not share code with
// the network side.
func ueKDF(key []byte, fc byte, params ...[]byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte{fc})
	for _, p := range params {
		m.Write(p)
		binary.Write(m, binary.BigEndian, uint16(len(p)))
	}
	return m.Sum(nil)
}

// answer is what the USIM and ME do with a challenge (TS 33.501 §6.1.3.2.0
// step 7): check AUTN, and calculate RES*, KSEAF and the SQN that was used.
func (e *e2e) answer(c challenge) (resStar, kseaf []byte, sqn uint64) {
	e.t.Helper()
	k, opc := unhex(e.t, e2eK), unhex(e.t, e2eOPc)
	res, ak, err2 := milenage.F2F5(k, c.rand, opc)
	ck, err3 := milenage.F3(k, c.rand, opc)
	ik, err4 := milenage.F4(k, c.rand, opc)
	if err := errors.Join(err2, err3, err4); err != nil {
		e.t.Fatal(err)
	}
	sqnB := make([]byte, 8)
	for i := 0; i < 6; i++ {
		sqnB[2+i] = c.autn[i] ^ ak[i]
	}
	macA, _, err := milenage.F1(k, sqnB[2:], c.rand, opc, c.autn[6:8])
	if err != nil {
		e.t.Fatal(err)
	}
	if !bytes.Equal(macA, c.autn[8:]) {
		e.t.Fatal("UE: MAC failure")
	}
	if c.autn[6]&0x80 == 0 {
		e.t.Error("UE: separation bit is not set")
	}
	key := append(append([]byte{}, ck...), ik...)
	resStar = ueKDF(key, 0x6B, []byte(testSNN), c.rand, res)[16:]
	kausf := ueKDF(key, 0x6A, []byte(testSNN), c.autn[:6])
	h := sha256.Sum256(append(append([]byte{}, c.rand...), resStar...))
	if !bytes.Equal(h[16:], c.hres) {
		e.t.Error("SEAF: HRES* differs from HXRES*")
	}
	return resStar, ueKDF(kausf, 0x6C, []byte(testSNN)), binary.BigEndian.Uint64(sqnB)
}

func (e *e2e) confirmOK(c challenge, supi string) uint64 {
	e.t.Helper()
	resStar, kseaf, sqn := e.answer(c)
	code, _, res := e.call("PUT", c.href, map[string]any{"resStar": hex.EncodeToString(resStar)})
	if code != 200 || res["authResult"] != "AUTHENTICATION_SUCCESS" || res["supi"] != supi {
		e.t.Fatalf("confirmation: %d %v %v", code, res["authResult"], res["supi"])
	}
	if res["kseaf"] != hex.EncodeToString(kseaf) {
		e.t.Error("KSEAF of the UE and of the network differ")
	}
	return sqn
}

func TestEndToEndSuccess(t *testing.T) {
	e := newE2E(t)
	for name, c := range map[string]struct{ ue, supi string }{
		"SUPI":             {testSUPI, testSUPI},
		"null scheme SUCI": {testSUCI, testSUPI},
		"profile A SUCI":   {"suci-0-274-012-0-1-27-" + profileAOut, "imsi-" + suciIMSI},
		"profile B SUCI":   {"suci-0-274-012-0-2-28-" + profileBOut, "imsi-" + suciIMSI},
	} {
		t.Run(name, func(t *testing.T) {
			e.t = t
			e.events = nil
			ch := e.challenge(c.ue, nil)
			e.confirmOK(ch, c.supi)
			if len(e.events) != 1 || !strings.HasPrefix(e.events[0], "POST /nudm-ueau/v1/"+c.supi+"/auth-events {") || !strings.Contains(e.events[0], `"success":true`) {
				t.Fatalf("events at the UDM: %q", e.events)
			}
			var stored models.AuthEvent
			if err := e.db.Where("imsi = ?", strings.TrimPrefix(c.supi, "imsi-")).Take(&stored).Error; err != nil {
				t.Fatal(err)
			}
			if !stored.Success || stored.ServingNetworkName != testSNN || stored.AuthType != "5G_AKA" || time.Since(stored.Timestamp).Abs() > time.Minute {
				t.Errorf("stored %+v", stored)
			}
			if code, _, _ := e.call("DELETE", ch.href, nil); code != http.StatusNoContent {
				t.Errorf("DELETE: %d", code)
			}
			if len(e.events) != 2 || !strings.HasPrefix(e.events[1], "PUT /nudm-ueau/v1/"+c.supi+"/auth-events/"+stored.AuthEventID+" {") || !strings.Contains(e.events[1], `"authRemovalInd":true`) {
				t.Errorf("events at the UDM: %q", e.events)
			}
			if e.db.Where("imsi = ?", stored.IMSI).Take(&stored); stored.Success {
				t.Error("the UDM still has the successful result")
			}
		})
	}
}

func TestEndToEndFailure(t *testing.T) {
	e := newE2E(t)
	for name, res := range map[string]any{"wrong": wrong, "null": nil} {
		c := e.challenge(testSUCI, nil)
		e.events = nil
		code, _, got := e.call("PUT", c.href, map[string]any{"resStar": res})
		if code != 200 || len(got) != 1 || got["authResult"] != "AUTHENTICATION_FAILURE" {
			t.Errorf("%s RES*: %d, %d members, %v", name, code, len(got), got["authResult"])
		}
		if len(e.events) != 1 || !strings.Contains(e.events[0], `"success":false`) {
			t.Errorf("%s RES*: events %q", name, e.events)
		}
	}
}

// auts is what the USIM answers to a challenge if it is at sqnMS:
// SQN_MS xor AK* || MAC-S (TS 33.102 §6.3.3).
func (e *e2e) auts(rand []byte, sqnMS uint64) []byte {
	e.t.Helper()
	k, opc := unhex(e.t, e2eK), unhex(e.t, e2eOPc)
	sqnB := binary.BigEndian.AppendUint64(nil, sqnMS)[2:]
	akStar, err := milenage.F5Star(k, rand, opc)
	if err != nil {
		e.t.Fatal(err)
	}
	_, macS, err := milenage.F1(k, sqnB, rand, opc, []byte{0, 0})
	if err != nil {
		e.t.Fatal(err)
	}
	auts := make([]byte, 6, 14)
	for i := range auts {
		auts[i] = sqnB[i] ^ akStar[i]
	}
	return append(auts, macS...)
}

func TestEndToEndResync(t *testing.T) {
	e := newE2E(t)
	c := e.challenge(testSUCI, nil)
	_, _, before := e.answer(c)
	e.checkSQNs(1, before)

	// The USIM is far ahead.
	sqnMS := before + 1<<20
	resync := map[string]string{"rand": hex.EncodeToString(c.rand), "auts": hex.EncodeToString(e.auts(c.rand, sqnMS))}

	again := e.challenge(testSUCI, resync)
	if bytes.Equal(again.rand, c.rand) || again.href == c.href {
		t.Error("the same challenge again")
	}
	sqn := e.confirmOK(again, testSUPI)
	if sqn <= sqnMS {
		t.Errorf("SQN %d after the resynchronisation, the USIM has %d", sqn, sqnMS)
	}

	e.checkSQNs(2, sqn)

	// A forged AUTS: TS 33.102 §6.3.5 step 6, a new challenge from the SQN as
	// it was.
	resync["auts"] = wrong[:28]
	after := e.confirmOK(e.challenge(testSUCI, resync), testSUPI)
	if after != sqn+32 {
		t.Errorf("SQN %d after a forged AUTS, want %d", after, sqn+32)
	}
	e.checkSQNs(3, after)
}

func TestEndToEndErrors(t *testing.T) {
	e := newE2E(t)
	bad := []byte(profileAOut)
	bad[len(bad)-1] ^= 1
	for name, c := range map[string]struct {
		ue     string
		status int
		cause  string
	}{
		"unknown SUPI":      {"imsi-001010000000099", 404, "USER_NOT_FOUND"},
		"unknown SUCI":      {"suci-0-001-01-0000-0-0-0000000099", 404, "USER_NOT_FOUND"},
		"SUCI with bad MAC": {"suci-0-274-012-0-1-27-" + string(bad), 403, "INVALID_SCHEME_OUTPUT"},
		"SUCI, unknown key": {"suci-0-274-012-0-1-99-" + profileAOut, 403, "INVALID_HN_PUBLIC_KEY_IDENTIFIER"},
		"SUCI, scheme 12":   {"suci-0-274-012-0-c-27-" + profileAOut, 501, "UNSUPPORTED_PROTECTION_SCHEME"},
		"not an IMSI":       {"nai-user@example.org", 404, "USER_NOT_FOUND"},
	} {
		code, h, res := e.call("POST", e.ausf.URL+"/nausf-auth/v1/ue-authentications", map[string]any{"supiOrSuci": c.ue, "servingNetworkName": testSNN})
		if code != c.status || res["cause"] != c.cause || h.Get("Content-Type") != "application/problem+json" {
			t.Errorf("%s: %d %v, want %d %s", name, code, res["cause"], c.status, c.cause)
		}
	}
}
