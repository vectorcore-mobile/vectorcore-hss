package s6a

import (
	"testing"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"

	"github.com/svinson1121/vectorcore-hss/internal/geored"
	"github.com/svinson1121/vectorcore-hss/internal/models"
)

type mmeRecPub struct {
	geored.NoopTypedPublisher
	mme []geored.PayloadServingMME
}

func (r *mmeRecPub) PublishServingMME(p geored.PayloadServingMME) { r.mme = append(r.mme, p) }

// TS 29.272 §5.2.1.3.3: the purge applies only when the Origin-Host matches
// the stored MME-Identity; the answer is DIAMETER_SUCCESS either way. A purge
// is stored and replicated with its time.
func TestPUROnlyFromServingMME(t *testing.T) {
	const imsi = "001010000000001"
	for _, tc := range []struct {
		name, origin string
		stored       *string
		purged       bool
	}{
		{"serving MME", "mme1.test.net", strPtr("mme1.test.net"), true},
		{"case differs", "MME1.test.net", strPtr("mme1.test.net"), true},
		{"previous MME", "mme0.test.net", strPtr("mme1.test.net"), false},
		{"none stored", "mme1.test.net", nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			store := &s6aTestStore{sub: &models.Subscriber{IMSI: imsi, ServingMME: tc.stored}}
			pub := &mmeRecPub{}
			h := newS6aTestHandlers(store)
			h.WithGeored(pub)

			req := diam.NewRequest(diam.PurgeUE, AppIDS6a, nil)
			req.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("test-session"))
			req.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity(tc.origin))
			req.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("test.net"))
			req.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity("test.net"))
			req.NewAVP(avp.UserName, avp.Mbit, 0, datatype.UTF8String(imsi))
			req.NewAVP(avp.AuthSessionState, avp.Mbit, 0, datatype.Enumerated(1))
			ans, err := h.PUR(nil, decodeMessageForTest(t, req))
			if err != nil {
				t.Fatal(err)
			}
			rc, err := decodeMessageForTest(t, ans).FindAVP(avp.ResultCode, 0)
			if err != nil || rc.Data != datatype.Unsigned32(diam.Success) {
				t.Fatalf("Result-Code = %v (%v), want DIAMETER_SUCCESS", rc, err)
			}

			// Bit 0 "Freeze M-TMSI" (table 7.3.48/1) only on a match.
			var wantFlags datatype.Unsigned32
			if tc.purged {
				wantFlags = 1
			}
			fl, err := decodeMessageForTest(t, ans).FindAVP(avp.PUAFlags, Vendor3GPP)
			if err != nil || fl.Data != wantFlags {
				t.Fatalf("PUA-Flags = %v (%v), want %d", fl, err, wantFlags)
			}

			upd := store.lastMMEUpdate
			if !tc.purged {
				if upd != nil || len(pub.mme) != 0 {
					t.Fatalf("registration changed: store %+v, published %+v", upd, pub.mme)
				}
				return
			}
			if upd == nil || upd.ServingMME != nil || upd.Timestamp == nil {
				t.Fatalf("stored %+v, want MME cleared with a timestamp", upd)
			}
			if len(pub.mme) != 1 || pub.mme[0].IMSI != imsi || pub.mme[0].ServingMME != nil ||
				pub.mme[0].Timestamp == nil || !pub.mme[0].Timestamp.Equal(*upd.Timestamp) {
				t.Fatalf("published %+v", pub.mme)
			}
		})
	}
}

func strPtr(s string) *string { return &s }

// A ULR that registers the MME for SMS replicates the registration with the
// serving MME (TS 29.272 §5.2.1.1.3).
func TestULRPublishesSMSRegistration(t *testing.T) {
	const imsi = "001010000000001"
	for _, sms := range []bool{true, false} {
		store := &s6aTestStore{
			sub: &models.Subscriber{IMSI: imsi, DefaultAPN: 1, APNList: "1"},
			apn: &models.APN{APNID: 1, APN: "internet"},
		}
		pub := &mmeRecPub{}
		h := newS6aTestHandlers(store)
		h.WithGeored(pub)
		number := ""
		if sms {
			number = "15550199"
		}
		if _, err := h.ULR(nil, decodeMessageForTest(t, buildSMSAwareULR(t, imsi, number, sms))); err != nil {
			t.Fatal(err)
		}
		if len(pub.mme) != 1 {
			t.Fatalf("published %d entries, want 1", len(pub.mme))
		}
		p, u := pub.mme[0], store.lastMMEUpdate
		if p.MMENumberForMTSMS != u.MMENumberForMTSMS || p.MMERegisteredForSMS != u.MMERegisteredForSMS ||
			p.SMSRegisterRequest != u.SMSRegisterRequest || p.SMSRegistrationTimestamp != u.SMSRegistrationTimestamp {
			t.Fatalf("published %+v, stored %+v", p, u)
		}
		if got := p.MMERegisteredForSMS != nil && *p.MMERegisteredForSMS; got != sms {
			t.Fatalf("published registered for SMS = %v, want %v", got, sms)
		}
	}
}
