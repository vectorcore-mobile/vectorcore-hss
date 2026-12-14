package cx

import (
	"context"
	"testing"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/avp"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"github.com/fiorix/go-diameter/v4/diam/dict"

	"github.com/svinson1121/vectorcore-hss/internal/models"
	"github.com/svinson1121/vectorcore-hss/internal/repository"
)

// multiStore holds several IMS subscribers.
type multiStore struct {
	repository.Repository
	subs []*models.IMSSubscriber
}

func (s *multiStore) GetIMSSubscriberByMSISDN(_ context.Context, msisdn string) (*models.IMSSubscriber, error) {
	for _, sub := range s.subs {
		if sub.MSISDN == msisdn {
			return sub, nil
		}
	}
	return nil, repository.ErrNotFound
}

func (s *multiStore) GetIMSSubscriberByIMSI(_ context.Context, imsi string) (*models.IMSSubscriber, error) {
	for _, sub := range s.subs {
		if sub.IMSI != nil && *sub.IMSI == imsi {
			return sub, nil
		}
	}
	return nil, repository.ErrNotFound
}

func (s *multiStore) UpdateIMSSCSCF(_ context.Context, msisdn string, u *repository.IMSSCSCFUpdate) error {
	for _, sub := range s.subs {
		if sub.MSISDN == msisdn {
			applySCSCFUpdate(sub, u)
			return nil
		}
	}
	return repository.ErrNotFound
}

func twoSubscribers() *multiStore {
	return &multiStore{subs: []*models.IMSSubscriber{
		{IMSSubscriberID: 1, MSISDN: "16752012832", IMSI: strp("311435000070570")},
		{IMSSubscriberID: 2, MSISDN: "16752012833", IMSI: strp("311435000070571")},
	}}
}

func newUARRequest(private, public string) *diam.Message {
	req := diam.NewRequest(300, AppIDCx, dict.Default) // UAR, TS 29.229 §6.1.1
	req.NewAVP(avp.SessionID, avp.Mbit, 0, datatype.UTF8String("icscf;uar;1"))
	req.NewAVP(avp.AuthSessionState, avp.Mbit, 0, datatype.Enumerated(1))
	req.NewAVP(avp.OriginHost, avp.Mbit, 0, datatype.DiameterIdentity("icscf.example.net"))
	req.NewAVP(avp.OriginRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net"))
	req.NewAVP(avp.DestinationRealm, avp.Mbit, 0, datatype.DiameterIdentity("example.net"))
	req.NewAVP(avp.UserName, avp.Mbit, 0, datatype.UTF8String(private))
	req.NewAVP(avpPublicIdentity, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.UTF8String(public))
	req.NewAVP(avpVisitedNetworkIdentifier, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.OctetString("ims.mnc435.mcc311.3gppnetwork.org"))
	return req
}

const imsDomain = "@ims.mnc435.mcc311.3gppnetwork.org"

// TS 29.228 §6.1.1.1 steps 1 and 3.
func TestUARIdentityChecks(t *testing.T) {
	loadCxTestDict(t)
	for _, tc := range []struct {
		name, private, public string
		want                  uint32 // Experimental-Result-Code
	}{
		{"MSISDN public identity of the same subscriber", "311435000070570" + imsDomain, "sip:+16752012832" + imsDomain, DiameterFirstRegistration},
		{"tel URI of the same subscriber", "311435000070570" + imsDomain, "tel:+16752012832", DiameterFirstRegistration},
		{"IMSI-derived public identity of the same subscriber", "311435000070570" + imsDomain, "sip:311435000070570" + imsDomain, DiameterFirstRegistration},
		{"public identity of another subscriber", "311435000070570" + imsDomain, "sip:+16752012833" + imsDomain, DiameterErrorIdentitiesNotMatch},
		{"IMSI-derived public identity of another subscriber", "311435000070570" + imsDomain, "sip:311435000070571" + imsDomain, DiameterErrorIdentitiesNotMatch},
		{"unknown private identity", "311435999999999" + imsDomain, "sip:+16752012832" + imsDomain, DiameterErrorUserUnknown},
		{"unknown public identity", "311435000070570" + imsDomain, "sip:+19999999999" + imsDomain, DiameterErrorUserUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ans, err := newCxTestHandlers(twoSubscribers()).UAR(nil, newUARRequest(tc.private, tc.public))
			if err != nil {
				t.Fatalf("UAR failed: %v", err)
			}
			requireExperimentalResult(t, ans, tc.want)
		})
	}
}

// TS 29.228 §6.1.1.1 step 6, DE_REGISTRATION.
func TestUARDeregistration(t *testing.T) {
	loadCxTestDict(t)
	set := true
	for _, tc := range []struct {
		name        string
		scscf       *string
		state       int
		authPending *bool
		wantName    string
		wantExp     uint32 // 0: Result-Code DIAMETER_SUCCESS
	}{
		{"registered", strp(scscfA), models.IMSRegStateRegistered, nil, scscfA, 0},
		{"unregistered", strp(scscfA), models.IMSRegStateUnregistered, nil, scscfA, 0},
		{"not registered, authentication pending", strp(scscfA), models.IMSRegStateNotRegistered, &set, scscfA, 0},
		{"not registered, no authentication pending", nil, models.IMSRegStateNotRegistered, nil, "", DiameterErrorIdentityNotRegistered},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sub := &models.IMSSubscriber{IMSSubscriberID: 1, MSISDN: "16752012832", IMSI: strp("311435000070570"),
				SCSCF: tc.scscf, SCSCFRegState: intp(tc.state), SCSCFAuthPending: tc.authPending}
			req := newUARRequest("311435000070570"+imsDomain, "sip:+16752012832"+imsDomain)
			req.NewAVP(avpUserAuthorizationType, avp.Mbit|avp.Vbit, Vendor3GPP, datatype.Enumerated(UATDeRegistration))
			ans, err := newCxTestHandlers(&multiStore{subs: []*models.IMSSubscriber{sub}}).UAR(nil, req)
			if err != nil {
				t.Fatalf("UAR failed: %v", err)
			}
			name := findCxAVP(ans, avpServerName, Vendor3GPP)
			if tc.wantExp != 0 {
				requireExperimentalResult(t, ans, tc.wantExp)
				if name != nil {
					t.Fatalf("Server-Name %v returned, want none", name.Data)
				}
				return
			}
			requireResultCodeSuccess(t, ans)
			if name == nil || string(name.Data.(datatype.UTF8String)) != tc.wantName {
				t.Fatalf("Server-Name = %v, want %s", name, tc.wantName)
			}
		})
	}
}
