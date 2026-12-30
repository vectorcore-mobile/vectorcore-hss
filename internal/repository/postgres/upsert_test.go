package postgres

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/svinson1121/vectorcore-hss/internal/models"
)

// fill sets every field of the struct p points to to a value made from n.
func fill(p any, n int) {
	v := reflect.ValueOf(p).Elem()
	for i := 0; i < v.NumField(); i++ {
		f := v.Field(i)
		if f.Kind() == reflect.Pointer {
			f.Set(reflect.New(f.Type().Elem()))
			f = f.Elem()
		}
		switch f.Kind() {
		case reflect.String:
			f.SetString(strings.Repeat(string(rune('0'+n)), 3))
		case reflect.Int, reflect.Int64:
			f.SetInt(int64(n))
		case reflect.Uint32:
			f.SetUint(uint64(n))
		case reflect.Bool:
			f.SetBool(n%2 == 1)
		}
	}
}

// checkUpsert stores two versions of a record with every field different, and
// requires each field of the second, except those named in kept. It finds the
// fields in the model, so that one added later is covered.
func checkUpsert[T any](t *testing.T, key string, upsert func(context.Context, *T) error, s *Store, kept ...string) {
	t.Helper()
	ctx := context.Background()
	var first, second, got T
	fill(&first, 1)
	fill(&second, 2)
	reflect.ValueOf(&second).Elem().FieldByName(key).Set(reflect.ValueOf(first).FieldByName(key))
	want := second
	for _, rec := range []T{first, second} {
		if err := upsert(ctx, &rec); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.db.First(&got).Error; err != nil {
		t.Fatal(err)
	}
	isKept := map[string]bool{key: true}
	for _, k := range kept {
		isKept[k] = true
	}
	g, w, f := reflect.ValueOf(got), reflect.ValueOf(want), reflect.ValueOf(first)
	for i := 0; i < g.NumField(); i++ {
		name := g.Type().Field(i).Name
		if g.Field(i).Type().String() == "*time.Time" {
			continue // only on network state
		}
		exp := w
		if isKept[name] {
			exp = f
		}
		if !reflect.DeepEqual(g.Field(i).Interface(), exp.Field(i).Interface()) {
			t.Errorf("%s = %v, want %v", name, reflect.Indirect(g.Field(i)), reflect.Indirect(exp.Field(i)))
		}
	}
}

// A change of an OAM record from a GeoRed peer updates every provisioned
// field, and leaves what this node stores from signalling.
func TestUpsertUpdatesEveryProvisionedField(t *testing.T) {
	t.Run("subscriber", func(t *testing.T) {
		s := newTestStore(t)
		checkUpsert(t, "IMSI", s.UpsertSubscriber, s, "SubscriberID",
			"ServingMME", "ServingMMERealm", "ServingMMEPeer", "MMENumberForMTSMS", "MMERegisteredForSMS",
			"MMEPCSCFRestoration", "SMSRegisterRequest", "ServingMSC", "ServingVLR", "ServingSGSN",
			"ServingAMF", "ServingAMFInstanceID", "ServingAMFPurged", "ServingAMFRegistration", "ServingAAA", "ServingAAARealm",
			"LastSeenECI", "LastSeenENodeBID", "LastSeenCellID", "LastSeenTAC", "LastSeenMCC", "LastSeenMNC")
	})
	t.Run("auc", func(t *testing.T) {
		s := newTestStore(t)
		checkUpsert(t, "AUCID", s.UpsertAUC, s, "SQN")
	})
	t.Run("apn", func(t *testing.T) {
		s := newTestStore(t)
		checkUpsert(t, "APNID", s.UpsertAPN, s)
	})
}

// Barring set on one node, and its removal, reach a peer.
func TestUpsertSubscriberBarring(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	for _, odb := range []uint32{0, models.ODBAllPacketOrientedServicesBarred, 0} {
		rec := models.Subscriber{IMSI: "001010000000001", APNList: "1", OperatorDeterminedBarring: odb}
		if odb != 0 {
			rec.SubscriberStatus = models.SubscriberStatusOperatorDeterminedBarring
		}
		want := rec.SubscriberStatus
		if err := s.UpsertSubscriber(ctx, &rec); err != nil {
			t.Fatal(err)
		}
		got, err := s.GetSubscriberByIMSI(ctx, "001010000000001")
		if err != nil || got.SubscriberStatus != want || got.OperatorDeterminedBarring != odb {
			t.Fatalf("status %d, barring %d (%v), want %d, %d", got.SubscriberStatus, got.OperatorDeterminedBarring, err, want, odb)
		}
	}
}

// A changed or deleted APN is not served from the cache.
func TestUpsertAPNInvalidatesCache(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	for _, name := range []string{"internet", "ims"} {
		if err := s.UpsertAPN(ctx, &models.APN{APNID: 1, APN: name}); err != nil {
			t.Fatal(err)
		}
		if got, err := s.GetAPNByID(ctx, 1); err != nil || got.APN != name {
			t.Fatalf("APN %+v (%v), want %s", got, err, name)
		}
	}
	if err := s.DeleteAPNByID(ctx, 1); err != nil {
		t.Fatal(err)
	}
	if got, err := s.GetAPNByID(ctx, 1); err == nil {
		t.Fatalf("deleted APN found: %+v", got)
	}
}
