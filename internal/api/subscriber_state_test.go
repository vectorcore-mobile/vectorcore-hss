package api

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/svinson1121/vectorcore-hss/internal/models"
)

// A subscriber PUT keeps everything the HSS stores from signalling, whether
// the request omits it or carries other values, and applies the provisioned
// fields. The fields are found by name, so that one added later is covered.
func TestUpdateSubscriberKeepsNetworkState(t *testing.T) {
	isState := func(name string) bool {
		for _, p := range []string{"Serving", "LastSeen", "LastLocation", "MME", "SMS"} {
			if strings.HasPrefix(name, p) {
				return true
			}
		}
		return false
	}
	// fill sets every network state field, with values that depend on n.
	fill := func(sub *models.Subscriber, n int) int {
		count := 0
		v := reflect.ValueOf(sub).Elem()
		for i := 0; i < v.NumField(); i++ {
			if !isState(v.Type().Field(i).Name) {
				continue
			}
			count++
			switch f := v.Field(i); f.Interface().(type) {
			case *string:
				f.Set(reflect.ValueOf(strp(string(rune('a'+n)) + string(rune('a'+i%26)))))
			case *bool:
				b := n == 0
				f.Set(reflect.ValueOf(&b))
			case *int:
				f.Set(reflect.ValueOf(&n))
			case *time.Time:
				ts := time.Date(2026, 12, 1+n, 10, i, 0, 0, time.UTC)
				f.Set(reflect.ValueOf(&ts))
			default:
				t.Fatalf("field %s: type %s not handled", v.Type().Field(i).Name, f.Type())
			}
		}
		return count
	}

	for _, tc := range []struct {
		name string
		body func(*models.Subscriber)
	}{
		{"omitted", func(*models.Subscriber) {}},
		{"other values", func(b *models.Subscriber) { fill(b, 1) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newTestServer(t)
			stored := models.Subscriber{SubscriberID: 1, IMSI: "001010000000001", DefaultAPN: 1, APNList: "1"}
			if n := fill(&stored, 0); n < 20 {
				t.Fatalf("only %d network state fields found", n)
			}
			mustCreate(t, s.db, &stored)

			body := models.Subscriber{IMSI: stored.IMSI, DefaultAPN: 1, APNList: "1", Alias: strp("changed")}
			tc.body(&body)
			if _, err := s.updateSubscriber(context.Background(), &SubscriberUpdateInput{ID: 1, Body: &body}); err != nil {
				t.Fatal(err)
			}
			var got models.Subscriber
			if err := s.db.First(&got, 1).Error; err != nil {
				t.Fatal(err)
			}
			if got.Alias == nil || *got.Alias != "changed" {
				t.Fatalf("alias = %v, want changed", got.Alias)
			}
			g, w := reflect.ValueOf(got), reflect.ValueOf(stored)
			for i := 0; i < g.NumField(); i++ {
				name := g.Type().Field(i).Name
				if !isState(name) {
					continue
				}
				if g.Field(i).IsNil() {
					t.Errorf("%s erased", name)
					continue
				}
				gv, wv := g.Field(i).Elem().Interface(), w.Field(i).Elem().Interface()
				if gt, ok := gv.(time.Time); ok {
					if !gt.Equal(wv.(time.Time)) {
						t.Errorf("%s = %v, want %v", name, gv, wv)
					}
				} else if gv != wv {
					t.Errorf("%s = %v, want %v", name, gv, wv)
				}
			}
		})
	}
}
