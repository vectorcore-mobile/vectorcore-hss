package gx

import (
	"testing"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
)

// TS 29.212 §4.5.10.
func TestBearerControlMode(t *testing.T) {
	for _, tt := range []struct {
		name    string
		reqType int
		support []*diam.AVP
		want    int // -1: no AVP
	}{
		{"CCR-I, supported", CCRequestTypeInitial, []*diam.AVP{accessEnum(1024, 1)}, 2},
		{"CCR-I, not supported", CCRequestTypeInitial, []*diam.AVP{accessEnum(1024, 0)}, 0},
		{"CCR-I, not given", CCRequestTypeInitial, nil, -1},
		{"CCR-U, supported", CCRequestTypeUpdate, []*diam.AVP{accessEnum(1024, 1)}, 2},
		{"CCR-U, not given", CCRequestTypeUpdate, nil, -1},
		{"CCR-T", CCRequestTypeTermination, []*diam.AVP{accessEnum(1024, 1)}, -1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ans, _ := runCCR(t, tt.reqType, tt.support...)
			got := -1
			if a, err := ans.FindAVP(1023, Vendor3GPP); err == nil && a != nil {
				got = int(a.Data.(datatype.Enumerated))
			}
			if got != tt.want {
				t.Fatalf("Bearer-Control-Mode %d, want %d", got, tt.want)
			}
		})
	}
}
