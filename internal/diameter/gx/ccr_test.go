package gx

import (
	"testing"

	"github.com/fiorix/go-diameter/v4/diam"
	"github.com/fiorix/go-diameter/v4/diam/datatype"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/svinson1121/vectorcore-hss/internal/models"
)

// TS 29.212 §5.4.2: direction "out", source remote, destination UE.
func TestPermitOut(t *testing.T) {
	for _, c := range []struct {
		in, want string
		ok       bool
	}{
		{"permit in 17 from 10.46.0.26 5000 to 192.0.2.10 4000", "permit out 17 from 192.0.2.10 4000 to 10.46.0.26 5000", true},
		{"permit in 17 from 10.46.0.26 to 192.0.2.10", "permit out 17 from 192.0.2.10 to 10.46.0.26", true},
		{"permit in 17 from 2001:db8::1 5000-5001 to any 4000", "permit out 17 from any 4000 to 2001:db8::1 5000-5001", true},
		{"permit in 6 from 10.46.0.26 to 192.0.2.10 80 established", "permit out 6 from 192.0.2.10 80 to 10.46.0.26 established", true},
		{"permit out 17 from 192.0.2.10 4000 to 10.46.0.26 5000", "permit out 17 from 192.0.2.10 4000 to 10.46.0.26 5000", true},
		{"permit in 17 from 10.46.0.26 5000", "permit in 17 from 10.46.0.26 5000", false},
		{"permit ip from any to any", "permit ip from any to any", false},
		{"deny in ip from any to any", "deny in ip from any to any", false},
		{"", "", false},
	} {
		if got, ok := PermitOut(c.in); got != c.want || ok != c.ok {
			t.Errorf("PermitOut(%q) = %q, %v, want %q, %v", c.in, got, ok, c.want, c.ok)
		}
	}
}

func TestBuildChargingRuleDefinitionProcessesMultipleTFTsIndependently(t *testing.T) {
	rule := models.ChargingRule{RuleName: "rule1", MBRDown: 1, MBRUp: 1}
	tfts := []models.TFT{
		{TFTString: "permit in 17 from 1.1.1.1 50021 to 2.2.2.2 54939", Direction: 1},
		{TFTString: "permit out ip from any to any", Direction: 2},
	}

	avp := buildChargingRuleDefinition(rule, tfts, "", zap.NewNop())
	got := flowDescriptions(t, avp)
	want := []string{
		"permit out 17 from 2.2.2.2 54939 to 1.1.1.1 50021",
		"permit out ip from any to any",
	}
	if len(got) != len(want) {
		t.Fatalf("expected %d flow descriptions, got %d: %#v", len(want), len(got), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("flow %d mismatch: got %q want %q", i, got[i], want[i])
		}
	}
}

func TestBuildChargingRuleDefinitionLogsMalformedPermitInWarning(t *testing.T) {
	core, logs := observer.New(zap.WarnLevel)
	logger := zap.New(core)
	rule := models.ChargingRule{RuleName: "rule1", MBRDown: 1, MBRUp: 1}
	tfts := []models.TFT{{TFTString: "permit in 17 from 1.1.1.1 50021", Direction: 1}}

	_ = buildChargingRuleDefinition(rule, tfts, "", logger)

	entries := logs.FilterMessage("gx: TFT is not a permit filter; sent unchanged").All()
	if len(entries) != 1 {
		t.Fatalf("expected malformed TFT warning, got %d matching entries", len(entries))
	}
}

func flowDescriptions(t *testing.T, ruleAVP *diam.AVP) []string {
	t.Helper()
	ruleGroup, ok := ruleAVP.Data.(*diam.GroupedAVP)
	if !ok {
		t.Fatalf("expected charging rule grouped AVP, got %T", ruleAVP.Data)
	}

	var out []string
	for _, child := range ruleGroup.AVP {
		if child.Code != avpFlowInformation {
			continue
		}
		flowGroup, ok := child.Data.(*diam.GroupedAVP)
		if !ok {
			t.Fatalf("expected flow information grouped AVP, got %T", child.Data)
		}
		for _, flowChild := range flowGroup.AVP {
			if flowChild.Code != avpFlowDescription {
				continue
			}
			desc, ok := flowChild.Data.(datatype.IPFilterRule)
			if !ok {
				t.Fatalf("expected IPFilterRule, got %T", flowChild.Data)
			}
			out = append(out, string(desc))
		}
	}
	return out
}
