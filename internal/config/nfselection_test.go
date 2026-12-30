package config

import (
	"strings"
	"testing"
)

func TestLoadPriorityAndCapacity(t *testing.T) {
	cfg, err := Load(writeTestConfig(t, ausfTestBase+`
5gc:
  udm:
    enabled: true
    priority: 0
  pcf:
    enabled: true
    capacity: 65535
  ausf:
    enabled: true
    priority: 1
    capacity: 0
`))
	if err != nil {
		t.Fatal(err)
	}
	is := func(p *int, want int) bool { return p != nil && *p == want }
	if u := cfg.UDM; !is(u.Priority, 0) || u.Capacity != nil {
		t.Errorf("udm: %+v", u.NFSelection)
	}
	if p := cfg.PCF; p.Priority != nil || !is(p.Capacity, 65535) {
		t.Errorf("pcf: %+v", p.NFSelection)
	}
	if a := cfg.AUSF; !is(a.Priority, 1) || !is(a.Capacity, 0) {
		t.Errorf("ausf: %+v", a.NFSelection)
	}
}

func TestLoadPriorityInLegacyBlock(t *testing.T) {
	cfg, err := Load(writeTestConfig(t, ausfTestBase+"\nudm:\n  enabled: true\n  priority: 5\npcf:\n  enabled: true\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.UDM.Priority == nil || *cfg.UDM.Priority != 5 || cfg.PCF.Priority != nil {
		t.Errorf("udm %+v, pcf %+v", cfg.UDM.NFSelection, cfg.PCF.NFSelection)
	}
}

func TestLoadPriorityAndCapacityOutOfRange(t *testing.T) {
	for _, nf := range []string{"udm", "pcf", "ausf"} {
		for _, bad := range []string{"priority: -1", "priority: 65536", "capacity: -1", "capacity: 65536"} {
			_, err := Load(writeTestConfig(t, ausfTestBase+"\n5gc:\n  "+nf+":\n    enabled: true\n    "+bad+"\n"))
			key, _, _ := strings.Cut(bad, ":")
			if err == nil || !strings.Contains(err.Error(), nf+"."+key) {
				t.Errorf("%s %s: %v", nf, bad, err)
			}
		}
	}
}
