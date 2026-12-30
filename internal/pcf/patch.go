package pcf

// patch.go -- modification of an N5 app session (TS 29.514 §4.2.3.2).

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/svinson1121/vectorcore-hss/internal/policy"
)

// mergePatch is the MergePatch function of RFC 7396 §2 on decoded JSON
// values. It may change target.
func mergePatch(target, patch any) any {
	p, ok := patch.(map[string]any)
	if !ok {
		return patch
	}
	t, ok := target.(map[string]any)
	if !ok {
		t = map[string]any{}
	}
	for name, value := range p {
		if value == nil {
			delete(t, name)
		} else {
			t[name] = mergePatch(t[name], value)
		}
	}
	return t
}

// patchable are the attributes of ascReqData a PATCH can change here: those
// of AppSessionContextUpdateData (TS 29.514 §5.6.2.5) that are kept, and
// notifUri, which §4.2.3.2 names beside evSubsc. Others, such as the UE
// address Kamailio repeats, are ignored.
var patchable = []string{"medComponents", "evSubsc", "notifUri", "afAppId", "sponStatus"}

// patchReqData applies a PATCH body to req, which is not changed: "encoded
// according to "JSON Merge Patch", as defined in IETF RFC 7396" (TS 29.514
// §4.2.3.2). sipForkInd is not part of the stored data: forking tells whether
// the patch has it, and several whether it is SEVERAL_DIALOGUES.
func patchReqData(req appSessionContextReqData, body io.Reader) (out appSessionContextReqData, forking, several bool, err error) {
	var patch struct {
		AscReqData map[string]any `json:"ascReqData"`
	}
	dec := json.NewDecoder(body)
	dec.UseNumber()
	if err := dec.Decode(&patch); err != nil && !errors.Is(err, io.EOF) {
		return req, false, false, err
	}
	changes := map[string]any{}
	for _, name := range patchable {
		if v, ok := patch.AscReqData[name]; ok {
			changes[name] = v
		}
	}
	if ind, ok := patch.AscReqData["sipForkInd"]; ok {
		s, isString := ind.(string)
		if ind != nil && !isString {
			return req, false, false, errors.New("sipForkInd is not a string")
		}
		forking, several = true, s == "SEVERAL_DIALOGUES"
	}

	raw, err := json.Marshal(req)
	if err != nil {
		return req, false, false, err
	}
	var target map[string]any
	if err := decodeNumbers(raw, &target); err != nil {
		return req, false, false, err
	}
	if raw, err = json.Marshal(mergePatch(target, changes)); err != nil {
		return req, false, false, err
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return req, false, false, fmt.Errorf("ascReqData after the patch: %w", err)
	}
	if out.NotifURI == "" {
		return req, false, false, errors.New("notifUri cannot be removed")
	}
	return out, forking, several, nil
}

func decodeNumbers(raw []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	return dec.Decode(v)
}

// dropRemoved takes the flows with fStatus REMOVED out of the stored media:
// their filters "shall be removed" (TS 29.514 §5.6.3.12), so a later patch
// does not find them.
func dropRemoved(comps map[string]*mediaComponent) {
	for key, mc := range comps {
		if mc == nil {
			delete(comps, key)
			continue
		}
		had := len(mc.MedSubComps) > 0
		for k, sc := range mc.MedSubComps {
			if sc == nil || flowStatus(n5FlowUsage(sc.FlowUsage) == policy.IMSFlowUsageRTCP, sc.FStatus, mc.FStatus) == statusRemoved {
				delete(mc.MedSubComps, k)
			}
		}
		if len(mc.MedSubComps) == 0 && (had || mc.FStatus == statusRemoved) {
			delete(comps, key)
		}
	}
}
