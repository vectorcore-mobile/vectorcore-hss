package pcf

// features.go -- supported features of Npcf_PolicyAuthorization (TS 29.514
// §5.8) and Npcf_SMPolicyControl (TS 29.512 §5.8).

import "strings"

// featIMSSBI is TS 29.514 table 5.8-1 feature 5, IMS_SBI: "Indicates
// support of the communication with the 5GC IMS NF service consumer via
// Service Based Interfaces".
const featIMSSBI = 5

// featPatchCorrection is feature 28, PatchCorrection: "Indicates support of
// the correction to the PATCH method". §4.2.3.2 describes the modification of
// an app session "when the feature "PatchCorrection" is supported". A PATCH is
// also accepted from an AF that does not offer it (Kamailio, vectorcore-IMS).
const featPatchCorrection = 28

// paFeatures are the Npcf_PolicyAuthorization features this PCF supports.
var paFeatures = []int{featIMSSBI, featPatchCorrection}

// smFeatures are the Npcf_SMPolicyControl features this PCF supports: of TS
// 29.512 table 5.8-1 it has none.
var smFeatures []int

// featureSupported reports whether feature n (numbered from 1) is set in a
// SupportedFeatures string: TS 29.571 §5.2.2, a hexadecimal bitmask where
// "the character representing features 1 to 4 shall appear last in the
// string", and missing characters mean the features are not supported.
func featureSupported(supp string, n int) bool {
	if n < 1 {
		return false
	}
	i := len(supp) - 1 - (n-1)/4
	if i < 0 {
		return false
	}
	v := hexValue(supp[i])
	return v >= 0 && v&(1<<((n-1)%4)) != 0
}

func hexValue(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}

// negotiateFeatures is TS 29.500 §6.6.2: "The HTTP server shall determine
// the supported features for the corresponding resource by comparing the
// supported features indicated by the client with the supported features
// the HTTP server supports. Features that are supported both by the client
// and the server are supported for that resource." "0" when none are.
func negotiateFeatures(offered string, supported []int) string {
	var common []int
	for _, n := range supported {
		if featureSupported(offered, n) {
			common = append(common, n)
		}
	}
	return encodeFeatures(common)
}

func encodeFeatures(features []int) string {
	top := 0
	for _, n := range features {
		if n > top {
			top = n
		}
	}
	if top == 0 {
		return "0"
	}
	digits := make([]int, (top+3)/4)
	for _, n := range features {
		digits[len(digits)-1-(n-1)/4] |= 1 << ((n - 1) % 4)
	}
	var b strings.Builder
	for _, d := range digits {
		b.WriteByte("0123456789ABCDEF"[d])
	}
	return b.String()
}
