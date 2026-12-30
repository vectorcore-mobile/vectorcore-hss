package udm

// suci.go — SUPI/SUCI decoder.
//
// SUPI format:  imsi-<15 digits>           e.g. "imsi-311435000070570"
// SUCI format (null-scheme, scheme 0):
//   suci-0-<MCC>-<MNC>-<RoutingIndicator>-0-0-<MSIN>
//   e.g. "suci-0-311-435-0000-0-0-000070570"
//
// SUCI format (encrypted, scheme 1/2):
//   suci-0-<MCC>-<MNC>-<RoutingIndicator>-<SchemeID>-<KeyID>-<HexSchemeOutput>
//   e.g. "suci-0-311-435-0000-1-1-<64+N+16 hex chars>"
//
// ParseSUPI handles SUPI and null-scheme SUCI without a key store.
// ParseSUPIWithKeys handles all schemes; pass nil keys to restrict to null-scheme.

import (
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// Reasons why an identity is not accepted, besides a malformed one. The last
// three are application errors of TS 29.503 table 6.3.7.3-1.
var (
	// errNotIMSI: a valid type of SUPI, but all our subscribers have an IMSI.
	errNotIMSI           = errors.New("udm: SUPI is not an IMSI")
	errUnsupportedScheme = errors.New("udm: SUCI protection scheme not supported")
	errUnknownHNKey      = errors.New("udm: unknown home network public key identifier")
	errSchemeOutput      = errors.New("udm: SUCI cannot be decrypted")
)

// ParseSUPI extracts the IMSI string from a SUPI or null-scheme SUCI.
// Returns an error for encrypted SUCI — use ParseSUPIWithKeys for those.
func ParseSUPI(supi string) (string, error) {
	return ParseSUPIWithKeys(supi, nil)
}

// ParseSUPIWithKeys extracts the IMSI from a SUPI or SUCI of any scheme.
// keys may be nil, in which case only null-scheme (0) is accepted.
func ParseSUPIWithKeys(supi string, keys *HNetKeyStore) (string, error) {
	if strings.HasPrefix(supi, "imsi-") {
		imsi := strings.TrimPrefix(supi, "imsi-")
		if err := validateIMSI(imsi); err != nil {
			return "", err
		}
		return imsi, nil
	}
	if strings.HasPrefix(supi, "suci-") {
		return parseSUCI(supi, keys)
	}
	// TS 29.571 table 5.3.2-1, Supi: network specific identifier, GCI and GLI.
	for _, p := range []string{"nai-", "gci-", "gli-"} {
		if strings.HasPrefix(supi, p) {
			return "", errNotIMSI
		}
	}
	return "", fmt.Errorf("udm: unrecognised SUPI/SUCI format: %q", supi)
}

// parseSUCI decodes a SUCI into an IMSI string.
// Format: suci-<addrType>-<MCC>-<MNC>-<RoutingIndicator>-<SchemeID>-<KeyID>-<SchemeOutput>
func parseSUCI(suci string, keys *HNetKeyStore) (string, error) {
	// TS 29.571, SupiOrSuci: SUPI type 0 is an IMSI, "[1-7]" are the others.
	if len(suci) > 7 && suci[5] >= '1' && suci[5] <= '7' && suci[6] == '-' {
		return "", errNotIMSI
	}
	parts := strings.SplitN(suci, "-", 8)
	if len(parts) != 8 {
		return "", fmt.Errorf("udm: malformed SUCI %q", suci)
	}

	mcc := parts[2]
	mnc := parts[3]
	// One hexadecimal digit (TS 29.571, SupiOrSuci).
	schemeID, err := strconv.ParseUint(parts[5], 16, 4)
	if err != nil {
		return "", fmt.Errorf("udm: SUCI scheme ID not valid in %q", suci)
	}
	keyID, err := strconv.Atoi(parts[6])
	if err != nil {
		return "", fmt.Errorf("udm: SUCI key ID not numeric in %q", suci)
	}
	schemeOutputRaw := parts[7]

	if schemeID == 0 {
		// Null scheme — scheme output is the plaintext MSIN.
		imsi := mcc + mnc + schemeOutputRaw
		if err := validateIMSI(imsi); err != nil {
			return "", fmt.Errorf("%w: %w", errSchemeOutput, err)
		}
		return imsi, nil
	}

	// Encrypted scheme — need key store.
	if keys == nil {
		return "", fmt.Errorf("udm: encrypted SUCI (scheme %d) not accepted here", schemeID)
	}
	schemeOutput, err := hex.DecodeString(schemeOutputRaw)
	if err != nil {
		return "", fmt.Errorf("%w: not valid hex", errSchemeOutput)
	}
	msin, err := keys.Decrypt(int(schemeID), keyID, schemeOutput)
	if err != nil {
		return "", fmt.Errorf("udm: SUCI decryption failed: %w", err)
	}
	imsi := mcc + mnc + msin
	if err := validateIMSI(imsi); err != nil {
		return "", fmt.Errorf("%w: %w", errSchemeOutput, err)
	}
	return imsi, nil
}

func validateIMSI(imsi string) error {
	if len(imsi) < 5 || len(imsi) > 15 {
		return fmt.Errorf("udm: IMSI must contain 5 to 15 digits")
	}
	for _, c := range imsi {
		if c < '0' || c > '9' {
			return fmt.Errorf("udm: IMSI contains non-decimal characters")
		}
	}
	return nil
}
