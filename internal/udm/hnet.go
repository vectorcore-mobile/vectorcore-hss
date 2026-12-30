package udm

// hnet.go — Home Network SUCI decryption (TS 33.501 Annex C).
//
// Supports:
//   Profile A (scheme 1): X25519-ECDH + X9.63-KDF + AES-128-CTR + HMAC-SHA256-64
//   Profile B (scheme 2): P-256-ECDH  + X9.63-KDF + AES-128-CTR + HMAC-SHA256-64
//
// Key derivation (TS 33.501 Annex C.3.3, C.3.4.1 and C.3.4.2):
//   Z         = ECDH(hn_private_key, eph_public_key)
//   K         = ANSI-X9.63-KDF(SHA-256, Z, SharedInfo1 = eph_public_key), 64 bytes
//   enc_key   = K[0:16]
//   icb       = K[16:32]   (AES-CTR initial counter block)
//   mac_key   = K[32:64]
//
// Scheme output layout (hex-encoded in SUCI string):
//   Profile A: eph_pub(32B) || enc_msin(?B) || mac(8B)
//   Profile B: eph_pub(33B compressed) || enc_msin(?B) || mac(8B)
//
// MSIN encoding: packed BCD, first digit in the low nibble; an odd number of
// digits has "1111" in bits 5 to 8 of the last octet (Annex C.3.1).

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"os"

	"github.com/svinson1121/vectorcore-hss/internal/config"
)

const (
	suciProfileA = 1 // X25519
	suciProfileB = 2 // P-256

	ephPubLenA = 32 // X25519 public key
	ephPubLenB = 33 // P-256 compressed public key
	macTagLen  = 8  // HMAC-SHA256 truncated to 64 bits
	kdfOutLen  = 64 // enc_key(16) + icb(16) + mac_key(32)
)

// HNetKeyStore holds loaded private keys keyed by HomeNetworkPublicKeyIdentifier.
type HNetKeyStore struct {
	keys map[int]*hnetKey
}

type hnetKey struct {
	scheme int
	priv   *ecdh.PrivateKey
}

// LoadHNetKeys loads all configured Home Network private keys from PEM files.
// Returns an empty (non-nil) store if cfgKeys is empty — callers can always call Decrypt.
func LoadHNetKeys(cfgKeys []config.HNetKeyConfig) (*HNetKeyStore, error) {
	store := &HNetKeyStore{keys: make(map[int]*hnetKey)}
	for _, c := range cfgKeys {
		if c.KeyID < 1 || c.KeyID > 255 {
			return nil, fmt.Errorf("hnet: key_id %d out of range (must be 1-255)", c.KeyID)
		}
		if c.Scheme != suciProfileA && c.Scheme != suciProfileB {
			return nil, fmt.Errorf("hnet: key_id %d has unsupported scheme %d (must be 1 or 2)", c.KeyID, c.Scheme)
		}
		priv, err := loadECPrivateKey(c.KeyFile, c.Scheme)
		if err != nil {
			return nil, fmt.Errorf("hnet: key_id %d: %w", c.KeyID, err)
		}
		store.keys[c.KeyID] = &hnetKey{scheme: c.Scheme, priv: priv}
	}
	return store, nil
}

// Decrypt runs ECIES decryption for the given scheme, key ID, and scheme output bytes.
// Returns the decoded MSIN string on success.
func (s *HNetKeyStore) Decrypt(scheme, keyID int, schemeOutput []byte) (string, error) {
	if scheme != suciProfileA && scheme != suciProfileB {
		return "", fmt.Errorf("%w: %d", errUnsupportedScheme, scheme)
	}
	k, ok := s.keys[keyID]
	if !ok {
		return "", fmt.Errorf("%w: %d", errUnknownHNKey, keyID)
	}
	if k.scheme != scheme {
		return "", fmt.Errorf("%w: %d is for scheme %d, SUCI has scheme %d", errUnknownHNKey, keyID, k.scheme, scheme)
	}

	ephLen := ephPubLenA
	if scheme == suciProfileB {
		ephLen = ephPubLenB
	}
	if len(schemeOutput) < ephLen+macTagLen {
		return "", fmt.Errorf("%w: scheme output too short", errSchemeOutput)
	}

	ephPubBytes := schemeOutput[:ephLen]
	macTag := schemeOutput[len(schemeOutput)-macTagLen:]
	encMSIN := schemeOutput[ephLen : len(schemeOutput)-macTagLen]

	ephPub, err := parseEphemeralKey(scheme, ephPubBytes)
	if err != nil {
		return "", fmt.Errorf("%w: ephemeral public key: %w", errSchemeOutput, err)
	}
	sharedSecret, err := k.priv.ECDH(ephPub)
	if err != nil {
		return "", fmt.Errorf("%w: ECDH: %w", errSchemeOutput, err)
	}

	okm := x963KDF(sharedSecret, ephPubBytes, kdfOutLen)
	encKey := okm[0:16]
	icb := okm[16:32]
	macKey := okm[32:64]

	// Verify MAC: HMAC-SHA256(mac_key, enc_msin)[0:8]
	h := hmac.New(sha256.New, macKey)
	h.Write(encMSIN)
	expectedMAC := h.Sum(nil)[:macTagLen]
	if !hmac.Equal(expectedMAC, macTag) {
		return "", fmt.Errorf("%w: wrong MAC", errSchemeOutput)
	}

	// Decrypt: AES-128-CTR(enc_key, icb, enc_msin)
	block, err := aes.NewCipher(encKey)
	if err != nil {
		return "", fmt.Errorf("udm: AES cipher: %w", err)
	}
	msinBytes := make([]byte, len(encMSIN))
	cipher.NewCTR(block, icb).XORKeyStream(msinBytes, encMSIN)

	return decodeMSINBCD(msinBytes), nil
}

// PublicKeyHex returns the hex-encoded public key for a given KeyID.
// Useful for displaying what needs to be provisioned on the SIM.
func (s *HNetKeyStore) PublicKeyHex(keyID int) (string, error) {
	k, ok := s.keys[keyID]
	if !ok {
		return "", fmt.Errorf("hnet: no key loaded for key_id %d", keyID)
	}
	return fmt.Sprintf("%x", k.priv.PublicKey().Bytes()), nil
}

// ── helpers ───────────────────────────────────────────────────────────────────

// loadECPrivateKey reads a PEM-encoded EC private key for the given SUCI scheme.
//
// Handles the formats produced by Open5GS and standard openssl:
//
//	curve25519-N.key  — single PKCS#8 block  (BEGIN PRIVATE KEY)
//	secp256r1-N.key   — EC PARAMETERS block followed by SEC1 block (BEGIN EC PRIVATE KEY)
//
// Iterates all PEM blocks so that an EC PARAMETERS preamble is skipped cleanly.
func loadECPrivateKey(path string, scheme int) (*ecdh.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read key file %q: %w", path, err)
	}

	// Collect all PEM blocks — secp256r1 keys ship with an EC PARAMETERS preamble.
	var blocks []*pem.Block
	rest := data
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		blocks = append(blocks, b)
	}
	if len(blocks) == 0 {
		return nil, fmt.Errorf("no PEM block found in %q", path)
	}

	for _, block := range blocks {
		switch block.Type {
		case "PRIVATE KEY": // PKCS#8 — openssl genpkey (X25519 and P-256)
			key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("parse PKCS8 key in %q: %w", path, err)
			}
			return toECDHKey(key, scheme, path)

		case "EC PRIVATE KEY": // SEC1 — openssl ecparam -genkey (P-256)
			ecKey, err := x509.ParseECPrivateKey(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("parse SEC1 EC key in %q: %w", path, err)
			}
			return ecKey.ECDH()
		}
		// "EC PARAMETERS" and other blocks are skipped.
	}

	// Last resort: raw 32-byte X25519 private scalar in a non-standard PEM wrapper.
	if scheme == suciProfileA && len(blocks[0].Bytes) == 32 {
		return ecdh.X25519().NewPrivateKey(blocks[0].Bytes)
	}

	return nil, fmt.Errorf("no recognised private key block in %q", path)
}

// toECDHKey converts a parsed PKCS#8 private key to *ecdh.PrivateKey,
// asserting the curve matches the expected SUCI scheme.
func toECDHKey(key any, scheme int, path string) (*ecdh.PrivateKey, error) {
	var expectedCurve ecdh.Curve
	if scheme == suciProfileA {
		expectedCurve = ecdh.X25519()
	} else {
		expectedCurve = ecdh.P256()
	}

	// Go 1.20+ returns *ecdh.PrivateKey for X25519; *ecdsa.PrivateKey for P-256.
	switch k := key.(type) {
	case *ecdh.PrivateKey:
		if k.Curve() != expectedCurve {
			return nil, fmt.Errorf("key in %q is wrong curve for scheme %d", path, scheme)
		}
		return k, nil
	case interface {
		ECDH() (*ecdh.PrivateKey, error)
	}: // *ecdsa.PrivateKey
		ecdhKey, err := k.ECDH()
		if err != nil {
			return nil, fmt.Errorf("convert ecdsa→ecdh in %q: %w", path, err)
		}
		if ecdhKey.Curve() != expectedCurve {
			return nil, fmt.Errorf("key in %q is wrong curve for scheme %d", path, scheme)
		}
		return ecdhKey, nil
	default:
		return nil, fmt.Errorf("unsupported key type %T in %q", key, path)
	}
}

// parseEphemeralKey reads the UE's ephemeral public key. Profile B "shall use
// point compression" (TS 33.501 Annex C.3.4.0), which crypto/ecdh does not read.
func parseEphemeralKey(scheme int, b []byte) (*ecdh.PublicKey, error) {
	if scheme == suciProfileA {
		return ecdh.X25519().NewPublicKey(b)
	}
	x, y := elliptic.UnmarshalCompressed(elliptic.P256(), b)
	if x == nil {
		return nil, errors.New("not a compressed P-256 point")
	}
	return (&ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}).ECDH()
}

// x963KDF is the ANSI-X9.63-KDF with SHA-256 (TS 33.501 Annex C.3.4.1 and
// C.3.4.2): Hash(Z || counter || SharedInfo) for counter = 1, 2, ...
func x963KDF(z, sharedInfo []byte, length int) []byte {
	out := make([]byte, 0, length+sha256.Size)
	for counter := uint32(1); len(out) < length; counter++ {
		h := sha256.New()
		h.Write(z)
		binary.Write(h, binary.BigEndian, counter) //nolint:errcheck // a hash does not fail
		h.Write(sharedInfo)
		out = h.Sum(out)
	}
	return out[:length]
}

// decodeMSINBCD returns the digits of a packed BCD MSIN, low nibble first
// (TS 33.501 Annex C.3.1; in C.4.3.1 MSIN 001002086 is 00 01 20 80 f6). A
// nibble that is not a digit gives a character that validateIMSI refuses.
func decodeMSINBCD(b []byte) string {
	digits := make([]byte, 0, len(b)*2)
	for i, by := range b {
		digits = append(digits, '0'+by&0x0F)
		if hi := by >> 4; hi != 0x0F || i != len(b)-1 {
			digits = append(digits, '0'+hi)
		}
	}
	return string(digits)
}
