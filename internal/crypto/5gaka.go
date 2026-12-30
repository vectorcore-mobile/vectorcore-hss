package crypto

// 5gaka.go — 5G-AKA key derivation on top of standard Milenage.
//
// References:
//   3GPP TS 33.501 Annex A.2 — KAUSF derivation
//   3GPP TS 33.501 Annex A.4 — XRES* derivation
//   3GPP TS 33.501 Annex A.5 — HXRES* derivation (AUSF)
//   3GPP TS 33.501 Annex A.6 — KSEAF derivation (AUSF)
//
// Milenage itself (RAND, XRES, CK, IK, AUTN) is computed by the existing
// GenerateEAPAKAVector function; we build KAUSF and XRES* on top of those outputs.

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"

	"github.com/svinson1121/vectorcore-hss/internal/models"
	"github.com/svinson1121/vectorcore-hss/internal/repository"
)

// FiveGAKAVector holds the 5G-AKA authentication vector returned to the AUSF.
type FiveGAKAVector struct {
	RAND     []byte // 16 bytes — random challenge
	AUTN     []byte // 16 bytes — authentication token (same as 4G)
	XRESStar []byte // 16 bytes — expected response (5G variant)
	KAUSF    []byte // 32 bytes — anchor key for the AUSF
	SQN      int64  // the SQN the vector was generated with
}

// Generate5GAKAVector produces a single 5G-AKA vector for the given subscriber.
// snn is the Serving Network Name, e.g. "5G:mnc435.mcc311.3gppnetwork.org".
// The SQN is atomically incremented in the database exactly once.
func Generate5GAKAVector(
	auc *models.AUC,
	profile *models.AlgorithmProfile,
	snn string,
	store repository.Repository,
	ctx context.Context,
) (*FiveGAKAVector, error) {
	// Step 1: Run standard Milenage to get CK, IK, XRES, AUTN, RAND.
	// GenerateEAPAKAVector handles SQN increment + Ki/OPc decoding.
	base, err := GenerateEAPAKAVector(auc, profile, store, ctx)
	if err != nil {
		return nil, err
	}

	// SQN XOR AK is the first 6 bytes of AUTN (already computed by Milenage).
	kausf := deriveKAUSF(base.CK, base.IK, snn, base.AUTN[0:6])
	xresStar := deriveXRESStar(base.CK, base.IK, snn, base.RAND, base.XRES)

	return &FiveGAKAVector{
		RAND:     base.RAND,
		AUTN:     base.AUTN,
		XRESStar: xresStar,
		KAUSF:    kausf,
		SQN:      base.SQN,
	}, nil
}

// ResyncAnd5GAKAVector handles an AUTS resync and re-generates a 5G-AKA vector.
// randHex and autsHex are the hex strings received from the AUSF.
func ResyncAnd5GAKAVector(
	auc *models.AUC,
	profile *models.AlgorithmProfile,
	snn string,
	randBytes, autsBytes []byte,
	store repository.Repository,
	ctx context.Context,
) (*FiveGAKAVector, error) {
	// Reconstruct the 30-byte resyncInfo expected by ResyncSQNFull: RAND(16) || AUTS(14)
	resyncInfo := append(randBytes, autsBytes...)
	newSQN, err := ResyncSQNFull(auc, profile, resyncInfo)
	if err != nil {
		return nil, err
	}
	if err := store.ResyncSQN(ctx, auc.AUCID, newSQN); err != nil {
		return nil, err
	}
	// Reload AUC with updated SQN.
	updated, err := store.GetAUCByID(ctx, auc.AUCID)
	if err != nil {
		return nil, err
	}
	return Generate5GAKAVector(updated, profile, snn, store, ctx)
}

// deriveKAUSF is TS 33.501 Annex A.2: KDF with KEY = CK || IK, FC = 0x6A,
// P0 = serving network name, P1 = SQN XOR AK.
func deriveKAUSF(ck, ik []byte, snn string, sqnXorAK []byte) []byte {
	return kdf(ckIK(ck, ik), 0x6A, []byte(snn), sqnXorAK)
}

// deriveXRESStar is TS 33.501 Annex A.4: KDF with KEY = CK || IK, FC = 0x6B,
// P0 = serving network name, P1 = RAND, P2 = XRES. "The (X)RES* is identified
// with the 128 least significant bits of the output of the KDF."
func deriveXRESStar(ck, ik []byte, snn string, rand, xres []byte) []byte {
	return kdf(ckIK(ck, ik), 0x6B, []byte(snn), rand, xres)[16:]
}

// HXRESStar is TS 33.501 Annex A.5: SHA-256 (not the KDF) over RAND || XRES*.
// "The H(X)RES* is identified with the 128 least significant bits of the
// output of the SHA-256 function."
func HXRESStar(rand, xresStar []byte) []byte {
	h := sha256.New()
	h.Write(rand)
	h.Write(xresStar)
	return h.Sum(nil)[16:]
}

// KSEAF is TS 33.501 Annex A.6: KDF with KEY = KAUSF, FC = 0x6C,
// P0 = serving network name.
func KSEAF(kausf []byte, snn string) []byte {
	return kdf(kausf, 0x6C, []byte(snn))
}

func ckIK(ck, ik []byte) []byte {
	return append(append(make([]byte, 0, len(ck)+len(ik)), ck...), ik...)
}

// kdf is the generic key derivation function the TS 33.501 Annex A clauses
// refer to: HMAC-SHA-256(key, FC || P0 || L0 || P1 || L1 ...), Li being the
// 2-byte length of Pi.
func kdf(key []byte, fc byte, params ...[]byte) []byte {
	s := []byte{fc}
	for _, p := range params {
		s = appendKDFParam(s, p)
	}
	return hmacSHA256(key, s)
}

// hmacSHA256 computes HMAC-SHA-256(key, data).
func hmacSHA256(key, data []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(data)
	return h.Sum(nil)
}
