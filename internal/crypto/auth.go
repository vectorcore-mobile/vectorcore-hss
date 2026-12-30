package crypto

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	milenage "github.com/emakeev/milenage"

	"github.com/svinson1121/vectorcore-hss/internal/metrics"
	"github.com/svinson1121/vectorcore-hss/internal/models"
	"github.com/svinson1121/vectorcore-hss/internal/repository"
)

// LoadProfile fetches the AlgorithmProfile for an AUC if one is assigned.
// Returns nil, nil when no profile is set — callers use standard Milenage in that case.
func LoadProfile(ctx context.Context, store repository.Repository, profileID *int64) (*models.AlgorithmProfile, error) {
	if profileID == nil {
		return nil, nil
	}
	p, err := store.GetAlgorithmProfile(ctx, *profileID)
	if err == repository.ErrNotFound {
		// Profile was deleted — fall back to standard Milenage.
		return nil, nil
	}
	return p, err
}

type EUTRANVector struct {
	RAND  []byte
	XRES  []byte
	AUTN  []byte
	KASME []byte
}

func GenerateEUTRANVectors(auc *models.AUC, profile *models.AlgorithmProfile, plmn []byte, n uint32, store repository.Repository, ctx context.Context) ([]EUTRANVector, error) {
	// TS 33.401 §6.1.2: for E-UTRAN "the "separation bit" in the AMF field of
	// AUTN shall be set to 1", whatever the AUC has.
	auc, err := WithSeparationBit(auc, true)
	if err != nil {
		return nil, err
	}
	ki, err := hex.DecodeString(auc.Ki)
	if err != nil {
		return nil, fmt.Errorf("decode Ki: %w", err)
	}
	opc, err := hex.DecodeString(auc.OPc)
	if err != nil {
		return nil, fmt.Errorf("decode OPc: %w", err)
	}
	amf, err := hex.DecodeString(auc.AMF)
	if err != nil {
		return nil, fmt.Errorf("decode AMF: %w", err)
	}
	if len(plmn) != 3 {
		return nil, fmt.Errorf("PLMN must be 3 bytes, got %d", len(plmn))
	}

	updated, err := store.AtomicGetAndIncrementSQN(ctx, auc.AUCID, int64(n)*32)
	if err != nil {
		return nil, fmt.Errorf("increment SQN: %w", err)
	}
	// TS 33.102 §C.1.1.2: "SEQHE is incremented by 1, and the new counter value
	// is used to generate the next authentication vector". The stored SQN is the
	// one of the last vector of the batch.
	firstSQN := updated.SQN - int64(n-1)*32

	start := time.Now()
	vectors := make([]EUTRANVector, n)

	if profile != nil {
		// Custom profile path — use our own Milenage implementation.
		pc, err := decodeProfile(profile)
		if err != nil {
			return nil, err
		}
		for i := uint32(0); i < n; i++ {
			sqn := uint64(firstSQN + int64(i)*32)
			v, err := GenerateEUTRANVectorCustom(ki, opc, amf, sqn, plmn, pc)
			if err != nil {
				return nil, fmt.Errorf("generate vector %d: %w", i, err)
			}
			vectors[i] = v
		}
	} else {
		// Standard path — use the emakeev/milenage library.
		cipher, err := milenage.NewCipher(amf)
		if err != nil {
			return nil, fmt.Errorf("new cipher: %w", err)
		}
		for i := uint32(0); i < n; i++ {
			sqn := uint64(firstSQN + int64(i)*32)
			v, err := cipher.GenerateEutranVector(ki, opc, sqn, plmn)
			if err != nil {
				return nil, fmt.Errorf("generate vector %d: %w", i, err)
			}
			vectors[i] = EUTRANVector{RAND: v.Rand[:], XRES: v.Xres[:], AUTN: v.Autn[:], KASME: v.Kasme[:]}
		}
	}

	metrics.VectorGenerationDuration.WithLabelValues("eutran").Observe(time.Since(start).Seconds())
	return vectors, nil
}

// EAPAKAVector holds the quintuplet used for EAP-AKA authentication (SWx/non-3GPP access).
type EAPAKAVector struct {
	RAND []byte
	XRES []byte
	AUTN []byte
	CK   []byte // Confidentiality Key
	IK   []byte // Integrity Key
	SQN  int64  // the SQN the vector was generated with
}

// DeriveEAPAKAPrimeKeys derives CK' and IK' for EAP-AKA' per TS 33.402 Annex A.2.
// The SQN XOR AK input is the first six octets of AUTN.
func DeriveEAPAKAPrimeKeys(ck, ik []byte, anid string, sqnXorAK []byte) ([]byte, []byte, error) {
	if len(ck) != 16 || len(ik) != 16 {
		return nil, nil, fmt.Errorf("EAP-AKA' derivation requires 16-byte CK and IK")
	}
	if anid == "" {
		return nil, nil, fmt.Errorf("EAP-AKA' derivation requires ANID")
	}
	if len(sqnXorAK) != 6 {
		return nil, nil, fmt.Errorf("EAP-AKA' derivation requires 6-byte SQN XOR AK")
	}

	key := append(append([]byte{}, ck...), ik...)
	s := []byte{0x20}
	s = appendKDFParam(s, []byte(anid))
	s = appendKDFParam(s, sqnXorAK)

	mac := hmac.New(sha256.New, key)
	mac.Write(s)
	out := mac.Sum(nil)
	return out[:16], out[16:32], nil
}

func appendKDFParam(dst, p []byte) []byte {
	dst = append(dst, p...)
	var l [2]byte
	binary.BigEndian.PutUint16(l[:], uint16(len(p)))
	return append(dst, l[:]...)
}

// WithSeparationBit returns a copy of auc whose AMF has the separation bit
// (TS 33.102 Annex H: bit "0", the most significant one) set or cleared. The
// stored AUC is unchanged.
func WithSeparationBit(auc *models.AUC, set bool) (*models.AUC, error) {
	amf, err := hex.DecodeString(auc.AMF)
	if err != nil || len(amf) != 2 {
		return nil, fmt.Errorf("AMF %q must be 2 hex-encoded bytes", auc.AMF)
	}
	if set {
		amf[0] |= 0x80
	} else {
		amf[0] &^= 0x80
	}
	c := *auc
	c.AMF = hex.EncodeToString(amf)
	return &c, nil
}

// GenerateEAPAKAVector generates a single EAP-AKA quintuplet from the subscriber's
// AUC credentials. The SQN is atomically incremented in the database.
func GenerateEAPAKAVector(auc *models.AUC, profile *models.AlgorithmProfile, store repository.Repository, ctx context.Context) (*EAPAKAVector, error) {
	ki, err := hex.DecodeString(auc.Ki)
	if err != nil {
		return nil, fmt.Errorf("decode Ki: %w", err)
	}
	opc, err := hex.DecodeString(auc.OPc)
	if err != nil {
		return nil, fmt.Errorf("decode OPc: %w", err)
	}
	amf, err := hex.DecodeString(auc.AMF)
	if err != nil {
		return nil, fmt.Errorf("decode AMF: %w", err)
	}

	before, err := store.AtomicGetAndIncrementSQN(ctx, auc.AUCID, 32)
	if err != nil {
		return nil, fmt.Errorf("increment SQN: %w", err)
	}

	start := time.Now()
	sqn := uint64(before.SQN)

	var vec EAPAKAVector
	if profile != nil {
		pc, err := decodeProfile(profile)
		if err != nil {
			return nil, err
		}
		v, err := GenerateEAPAKAVectorCustom(ki, opc, amf, sqn, pc)
		if err != nil {
			return nil, fmt.Errorf("generate EAP-AKA vector: %w", err)
		}
		vec = v
	} else {
		cipher, err := milenage.NewCipher(amf)
		if err != nil {
			return nil, fmt.Errorf("new cipher: %w", err)
		}
		v, err := cipher.GenerateSIPAuthVector(ki, opc, sqn)
		if err != nil {
			return nil, fmt.Errorf("generate SIP auth vector: %w", err)
		}
		vec = EAPAKAVector{
			RAND: v.Rand[:],
			XRES: v.Xres[:],
			AUTN: v.Autn[:],
			CK:   v.ConfidentialityKey[:],
			IK:   v.IntegrityKey[:],
		}
	}

	metrics.VectorGenerationDuration.WithLabelValues("eap_aka").Observe(time.Since(start).Seconds())
	vec.SQN = before.SQN
	return &vec, nil
}

// ErrResyncMACS is a re-synchronisation whose AUTS does not verify: MAC-S
// differs (TS 33.102 §6.3.5 step 4).
var ErrResyncMACS = errors.New("MAC-S verification failed")

// Resynchronise processes info, RAND || AUTS, for a synchronisation failure
// (TS 33.102 §6.3.5) and returns the AUC to generate the new vectors from:
//
//   - "4. The HE/AuC verifies AUTS." "5. If the verification is successful the
//     HE/AuC resets the value of the counter SQN_HE to SQN_MS": reset is true.
//     The stored SQN is the last one used, so the next vector has a higher one.
//   - "6. The HE/AuC sends an authentication data response with a new batch of
//     authentication vectors", also when AUTS does not verify: the AUC is
//     returned as it is, and reset is false.
//
// Steps 2 and 3 (keep SQN_HE if the USIM would accept it) are left out: the
// parameters of the USIM's check (Annex C.2) are not known here.
func Resynchronise(ctx context.Context, store repository.Repository, auc *models.AUC, profile *models.AlgorithmProfile, info []byte) (_ *models.AUC, reset bool, _ error) {
	sqnMS, err := ResyncSQNFull(auc, profile, info)
	if errors.Is(err, ErrResyncMACS) {
		return auc, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if err := store.ResyncSQN(ctx, auc.AUCID, sqnMS); err != nil {
		return nil, false, err
	}
	updated := *auc
	updated.SQN = sqnMS
	return &updated, true, nil
}

func ResyncSQNFull(auc *models.AUC, profile *models.AlgorithmProfile, resyncInfo []byte) (int64, error) {
	if len(resyncInfo) != 30 {
		return 0, fmt.Errorf("ResyncInfo must be 30 bytes, got %d", len(resyncInfo))
	}
	ki, err := hex.DecodeString(auc.Ki)
	if err != nil {
		return 0, err
	}
	opc, err := hex.DecodeString(auc.OPc)
	if err != nil {
		return 0, err
	}

	if profile != nil {
		pc, err := decodeProfile(profile)
		if err != nil {
			return 0, err
		}
		return ResyncCustom(ki, opc, resyncInfo, pc)
	}

	// f1* takes a dummy AMF of 0000 (TS 33.102 6.3.3), not the subscriber's.
	cipher, err := milenage.NewCipher([]byte{0x00, 0x00})
	if err != nil {
		return 0, err
	}
	rand := resyncInfo[:16]
	auts := resyncInfo[16:]
	sqn, macS, err := cipher.GenerateResync(auts, ki, opc, rand)
	if err != nil {
		return 0, err
	}
	if !hmac.Equal(macS[:], auts[6:14]) {
		return 0, fmt.Errorf("milenage resync: %w", ErrResyncMACS)
	}
	return int64(sqn), nil
}
