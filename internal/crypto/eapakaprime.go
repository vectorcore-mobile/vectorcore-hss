package crypto

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"fmt"

	"github.com/svinson1121/vectorcore-hss/internal/models"
	"github.com/svinson1121/vectorcore-hss/internal/repository"
)

// eapakaprime.go - keys of the EAP server for EAP-AKA' (RFC 5448, which TS
// 33.501 Annex F.1 makes the normative one). CK' and IK' are made by
// DeriveEAPAKAPrimeKeys.

// EAPAKAPrimeMACSize is the length of the MAC in AT_MAC (RFC 5448 §3.4.2).
const EAPAKAPrimeMACSize = 16

// EAPAKAPrimeKeys returns K_aut, for AT_MAC, and the EMSK of a full
// authentication. RFC 5448 §3.3:
//
//	MK    = PRF'(IK'|CK',"EAP-AKA'"|Identity)
//	K_aut = MK[128..383]
//	EMSK  = MK[1152..1663]
//
// The other parts of MK are for what is not used here: encrypted attributes,
// fast re-authentication and the MSK.
//
// For 5G, identity is the IMSI also if the UE sent a SUCI (TS 33.501 §F.3), and
// "the most significant 256 bits of EMSK" are KAUSF (§6.1.3.1 step 10).
func EAPAKAPrimeKeys(ckPrime, ikPrime []byte, identity string) (kAut, emsk []byte, err error) {
	if len(ckPrime) != 16 || len(ikPrime) != 16 {
		return nil, nil, fmt.Errorf("EAP-AKA' requires 16-byte CK' and IK'")
	}
	if identity == "" {
		return nil, nil, fmt.Errorf("EAP-AKA' requires an identity")
	}
	key := append(append([]byte{}, ikPrime...), ckPrime...)
	mk := prfPrime(key, []byte("EAP-AKA'"+identity), 1664/8)
	return mk[16:48], mk[144:208], nil
}

// prfPrime is PRF' of RFC 5448 §3.4.1: T1 | T2 | ..., with
// Tn = HMAC-SHA-256(K, Tn-1 | S | n). n is one byte, so size is at most 8160.
func prfPrime(key, s []byte, size int) []byte {
	var out, t []byte
	for n := byte(1); len(out) < size; n++ {
		mac := hmac.New(sha256.New, key)
		mac.Write(t)
		mac.Write(s)
		mac.Write([]byte{n})
		t = mac.Sum(nil)
		out = append(out, t...)
	}
	return out[:size]
}

// EAPAKAPrimeMAC is HMAC-SHA-256-128 over an EAP packet in which the MAC is
// zero (RFC 5448 §3.4.2, RFC 4187 §10.15).
func EAPAKAPrimeMAC(kAut, packet []byte) []byte {
	mac := hmac.New(sha256.New, kAut)
	mac.Write(packet)
	return mac.Sum(nil)[:EAPAKAPrimeMACSize]
}

// EAPAKAPrimeVector is AV' of TS 33.501 §6.1.3.1 step 2.
type EAPAKAPrimeVector struct {
	RAND    []byte
	XRES    []byte
	AUTN    []byte
	CKPrime []byte
	IKPrime []byte
	SQN     int64 // the SQN the vector was generated with
}

// GenerateEAPAKAPrimeVector is TS 33.501 §6.1.3.1 step 1: a vector with the
// "separation bit = 1", in which CK' and IK' replace CK and IK. Annex A.3: "the
// serving network name [...] shall be used as the value of access network
// identity".
func GenerateEAPAKAPrimeVector(auc *models.AUC, profile *models.AlgorithmProfile, snn string, store repository.Repository, ctx context.Context) (*EAPAKAPrimeVector, error) {
	auc, err := WithSeparationBit(auc, true)
	if err != nil {
		return nil, err
	}
	v, err := GenerateEAPAKAVector(auc, profile, store, ctx)
	if err != nil {
		return nil, err
	}
	ckPrime, ikPrime, err := DeriveEAPAKAPrimeKeys(v.CK, v.IK, snn, v.AUTN[:6])
	if err != nil {
		return nil, err
	}
	return &EAPAKAPrimeVector{RAND: v.RAND, XRES: v.XRES, AUTN: v.AUTN, CKPrime: ckPrime, IKPrime: ikPrime, SQN: v.SQN}, nil
}
