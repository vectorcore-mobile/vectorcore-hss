// Package eapaka makes and reads the EAP packets of EAP-AKA' for the server
// side: RFC 3748 (EAP), RFC 4187 (messages and attributes) and RFC 5448
// (EAP-AKA'). It has no state and does not calculate keys.
package eapaka

import (
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/svinson1121/vectorcore-hss/internal/crypto"
)

// EAP codes, RFC 3748 §4.
const (
	CodeRequest  = 1
	CodeResponse = 2
	CodeSuccess  = 3
	CodeFailure  = 4
)

// EAP types: RFC 3748 §5.3.1, RFC 5448 §6.1.
const (
	TypeNak      = 3
	TypeAKAPrime = 50
)

// Subtypes, RFC 4187 §11.
const (
	SubtypeChallenge              = 1
	SubtypeAuthenticationReject   = 2
	SubtypeSynchronizationFailure = 4
	SubtypeNotification           = 12
	SubtypeClientError            = 14
)

// Attributes: RFC 4187 §11, RFC 5448 §6.2. Those below 128 are not skippable.
const (
	atRand            = 1
	atAutn            = 2
	atRes             = 3
	atAuts            = 4
	atMAC             = 11
	atNotification    = 12
	atClientErrorCode = 22
	atKDFInput        = 23
	atKDF             = 24
	atIV              = 129
	atEncrData        = 130
	atCheckcode       = 134
	atResultInd       = 135
)

// GeneralFailure is the notification for a failure before the challenge round
// succeeded (RFC 4187 §10.19): the P bit is set, so there is no AT_MAC (§9.10).
const GeneralFailure = 16384

const (
	headerSize    = 4 // code, identifier, length
	akaHeaderSize = 8 // and type, subtype, two reserved bytes
	kdfDefault    = 1 // RFC 5448 §3.2: CK' and IK' as in its §3.3
)

// Success and Failure "MUST NOT contain additional data", and their identifier
// is that of the response they answer (RFC 3748 §4.2).
func Success(id byte) []byte { return []byte{CodeSuccess, id, 0, headerSize} }
func Failure(id byte) []byte { return []byte{CodeFailure, id, 0, headerSize} }

// Challenge is the EAP-Request/AKA'-Challenge (RFC 4187 §9.3, RFC 5448 §3).
// networkName is the serving network name in 5G (TS 33.501 §6.1.3.1).
func Challenge(id byte, rand, autn []byte, networkName string, kAut []byte) ([]byte, error) {
	if len(rand) != 16 || len(autn) != 16 {
		return nil, errors.New("eapaka: RAND and AUTN must be 16 bytes")
	}
	if networkName == "" || len(networkName) > 1000 {
		// RFC 5448 §3.1: "MUST be non-empty"; RFC 4187 §8.1: at most 1024 bytes.
		return nil, errors.New("eapaka: network name is empty or too long")
	}
	return build(CodeRequest, id, SubtypeChallenge, kAut,
		attribute(atRand, 0, rand),
		attribute(atAutn, 0, autn),
		attribute(atKDF, kdfDefault, nil),
		attribute(atKDFInput, uint16(len(networkName)), []byte(networkName))), nil
}

// Notification is an EAP-Request/AKA'-Notification without AT_MAC (RFC 4187
// §9.10).
func Notification(id byte, code uint16) []byte {
	return build(CodeRequest, id, SubtypeNotification, nil, attribute(atNotification, code, nil))
}

// attribute starts, as all used here, with a two-byte field: a length, a value
// or reserved. It is padded with zeros to a multiple of 4 (RFC 4187 §8.1).
func attribute(typ byte, first uint16, value []byte) []byte {
	size := (4 + len(value) + 3) / 4 * 4
	a := make([]byte, size)
	a[0], a[1] = typ, byte(size/4)
	binary.BigEndian.PutUint16(a[2:], first)
	copy(a[4:], value)
	return a
}

// build makes the packet, with AT_MAC as the last attribute if there is a kAut.
func build(code, id, subtype byte, kAut []byte, attributes ...[]byte) []byte {
	p := []byte{code, id, 0, 0, TypeAKAPrime, subtype, 0, 0}
	for _, a := range attributes {
		p = append(p, a...)
	}
	if kAut != nil {
		p = append(p, attribute(atMAC, 0, make([]byte, crypto.EAPAKAPrimeMACSize))...)
	}
	binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
	if kAut != nil {
		copy(p[len(p)-crypto.EAPAKAPrimeMACSize:], crypto.EAPAKAPrimeMAC(kAut, p))
	}
	return p
}

// Response is an EAP-Response of the UE.
type Response struct {
	ID   byte
	Type byte

	packet     []byte
	subtype    byte
	attributes map[byte]span // of the known ones
}

// span is where the value of an attribute is, without type and length.
type span struct{ from, to int }

// Parse reads the EAP header. The rest is read by Decode, as an error there is
// answered to the UE, and one here cannot be.
func Parse(packet []byte) (*Response, error) {
	if len(packet) < headerSize+1 {
		return nil, errors.New("eapaka: packet is too short")
	}
	size := int(binary.BigEndian.Uint16(packet[2:]))
	if size < headerSize+1 || size > len(packet) {
		return nil, errors.New("eapaka: length of the packet is wrong")
	}
	if packet[0] != CodeResponse {
		return nil, fmt.Errorf("eapaka: code %d is not a response", packet[0])
	}
	// RFC 3748 §4: "Octets outside the range of the Length field should be
	// treated as Data Link Layer padding and MUST be ignored upon reception."
	return &Response{ID: packet[1], Type: packet[4], packet: append([]byte(nil), packet[:size]...)}, nil
}

// Decode reads the attributes and returns the subtype. RFC 4187 §6.3.2 has the
// errors: "a malformed attribute, a non-recognized non-skippable attribute, or
// a duplicate attribute".
func (r *Response) Decode() (subtype byte, err error) {
	if r.Type != TypeAKAPrime {
		return 0, fmt.Errorf("eapaka: type %d is not EAP-AKA'", r.Type)
	}
	if len(r.packet) < akaHeaderSize {
		return 0, errors.New("eapaka: packet is too short")
	}
	r.subtype, r.attributes = r.packet[5], map[byte]span{}
	for at := akaHeaderSize; at < len(r.packet); {
		if at+4 > len(r.packet) {
			return 0, errors.New("eapaka: attribute is cut off")
		}
		typ, size := r.packet[at], int(r.packet[at+1])*4
		if size == 0 || at+size > len(r.packet) {
			return 0, fmt.Errorf("eapaka: length of attribute %d is wrong", typ)
		}
		switch typ {
		case atRes, atAuts, atMAC, atNotification, atClientErrorCode, atKDF, atIV, atEncrData, atCheckcode, atResultInd:
			// A second AT_KDF is allowed only in a negotiation (RFC 5448 §3.2),
			// and we offer one value.
			if _, twice := r.attributes[typ]; twice {
				return 0, fmt.Errorf("eapaka: attribute %d is there twice", typ)
			}
			r.attributes[typ] = span{at + 2, at + size}
		default:
			if typ < 128 {
				return 0, fmt.Errorf("eapaka: attribute %d is not known or not for a server", typ)
			}
			// §8.1: skippable, "that particular attribute is ignored".
		}
		at += size
	}
	return r.subtype, nil
}

func (r *Response) value(typ byte) []byte {
	s, ok := r.attributes[typ]
	if !ok {
		return nil
	}
	return r.packet[s.from:s.to]
}

// verifyMAC checks AT_MAC (RFC 4187 §10.15): over the whole packet, "the value
// field of the MAC attribute is set to zero", in constant time.
func (r *Response) verifyMAC(kAut []byte) error {
	s, ok := r.attributes[atMAC]
	if !ok {
		return errors.New("eapaka: AT_MAC is missing")
	}
	if s.to-s.from != 2+crypto.EAPAKAPrimeMACSize {
		return errors.New("eapaka: length of AT_MAC is wrong")
	}
	zeroed := append([]byte(nil), r.packet...)
	clear(zeroed[s.from:s.to])
	if subtle.ConstantTimeCompare(crypto.EAPAKAPrimeMAC(kAut, zeroed), r.packet[s.from+2:s.to]) != 1 {
		return errors.New("eapaka: AT_MAC is wrong")
	}
	return nil
}

// CheckChallengeResponse checks an EAP-Response/AKA'-Challenge (RFC 4187 §9.4):
// AT_MAC before all others (§10.15), then AT_RES. No error means that the UE is
// authenticated.
func (r *Response) CheckChallengeResponse(kAut, xres []byte) error {
	if r.subtype != SubtypeChallenge {
		return fmt.Errorf("eapaka: subtype %d is not a challenge", r.subtype)
	}
	if err := r.verifyMAC(kAut); err != nil {
		return err
	}
	if r.value(atKDF) != nil {
		// RFC 5448 §3.2: we offer one value, and "if the peer has replied with
		// the first AT_KDF value, the server behaves as if AT_MAC of the
		// response had been incorrect". Any other one was not offered.
		return errors.New("eapaka: AT_KDF in the response")
	}
	for _, typ := range []byte{atAuts, atNotification, atClientErrorCode, atResultInd} {
		if r.value(typ) != nil { // §9.4; AT_RESULT_IND only "if it was included" in the request
			return fmt.Errorf("eapaka: attribute %d does not belong in a challenge response", typ)
		}
	}
	// RFC 4187 §10.13: a checkcode is over the AKA-Identity messages. We send
	// none, so there must be only the two reserved bytes.
	if c := r.value(atCheckcode); c != nil && len(c) != 2 {
		return errors.New("eapaka: AT_CHECKCODE is wrong")
	}
	// §10.8: the length in bits, the RES, and zeros up to a multiple of 4 bytes.
	v := r.value(atRes)
	if v == nil {
		return errors.New("eapaka: AT_RES is missing")
	}
	bits := int(binary.BigEndian.Uint16(v))
	if bits != 8*len(xres) || len(v) != 2+(len(xres)+3)/4*4 {
		return errors.New("eapaka: length of RES is wrong")
	}
	if subtle.ConstantTimeCompare(v[2:2+len(xres)], xres) != 1 {
		return errors.New("eapaka: RES is wrong")
	}
	return nil
}

// AUTS returns the AUTS of an EAP-Response/AKA'-Synchronization-Failure (RFC
// 4187 §9.6, §10.9).
func (r *Response) AUTS() ([]byte, error) {
	if r.subtype != SubtypeSynchronizationFailure {
		return nil, fmt.Errorf("eapaka: subtype %d is not a synchronisation failure", r.subtype)
	}
	v := r.value(atAuts)
	if len(v) != 14 {
		return nil, errors.New("eapaka: AT_AUTS is missing or has a wrong length")
	}
	for _, typ := range []byte{atMAC, atIV, atEncrData} {
		if r.value(typ) != nil {
			return nil, fmt.Errorf("eapaka: attribute %d in a synchronisation failure", typ)
		}
	}
	// RFC 5448 §3.2: the UE sends "a copy the AT_KDF attributes as they
	// appeared". A difference is a failure. Ours is one with the value 1.
	if k := r.value(atKDF); k != nil && (len(k) != 2 || binary.BigEndian.Uint16(k) != kdfDefault) {
		return nil, errors.New("eapaka: AT_KDF is not the one that was sent")
	}
	return append([]byte(nil), v...), nil
}
