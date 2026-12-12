package gitref

import (
	"encoding/hex"
	"fmt"
)

// OID is a 20-byte SHA-1 Git object ID. Using a fixed-size value array avoids
// per-ID heap string allocations in pack parsing, workflow verification, and
// branch ledger maps.
type OID [20]byte

// ZeroOID is the all-zero SHA-1 used by Git to mark ref creation or deletion.
var ZeroOID OID

// ParseOID parses a strict 40-character lowercase hexadecimal Git object ID.
func ParseOID(s string) (OID, error) {
	if len(s) != 40 {
		return ZeroOID, fmt.Errorf("malformed object ID %q", s)
	}
	var out OID
	for i := range 20 {
		hi, ok1 := lowerHex(s[2*i])
		lo, ok2 := lowerHex(s[2*i+1])
		if !ok1 || !ok2 {
			return ZeroOID, fmt.Errorf("malformed object ID %q", s)
		}
		out[i] = hi<<4 | lo
	}
	return out, nil
}

// ParseOIDBytes parses a strict 40-byte lowercase hexadecimal Git object ID.
func ParseOIDBytes(b []byte) (OID, error) {
	if len(b) != 40 {
		return ZeroOID, fmt.Errorf("malformed object ID %q", b)
	}
	var out OID
	for i := range 20 {
		hi, ok1 := lowerHex(b[2*i])
		lo, ok2 := lowerHex(b[2*i+1])
		if !ok1 || !ok2 {
			return ZeroOID, fmt.Errorf("malformed object ID %q", b)
		}
		out[i] = hi<<4 | lo
	}
	return out, nil
}

func lowerHex(b byte) (byte, bool) {
	switch {
	case b >= '0' && b <= '9':
		return b - '0', true
	case b >= 'a' && b <= 'f':
		return b - 'a' + 10, true
	default:
		return 0, false
	}
}

// IsZero reports whether o is the all-zero OID.
func (o OID) IsZero() bool { return o == ZeroOID }

// String returns the 40-character lowercase hex encoding of o.
func (o OID) String() string { return hex.EncodeToString(o[:]) }

// Short returns the first 7 lowercase hex characters of o for human messages.
func (o OID) Short() string { return o.String()[:7] }

// MarshalText encodes o as 40 lowercase hex characters.
func (o OID) MarshalText() ([]byte, error) {
	dst := make([]byte, 40)
	hex.Encode(dst, o[:])
	return dst, nil
}

// UnmarshalText decodes 40 lowercase hex characters into o.
func (o *OID) UnmarshalText(text []byte) error {
	parsed, err := ParseOIDBytes(text)
	if err != nil {
		return err
	}
	*o = parsed
	return nil
}
