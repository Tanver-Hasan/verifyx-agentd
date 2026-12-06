package ldapconn

import (
	"encoding/hex"
	"errors"
	"strings"
)

// GUIDToUUID converts an Active Directory objectGUID (16 bytes, Microsoft
// GUID layout) to its canonical string form. The first three fields are
// little-endian (Data1 uint32, Data2 uint16, Data3 uint16) and the last
// eight bytes are in order, so the byte array 0x33221100 5544 7766 8899...
// reads as 00112233-4455-6677-8899-aabbccddeeff.
func GUIDToUUID(b []byte) (string, error) {
	if len(b) != 16 {
		return "", errors.New("objectGUID must be 16 bytes")
	}
	ordered := []byte{
		b[3], b[2], b[1], b[0],
		b[5], b[4],
		b[7], b[6],
		b[8], b[9],
		b[10], b[11], b[12], b[13], b[14], b[15],
	}
	h := hex.EncodeToString(ordered)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32], nil
}

// UUIDToGUID is the inverse of GUIDToUUID: it converts a UUID in the
// lower-case canonical form (8-4-4-4-12 hexadecimal digits) to the 16
// objectGUID bytes as Active Directory stores them, so
// "00112233-4455-6677-8899-aabbccddeeff" becomes 33 22 11 00 55 44 77 66
// 88 99 aa bb cc dd ee ff. Any other form, including upper-case digits, is
// an error.
func UUIDToGUID(u string) ([]byte, error) {
	if !IsCanonicalUUID(u) {
		return nil, errors.New("not a lower-case canonical UUID")
	}
	b, err := hex.DecodeString(u[0:8] + u[9:13] + u[14:18] + u[19:23] + u[24:36])
	if err != nil || len(b) != 16 {
		return nil, errors.New("not a lower-case canonical UUID")
	}
	return []byte{
		b[3], b[2], b[1], b[0],
		b[5], b[4],
		b[7], b[6],
		b[8], b[9],
		b[10], b[11], b[12], b[13], b[14], b[15],
	}, nil
}

// CanonicalUUID returns u in the lower-case canonical form when u is a
// canonical UUID in either case (36 characters, hyphens at 8, 13, 18 and
// 23, hexadecimal digits elsewhere). Any other form (braces, no hyphens,
// another length, a "urn:uuid:" prefix) is refused.
func CanonicalUUID(u string) (string, bool) {
	if len(u) != 36 {
		return "", false
	}
	l := strings.ToLower(u)
	if !IsCanonicalUUID(l) {
		return "", false
	}
	return l, true
}

// IsCanonicalUUID reports whether u is a UUID in the lower-case canonical
// form: 36 characters, hyphens at 8, 13, 18 and 23, lower-case hexadecimal
// digits elsewhere.
func IsCanonicalUUID(u string) bool {
	if len(u) != 36 {
		return false
	}
	for i := 0; i < len(u); i++ {
		c := u[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
				return false
			}
		}
	}
	return true
}
