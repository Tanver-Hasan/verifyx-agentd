package ldapconn

import (
	"encoding/hex"
	"errors"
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
