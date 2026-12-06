package ldapconn

import "testing"

func TestCanonicalUUID(t *testing.T) {
	const want = "00112233-4455-6677-8899-aabbccddeeff"
	for _, in := range []string{want, "00112233-4455-6677-8899-AABBCCDDEEFF", "00112233-4455-6677-8899-AaBbCcDdEeFf"} {
		if got, ok := CanonicalUUID(in); !ok || got != want {
			t.Errorf("CanonicalUUID(%q) = %q %v", in, got, ok)
		}
	}
	for _, in := range []string{
		"", "{" + want + "}", "00112233445566778899aabbccddeeff", want[:35], want + "0",
		"urn:uuid:" + want, "00112233-4455-6677-8899-aabbccddeefg", "00112233_4455-6677-8899-aabbccddeeff",
		"00112233-4455-6677-8899-aabbccddee\u212a", // KELVIN SIGN lower-cases to 'k'
	} {
		if got, ok := CanonicalUUID(in); ok {
			t.Errorf("CanonicalUUID(%q) accepted as %q", in, got)
		}
	}
}
