package bridge

import (
	"slices"
	"strings"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
)

// neverReturnedAttributes are attribute names the bridge never returns,
// never lets a filter name, and drops from ldap.allowed_attributes when the
// configuration is loaded, whatever the customer's allow-list says. They
// hold passwords, password hashes or history, or other secrets: returning
// one would hand a credential to the cloud, and filtering on one would let
// a caller probe its value.
//
// This is a deny-list of known secret-bearing names, matched without regard
// to case and on the base name (any option such as ";binary" or
// ";range=0-1499" is ignored). An attribute that is not on it is governed
// only by the allow-list. Each group is sorted; add a name only with a
// reason.
var neverReturnedAttributes = []string{
	// Active Directory password data: the NT and LM hashes and their
	// history, Kerberos keys and cleartext-equivalent supplemental
	// credentials, and the Unix/SFU password attributes AD can hold.
	"dBCSPwd", "lmPwdHistory", "msSFU30Password", "ntPwdHistory",
	"supplementalCredentials", "unicodePwd", "unixUserPassword", "userPassword",

	// Account and trust secrets: group managed service account passwords,
	// inter-domain trust keys, and LSA secret values (secret objects).
	"currentValue", "initialAuthIncoming", "initialAuthOutgoing", "msDS-ManagedPassword",
	"priorValue", "trustAuthIncoming", "trustAuthOutgoing",

	// LAPS: legacy and Windows LAPS local administrator and DSRM passwords,
	// cleartext and encrypted, with their history.
	"ms-Mcs-AdmPwd", "msLAPS-EncryptedDSRMPassword", "msLAPS-EncryptedDSRMPasswordHistory",
	"msLAPS-EncryptedPassword", "msLAPS-EncryptedPasswordHistory", "msLAPS-Password",

	// BitLocker and TPM: recovery passwords, key packages and the TPM
	// owner authorisation.
	"msFVE-KeyPackage", "msFVE-RecoveryPassword", "msTPM-OwnerInformation",

	// Credential roaming: roamed private keys and DPAPI master keys.
	"msPKIAccountCredentials", "msPKIDPAPIMasterKeys",

	// Other directories: OpenLDAP ppolicy and Netscape-style password
	// history, RFC 3112 authPassword, Samba hashes and history, MIT/FreeIPA
	// Kerberos keys, FreeIPA NT hash, and PKCS #12 bundles (private keys).
	"authPassword", "ipaNTHash", "krbMKey", "krbPrincipalKey", "passwordHistory",
	"pwdHistory", "sambaLMPassword", "sambaNTPassword", "sambaPasswordHistory", "userPKCS12",
}

// neverReturned maps the lower-case name to its spelling in the table.
var neverReturned = func() map[string]string {
	m := make(map[string]string, len(neverReturnedAttributes))
	for _, a := range neverReturnedAttributes {
		m[strings.ToLower(a)] = a
	}
	return m
}()

// NeverReturnedAttributes returns the never-returned attribute names (a
// copy, in table order).
func NeverReturnedAttributes() []string { return slices.Clone(neverReturnedAttributes) }

// neverReturnedName reports whether the attribute description name (with or
// without options) is on the never-returned list, and its table spelling.
func neverReturnedName(name string) (string, bool) {
	if i := strings.IndexByte(name, ';'); i >= 0 {
		name = name[:i]
	}
	canonical, ok := neverReturned[strings.ToLower(name)]
	return canonical, ok
}

// neverReturnedInFilter walks a compiled filter and returns the first
// never-returned attribute it names, in any kind of term (equality,
// substring, ordering, approximate, presence, extensible match). It checks
// names only; walkFilter applies the search rules.
func neverReturnedInFilter(p *ber.Packet) (string, bool) {
	check := func(raw *ber.Packet) (string, bool) {
		return neverReturnedName(ber.DecodeString(raw.Data.Bytes()))
	}
	switch p.Tag {
	case ldap.FilterAnd, ldap.FilterOr, ldap.FilterNot:
		for _, c := range p.Children {
			if name, ok := neverReturnedInFilter(c); ok {
				return name, true
			}
		}
	case ldap.FilterEqualityMatch, ldap.FilterSubstrings, ldap.FilterGreaterOrEqual,
		ldap.FilterLessOrEqual, ldap.FilterApproxMatch:
		if len(p.Children) > 0 {
			return check(p.Children[0])
		}
	case ldap.FilterPresent:
		return check(p)
	case ldap.FilterExtensibleMatch:
		for _, c := range p.Children {
			if c.Tag == ldap.MatchingRuleAssertionType {
				if name, ok := check(c); ok {
					return name, true
				}
			}
		}
	}
	return "", false
}

// isNeverReturned reports whether the attribute description name is on the
// never-returned list (case-insensitive, options ignored).
func isNeverReturned(name string) bool {
	_, ok := neverReturnedName(name)
	return ok
}
