package ldaptest

import (
	"encoding/binary"
	"fmt"
	"strconv"
)

// Fixture names. Every value is fake.
const (
	BaseDN      = "DC=corp,DC=example"
	ServiceDN   = "CN=svc-verifyx,OU=Service,DC=corp,DC=example"
	ServicePass = "Svc-Fake-Pass-1"
	AdaDN       = "CN=Ada Lovelace,OU=People,DC=corp,DC=example"
	AdaPass     = "Correct-Horse-Battery-1"
	StaffDN     = "CN=Staff,OU=Groups,DC=corp,DC=example"
	AllStaffDN  = "CN=All Staff,OU=Groups,DC=corp,DC=example"
	DomUsersDN  = "CN=Domain Users,CN=Users,DC=corp,DC=example"
	OutsideDN   = "CN=Partner Access,OU=Groups,DC=partner,DC=example"
	ManyDN      = "CN=Many Groups,OU=People,DC=corp,DC=example"
	ManyPass    = "Many-Pass-1"
	FarDN       = "CN=Far Groups,OU=People,DC=corp,DC=example"
	FarPass     = "Far-Pass-1"
	// StatePass is the password of every account-state user.
	StatePass = "State-Pass-1"
	// Naming contexts other than the domain (BaseDN), as Active Directory
	// publishes them, each with one entry in it.
	ConfigNC     = "CN=Configuration,DC=corp,DC=example"
	SchemaNC     = "CN=Schema,CN=Configuration,DC=corp,DC=example"
	DomainDNSNC  = "DC=DomainDnsZones,DC=corp,DC=example"
	ForestDNSNC  = "DC=ForestDnsZones,DC=corp,DC=example"
	ConfigEntry  = "CN=Sites,CN=Configuration,DC=corp,DC=example"
	DNSZoneEntry = "DC=corp.example,CN=MicrosoftDNS,DC=DomainDnsZones,DC=corp,DC=example"
	// PSODN is a fine-grained password policy (lockout threshold 4,
	// duration 5 minutes) that applies to the user "psouser".
	PSODN     = "CN=fgpp,CN=Password Settings Container,CN=System,DC=corp,DC=example"
	PSOUserDN = "CN=psouser,OU=People,DC=corp,DC=example"
	// SmartcardDN is a user whose userAccountControl has SMARTCARD_REQUIRED
	// (0x40000; NORMAL_ACCOUNT | SMARTCARD_REQUIRED = 262656). It binds with
	// StatePass, which a real smart-card-only account never could.
	SmartcardDN = "CN=smartcard,OU=People,DC=corp,DC=example"
)

// SetAttr replaces an attribute of the entry dn (for example the domain
// head's lockoutThreshold).
func (s *Server) SetAttr(dn, name string, values ...string) {
	if e := s.find(dn); e != nil {
		s.mu.Lock()
		e.Attrs[name] = b(values...)
		s.mu.Unlock()
	}
}

// DomainSID is the fixture domain's SID prefix (S-1-5-21-1001-2002-3003).
var DomainSID = []uint32{21, 1001, 2002, 3003}

// SID encodes a binary objectSid: S-1-5-<sub...>.
func SID(sub ...uint32) []byte {
	b := []byte{1, byte(len(sub)), 0, 0, 0, 0, 0, 5}
	for _, s := range sub {
		b = binary.LittleEndian.AppendUint32(b, s)
	}
	return b
}

func domainSID(rid uint32) []byte { return SID(append(append([]uint32(nil), DomainSID...), rid)...) }

// GUID returns a 16-byte objectGUID whose bytes are all n.
func GUID(n byte) []byte {
	g := make([]byte, 16)
	for i := range g {
		g[i] = n
	}
	return g
}

func b(s ...string) [][]byte {
	out := make([][]byte, len(s))
	for i, v := range s {
		out[i] = []byte(v)
	}
	return out
}

// StateUser is an account that binds with StatePass but is refused with an
// AD sub-code.
type StateUser struct {
	Login string // sAMAccountName and the left part of userPrincipalName
	Sub   string // AD diagnostic sub-code, e.g. "775"
}

// PPolicyUser is an account whose password-policy state a non-AD server
// reports with a draft-behera response control (ignored in AD mode).
type PPolicyUser struct{ Login, PPolicy string }

// PPolicyUsers covers every password-policy error the bridge interprets.
var PPolicyUsers = []PPolicyUser{{"pplocked", "account_locked"}, {"ppexpired", "password_expired"}, {"ppreset", "change_after_reset"}}

// StateUsers covers every AD sub-code the bridge maps.
var StateUsers = []StateUser{
	{"locked", "775"}, {"disabled", "533"}, {"pwexpired", "532"}, {"mustchange", "773"},
	{"acctexpired", "701"}, {"logonhours", "530"}, {"workstation", "531"}, {"nosuchuser", "525"},
	{"protected", "52f"}, {"toomanysids", "568"}, {"nologonright", "569"},
}

// AnyPasswordSubCodes are the sub-codes the fixture returns whatever the
// password: 775 (locked, measured) and 52f (Protected Users: the simple
// bind's NTLM path is refused before a password is judged; reported, not
// measured).
var AnyPasswordSubCodes = map[string]bool{"775": true, "52f": true}

func user(dn, sam string, guid byte, rid uint32) *Entry {
	return &Entry{DN: dn, Attrs: map[string][][]byte{
		"objectClass":       b("top", "person", "organizationalPerson", "user"),
		"objectCategory":    b("person"),
		"sAMAccountName":    b(sam),
		"userPrincipalName": b(sam + "@corp.example"),
		"mail":              b(sam + "@corp.example"),
		"cn":                b(sam),
		"objectGUID":        {GUID(guid)},
		"objectSid":         {domainSID(rid)},
		"primaryGroupID":    b("513"),
	}}
}

func group(dn, name string, guid byte, rid uint32, members ...string) *Entry {
	return &Entry{DN: dn, Attrs: map[string][][]byte{
		"objectClass": b("top", "group"),
		"cn":          b(name),
		"objectGUID":  {GUID(guid)},
		"objectSid":   {domainSID(rid)},
		"member":      b(members...),
	}}
}

// ADFixture adds an Active Directory-like tree: the domain head (no lockout
// policy: lockoutThreshold 0, lockoutDuration 10 minutes), the
// configuration, schema and DNS naming contexts with one entry each, the
// service account, Ada (direct member of Staff, Staff nested in All Staff,
// primary group Domain Users, memberOf also listing a group outside the base
// DN), one user per account state (the locked one is refused whatever the
// password, like data 775), two users sharing a mail address, a user under
// a fine-grained password policy, a smart-card-only user (SmartcardDN), and
// a user in manyGroups groups.
func (s *Server) ADFixture(manyGroups int) {
	s.AD = true
	s.NamingContexts = []string{BaseDN, ConfigNC, SchemaNC, DomainDNSNC, ForestDNSNC}
	head := &Entry{DN: BaseDN, Attrs: map[string][][]byte{
		"objectClass": b("top", "domain", "domainDNS"), "dc": b("corp"),
		"lockoutThreshold": b("0"), "lockoutDuration": b("-6000000000"), "lockOutObservationWindow": b("-6000000000"),
	}}
	others := []*Entry{
		{DN: ConfigNC, Attrs: map[string][][]byte{"objectClass": b("top", "configuration"), "cn": b("Configuration")}},
		{DN: ConfigEntry, Attrs: map[string][][]byte{"objectClass": b("top", "sitesContainer"), "cn": b("Sites"), "mail": b("config@corp.example")}},
		{DN: SchemaNC, Attrs: map[string][][]byte{"objectClass": b("top", "dMD"), "cn": b("Schema")}},
		{DN: DomainDNSNC, Attrs: map[string][][]byte{"objectClass": b("top", "domainDNS"), "dc": b("DomainDnsZones")}},
		{DN: DNSZoneEntry, Attrs: map[string][][]byte{"objectClass": b("top", "dnsZone"), "cn": b("corp.example"), "mail": b("zone@corp.example")}},
		{DN: ForestDNSNC, Attrs: map[string][][]byte{"objectClass": b("top", "domainDNS"), "dc": b("ForestDnsZones")}},
		{DN: PSODN, Attrs: map[string][][]byte{"objectClass": b("top", "msDS-PasswordSettings"), "cn": b("fgpp"),
			"msDS-LockoutThreshold": b("4"), "msDS-LockoutDuration": b("-3000000000")}},
	}
	svc := &Entry{DN: ServiceDN, Password: ServicePass, Attrs: map[string][][]byte{"objectClass": b("user"), "cn": b("svc-verifyx")}}
	ada := user(AdaDN, "ada", 0xa1, 1105)
	ada.Password = AdaPass
	ada.Attrs["givenName"] = b("Ada")
	ada.Attrs["sn"] = b("Lovelace")
	ada.Attrs["displayName"] = b("Ada Lovelace")
	ada.Attrs["memberOf"] = b(StaffDN, OutsideDN)
	ada.Attrs["unicodePwd"] = b("never-returned")
	entries := append([]*Entry{head}, others...)
	entries = append(entries,
		svc, ada,
		group(StaffDN, "Staff", 0xb1, 1201, AdaDN),
		group(AllStaffDN, "All Staff", 0xb2, 1202, StaffDN),
		group(DomUsersDN, "Domain Users", 0xb3, 513),
	)
	for i, st := range StateUsers {
		u := user(fmt.Sprintf("CN=%s,OU=People,%s", st.Login, BaseDN), st.Login, byte(0xc0+i), uint32(1300+i))
		u.Password = StatePass
		u.BindCode = 49 // invalidCredentials, refined by the AD sub-code
		u.BindDiag = ADBindDiag(st.Sub)
		u.BindAnyPassword = AnyPasswordSubCodes[st.Sub]
		entries = append(entries, u)
	}
	sc := user(SmartcardDN, "smartcard", 0x98, 1701)
	sc.Password = StatePass
	sc.Attrs["userAccountControl"] = b("262656")
	entries = append(entries, sc)
	pso := user(PSOUserDN, "psouser", 0x99, 1700)
	pso.Password = StatePass
	pso.Attrs["msDS-ResultantPSO"] = b(PSODN)
	entries = append(entries, pso)
	for i, n := range []string{"twin1", "twin2"} {
		u := user(fmt.Sprintf("CN=%s,OU=People,%s", n, BaseDN), n, byte(0xd0+i), uint32(1400+i))
		u.Attrs["mail"] = b("dup@corp.example")
		u.Password = StatePass
		entries = append(entries, u)
	}
	for i, pp := range PPolicyUsers {
		u := user(fmt.Sprintf("CN=%s,OU=People,%s", pp.Login, BaseDN), pp.Login, byte(0x90+i), uint32(1600+i))
		u.Password = StatePass
		u.PPolicy = pp.PPolicy
		entries = append(entries, u)
	}
	many := user(ManyDN, "many", 0xe0, 1500)
	many.Password = ManyPass
	entries = append(entries, many)
	for i := range manyGroups {
		dn := "CN=G" + strconv.Itoa(i) + ",OU=Groups," + BaseDN
		entries = append(entries, group(dn, "G"+strconv.Itoa(i), 0xf0, uint32(2000+i), ManyDN))
		many.Attrs["memberOf"] = append(many.Attrs["memberOf"], []byte(dn))
	}
	s.Add(entries...)
}

// AddFarUser adds a user who is a member of n groups that lie outside the
// base DN, so they are known only from the user's memberOf (which the
// server returns in ranges of MaxValRange values).
func (s *Server) AddFarUser(n int) {
	u := user(FarDN, "far", 0xe1, 1501)
	u.Password = FarPass
	for i := range n {
		u.Attrs["memberOf"] = append(u.Attrs["memberOf"], []byte("CN=FG"+strconv.Itoa(i)+",OU=Groups,DC=partner,DC=example"))
	}
	s.Add(u)
}
