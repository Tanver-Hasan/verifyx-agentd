package bridge

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/ldapconn"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/loopback"
)

// Defaults and hard limits for the bridge configuration.
const (
	DefaultListen           = "127.0.0.1:7391"
	DefaultMaxPageSize      = 500
	HardMaxPageSize         = 1000
	DefaultDialTimeout      = 5 * time.Second
	DefaultTLSTimeout       = 5 * time.Second
	DefaultOperationTimeout = 15 * time.Second
	maxTimeout              = 2 * time.Minute
	maxConfigBytes          = 1 << 20
	maxPasswordBytes        = 4096
)

// DefaultAllowedAttributes is the Active Directory attribute allow-list used
// when ldap.allowed_attributes is not set. objectCategory is on it because
// DefaultUserFilter and the VerifyX console's user lookup filter on it.
var DefaultAllowedAttributes = []string{
	"objectGUID", "sAMAccountName", "userPrincipalName", "mail", "givenName", "sn",
	"displayName", "memberOf", "userAccountControl", "distinguishedName", "cn",
	"objectClass", "objectCategory", "whenChanged", "uSNChanged", "member", "primaryGroupID",
}

var (
	connectorIDPattern   = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
	attributeNamePattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9-]{0,127}$`)
	envNamePattern       = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
)

// Duration is a time.Duration that decodes from a Go duration string ("5s").
type Duration time.Duration

// UnmarshalJSON accepts a duration string such as "5s" or "1m30s".
func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("duration must be a string such as \"5s\"")
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("invalid duration %q", s)
	}
	*d = Duration(v)
	return nil
}

// Config is the bridge configuration file (JSON, strict).
type Config struct {
	Listen      string     `json:"listen"`
	Issuer      string     `json:"issuer"`
	ConnectorID string     `json:"connector_id"`
	MaxPageSize int        `json:"max_page_size"`
	Timeouts    Timeouts   `json:"timeouts"`
	LDAP        LDAPConfig `json:"ldap"`

	// Credential verification (POST /v1/verify-credentials). See
	// config_verify.go for defaults and bounds.
	LoginAttributes    []string   `json:"login_attributes"`
	UserFilter         string     `json:"user_filter"`
	DefaultAttributes  []string   `json:"default_attributes"`
	GroupNameAttribute string     `json:"group_name_attribute"`
	NestedGroupLimit   int        `json:"nested_group_limit"`
	Auth               AuthConfig `json:"auth"`
	HPKE               HPKEConfig `json:"hpke"`
}

// Timeouts bound every network step.
type Timeouts struct {
	Dial         Duration `json:"dial"`
	TLSHandshake Duration `json:"tls_handshake"`
	Operation    Duration `json:"operation"`
}

// LDAPConfig describes the directory connection. The bind password is never
// inline: it comes from bind_password_file or the environment variable named
// by bind_password_env.
type LDAPConfig struct {
	URL               string   `json:"url"`
	StartTLS          bool     `json:"start_tls"`
	CAFile            string   `json:"ca_file"`
	ServerName        string   `json:"server_name"`
	BindDN            string   `json:"bind_dn"`
	BindPasswordFile  string   `json:"bind_password_file"`
	BindPasswordEnv   string   `json:"bind_password_env"`
	BaseDN            string   `json:"base_dn"`
	AllowedAttributes []string `json:"allowed_attributes"`
	// TrustAccountStateCodes (default true) lets credential verification
	// report password_verified true for the Active Directory bind sub-codes
	// that AD returns only after the password was checked (530, 531, 532,
	// 533, 701, 773; see doc.go). It has no effect on other directories.
	TrustAccountStateCodes *bool `json:"trust_account_state_codes"`

	// Resolved at load time; never serialized.
	bindPassword string
	rootCAs      *x509.CertPool
	address      string
	tlsMode      string
	serverName   string
	baseDN       *ldap.DN
	// droppedSecret lists the never-returned names removed from
	// AllowedAttributes (neverreturn.go).
	droppedSecret []string
}

// TLSMode reports "ldaps" or "starttls".
func (l *LDAPConfig) TLSMode() string { return l.tlsMode }

// TrustsAccountStateCodes reports ldap.trust_account_state_codes (default
// true).
func (l *LDAPConfig) TrustsAccountStateCodes() bool {
	return l.TrustAccountStateCodes == nil || *l.TrustAccountStateCodes
}

// EffectiveServerName is the hostname used for certificate verification.
func (l *LDAPConfig) EffectiveServerName() string { return l.serverName }

// LoadConfig reads, strictly decodes and validates the bridge configuration,
// and resolves the bind password and CA bundle. Any problem is an error; the
// bridge must not start on a partial configuration.
func LoadConfig(path string) (*Config, error) {
	raw, err := readConfigFile(path)
	if err != nil {
		return nil, err
	}
	return ParseConfig(raw)
}

// LoadConfigWithoutSecrets reads and validates the configuration like
// LoadConfig, but never reads the bind password: it checks only that exactly
// one password source is named. The result cannot bind to the directory
// (DirectoryConfig has an empty password); it serves diagnostics and the
// support bundle, which must not hold the password at all.
func LoadConfigWithoutSecrets(path string) (*Config, error) {
	raw, err := readConfigFile(path)
	if err != nil {
		return nil, err
	}
	return parseConfig(raw, false)
}

func readConfigFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("bridge config: open: %w", err)
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxConfigBytes+1))
	if err != nil {
		return nil, fmt.Errorf("bridge config: read: %w", err)
	}
	if len(raw) > maxConfigBytes {
		return nil, errors.New("bridge config: file too large")
	}
	return raw, nil
}

// ParseConfig decodes and validates a configuration document. Relative file
// paths inside it (ca_file, bind_password_file) resolve against the process
// working directory.
func ParseConfig(raw []byte) (*Config, error) {
	return parseConfig(raw, true)
}

// DirectoryConfig is the LDAP client configuration this bridge config
// describes. From LoadConfigWithoutSecrets it has no bind password, which
// ldapconn.New refuses; ldapconn.ProbeTLS does not need one.
func (c *Config) DirectoryConfig(log *slog.Logger) ldapconn.Config {
	return ldapconn.Config{
		Address:          c.LDAP.address,
		Mode:             c.LDAP.tlsMode,
		ServerName:       c.LDAP.serverName,
		RootCAs:          c.LDAP.rootCAs,
		BindDN:           c.LDAP.BindDN,
		BindPassword:     c.LDAP.bindPassword,
		DialTimeout:      time.Duration(c.Timeouts.Dial),
		TLSTimeout:       time.Duration(c.Timeouts.TLSHandshake),
		OperationTimeout: time.Duration(c.Timeouts.Operation),
		Logger:           log,
	}
}

func parseConfig(raw []byte, secrets bool) (*Config, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var cfg Config
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("bridge config: parse: %w", err)
	}
	if dec.More() {
		return nil, errors.New("bridge config: trailing data after JSON object")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("bridge config: trailing data after JSON object")
	}
	if err := cfg.validate(secrets); err != nil {
		return nil, fmt.Errorf("bridge config: %w", err)
	}
	return &cfg, nil
}

func (c *Config) validate(secrets bool) error {
	if c.Listen == "" {
		c.Listen = DefaultListen
	}
	if err := loopback.ValidateListen(c.Listen); err != nil {
		return err
	}
	if err := validateIssuer(c.Issuer); err != nil {
		return err
	}
	if !connectorIDPattern.MatchString(c.ConnectorID) {
		return errors.New("connector_id is required (letters, digits, '-' or '_', at most 128)")
	}
	if c.MaxPageSize == 0 {
		c.MaxPageSize = DefaultMaxPageSize
	}
	if c.MaxPageSize < 1 || c.MaxPageSize > HardMaxPageSize {
		return fmt.Errorf("max_page_size must be between 1 and %d", HardMaxPageSize)
	}
	if err := c.Timeouts.normalize(); err != nil {
		return err
	}
	if err := c.LDAP.validate(secrets); err != nil {
		return err
	}
	return c.validateVerify()
}

func validateIssuer(issuer string) error {
	if issuer == "" {
		return errors.New("issuer is required")
	}
	if len(issuer) > 2048 {
		return errors.New("issuer is too long")
	}
	u, err := url.Parse(issuer)
	if err != nil {
		return errors.New("issuer is not a valid URL")
	}
	if u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("issuer must be an https URL without credentials, query or fragment")
	}
	return nil
}

func (t *Timeouts) normalize() error {
	set := func(d *Duration, def time.Duration, name string) error {
		if *d == 0 {
			*d = Duration(def)
		}
		if time.Duration(*d) < 0 || time.Duration(*d) > maxTimeout {
			return fmt.Errorf("timeouts.%s must be between 0 and %s", name, maxTimeout)
		}
		return nil
	}
	if err := set(&t.Dial, DefaultDialTimeout, "dial"); err != nil {
		return err
	}
	if err := set(&t.TLSHandshake, DefaultTLSTimeout, "tls_handshake"); err != nil {
		return err
	}
	return set(&t.Operation, DefaultOperationTimeout, "operation")
}

func (l *LDAPConfig) validate(secrets bool) error {
	if err := l.validateURL(); err != nil {
		return err
	}
	if l.ServerName != "" {
		l.serverName = l.ServerName
	}
	if l.CAFile != "" {
		pem, err := os.ReadFile(l.CAFile)
		if err != nil {
			return fmt.Errorf("ldap.ca_file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return errors.New("ldap.ca_file contains no PEM certificates")
		}
		l.rootCAs = pool
	}
	if strings.TrimSpace(l.BindDN) == "" {
		return errors.New("ldap.bind_dn is required")
	}
	if _, err := ldap.ParseDN(l.BindDN); err != nil {
		return errors.New("ldap.bind_dn is not a valid DN")
	}
	if secrets {
		pw, err := l.loadPassword()
		if err != nil {
			return err
		}
		l.bindPassword = pw
	} else if err := l.checkPasswordSource(); err != nil {
		return err
	}
	if strings.TrimSpace(l.BaseDN) == "" {
		return errors.New("ldap.base_dn is required")
	}
	base, err := ldap.ParseDN(l.BaseDN)
	if err != nil || len(base.RDNs) == 0 {
		return errors.New("ldap.base_dn is not a valid DN")
	}
	l.baseDN = base
	if len(l.AllowedAttributes) == 0 {
		l.AllowedAttributes = append([]string(nil), DefaultAllowedAttributes...)
	}
	// A never-returned (secret-bearing) name is dropped, not refused: the
	// bridge still starts, and doctor, status and "config show" report it.
	// It is checked before the name pattern so that a spelling with an
	// option ("unicodePwd;binary") is dropped as well.
	kept := make([]string, 0, len(l.AllowedAttributes))
	l.droppedSecret = nil
	for _, a := range l.AllowedAttributes {
		if canonical, ok := neverReturnedName(a); ok {
			if !slices.Contains(l.droppedSecret, canonical) {
				l.droppedSecret = append(l.droppedSecret, canonical)
			}
			continue
		}
		if !attributeNamePattern.MatchString(a) {
			return fmt.Errorf("ldap.allowed_attributes: invalid attribute name %q", a)
		}
		kept = append(kept, a)
	}
	l.AllowedAttributes = kept
	return nil
}

// DroppedSecretAttributes returns the never-returned (secret-bearing)
// attribute names that ldap.allowed_attributes listed and the bridge
// dropped, in table spelling; nil when none.
func (c *Config) DroppedSecretAttributes() []string {
	return slices.Clone(c.LDAP.droppedSecret)
}

func (l *LDAPConfig) validateURL() error {
	if l.URL == "" {
		return errors.New("ldap.url is required")
	}
	u, err := url.Parse(l.URL)
	if err != nil {
		return errors.New("ldap.url is not a valid URL")
	}
	if u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("ldap.url must be scheme://host[:port] only")
	}
	host := u.Hostname()
	if host == "" {
		return errors.New("ldap.url must include a host")
	}
	port := u.Port()
	switch strings.ToLower(u.Scheme) {
	case "ldaps":
		if l.StartTLS {
			return errors.New("ldap.start_tls must not be set with ldaps://")
		}
		if port == "" {
			port = "636"
		}
		l.tlsMode = "ldaps"
	case "ldap":
		if !l.StartTLS {
			return errors.New("ldap.url uses ldap:// without start_tls: cleartext LDAP is not supported; use ldaps:// or set start_tls: true")
		}
		if port == "" {
			port = "389"
		}
		l.tlsMode = "starttls"
	default:
		return errors.New("ldap.url must use ldaps:// or ldap:// with start_tls")
	}
	l.address = net.JoinHostPort(host, port)
	l.serverName = host
	return nil
}

// checkPasswordSource validates where the bind password comes from without
// reading it.
func (l *LDAPConfig) checkPasswordSource() error {
	if (l.BindPasswordFile == "") == (l.BindPasswordEnv == "") {
		return errors.New("exactly one of ldap.bind_password_file or ldap.bind_password_env is required")
	}
	if l.BindPasswordEnv != "" && !envNamePattern.MatchString(l.BindPasswordEnv) {
		return errors.New("ldap.bind_password_env must be an environment variable name")
	}
	return nil
}

func (l *LDAPConfig) loadPassword() (string, error) {
	if err := l.checkPasswordSource(); err != nil {
		return "", err
	}
	var pw string
	if l.BindPasswordFile != "" {
		raw, err := os.ReadFile(l.BindPasswordFile)
		if err != nil {
			return "", fmt.Errorf("ldap.bind_password_file: %w", err)
		}
		if len(raw) > maxPasswordBytes {
			return "", errors.New("ldap.bind_password_file is too large")
		}
		pw = strings.TrimRight(string(raw), "\r\n")
	} else {
		if !envNamePattern.MatchString(l.BindPasswordEnv) {
			return "", errors.New("ldap.bind_password_env must be an environment variable name")
		}
		pw = os.Getenv(l.BindPasswordEnv)
		// Remove the secret from the process environment as soon as it is
		// read, so no child process (cloudflared) or later reader of the
		// environment can see it.
		if err := os.Unsetenv(l.BindPasswordEnv); err != nil {
			return "", errors.New("ldap.bind_password_env could not be cleared from the environment")
		}
	}
	// An empty password with a DN is an RFC 4513 section 5.1.2
	// unauthenticated bind, which many servers accept as anonymous.
	if pw == "" {
		return "", errors.New("ldap bind password is empty")
	}
	return pw, nil
}
