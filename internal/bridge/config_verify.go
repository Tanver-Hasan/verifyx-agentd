package bridge

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
)

// Credential verification defaults and bounds.
const (
	DefaultUserFilter         = "(&(objectCategory=person)(objectClass=user))"
	DefaultGroupNameAttribute = "cn"
	DefaultNestedGroupLimit   = 500
	HardMaxNestedGroupLimit   = 5000
	DefaultMaxFailures        = 5
	DefaultFailureWindow      = 15 * time.Minute
	DefaultCooldown           = 15 * time.Minute
	DefaultMaxConcurrent      = 8
	DefaultRatePerMinute      = 120
	maxUserFilterLength       = 1024
)

// OpenLDAPUserFilter is a user_filter for OpenLDAP and other directories
// without objectCategory.
const OpenLDAPUserFilter = "(|(objectClass=inetOrgPerson)(objectClass=posixAccount))"

// defaultLoginAttributes are the default login attributes (Active
// Directory), in lookup order; those not on the allow-list are left out.
var defaultLoginAttributes = []string{"userPrincipalName", "sAMAccountName", "mail"}

// defaultVerifyAttributes is the default set of user attributes returned by
// a successful verification; those not on the allow-list are left out.
var defaultVerifyAttributes = []string{"userPrincipalName", "sAMAccountName", "mail", "givenName", "sn", "displayName"}

// AuthConfig bounds credential verification. On Active Directory the
// bridge reads the lockout threshold (domain policy, or the user's
// fine-grained policy when readable) and caps max_failures at the threshold
// minus 2, and, when cooldown is not set, shortens the cool-down to the
// directory's lockout duration (Config.EffectiveBudget). Elsewhere set
// max_failures below the directory's lockout threshold yourself.
type AuthConfig struct {
	MaxFailures   int      `json:"max_failures"`
	FailureWindow Duration `json:"failure_window"`
	Cooldown      Duration `json:"cooldown"`
	MaxConcurrent int      `json:"max_concurrent"`
	RatePerMinute int      `json:"rate_per_minute"`

	cooldownSet bool // cooldown was in the file (not the default)
}

// HPKEConfig configures the password encryption key.
type HPKEConfig struct {
	PreviousKeyGrace Duration `json:"previous_key_grace"`
}

func (c *Config) validateVerify() error {
	canonical := func(name string) (string, bool) {
		for _, a := range c.LDAP.AllowedAttributes {
			if strings.EqualFold(a, name) {
				return a, true
			}
		}
		return "", false
	}
	// A never-returned name is refused in these settings rather than
	// dropped: a sign-in would return it (default_attributes,
	// group_name_attribute) or match a typed value against it
	// (login_attributes, user_filter), which probes the secret.
	secret := func(setting, name string) error {
		if canonical, ok := neverReturnedName(name); ok {
			return fmt.Errorf("%s: %q is a secret-bearing attribute the bridge never returns or filters on", setting, canonical)
		}
		return nil
	}
	for _, a := range c.LoginAttributes {
		if err := secret("login_attributes", a); err != nil {
			return err
		}
	}
	for _, a := range c.DefaultAttributes {
		if err := secret("default_attributes", a); err != nil {
			return err
		}
	}
	if err := secret("group_name_attribute", c.GroupNameAttribute); err != nil {
		return err
	}
	if c.LoginAttributes == nil {
		for _, a := range defaultLoginAttributes {
			if n, ok := canonical(a); ok {
				c.LoginAttributes = append(c.LoginAttributes, n)
			}
		}
	} else {
		if len(c.LoginAttributes) == 0 {
			return errors.New("login_attributes must not be empty")
		}
		seen := map[string]bool{}
		for i, a := range c.LoginAttributes {
			n, ok := canonical(a)
			if !ok || !isLoginAttribute(n) {
				return fmt.Errorf("login_attributes: %q must be one of %s and on ldap.allowed_attributes", a, strings.Join(loginAttributeCandidates, ", "))
			}
			if seen[strings.ToLower(n)] {
				return fmt.Errorf("login_attributes: %q is listed twice", a)
			}
			seen[strings.ToLower(n)] = true
			c.LoginAttributes[i] = n
		}
	}
	if c.UserFilter == "" {
		c.UserFilter = DefaultUserFilter
	}
	if len(c.UserFilter) > maxUserFilterLength {
		return errors.New("user_filter is too long")
	}
	packet, err := ldap.CompileFilter(c.UserFilter)
	if err != nil {
		return errors.New("user_filter is not a valid LDAP filter")
	}
	if name, ok := neverReturnedInFilter(packet); ok {
		return fmt.Errorf("user_filter: %q is a secret-bearing attribute the bridge never returns or filters on", name)
	}
	if c.DefaultAttributes == nil {
		for _, a := range defaultVerifyAttributes {
			if n, ok := canonical(a); ok {
				c.DefaultAttributes = append(c.DefaultAttributes, n)
			}
		}
	} else {
		for i, a := range c.DefaultAttributes {
			n, ok := canonical(a)
			if !ok {
				return fmt.Errorf("default_attributes: %q is not on ldap.allowed_attributes", a)
			}
			c.DefaultAttributes[i] = n
		}
	}
	if c.GroupNameAttribute == "" {
		c.GroupNameAttribute = DefaultGroupNameAttribute
	}
	n, ok := canonical(c.GroupNameAttribute)
	if !ok {
		return fmt.Errorf("group_name_attribute: %q is not on ldap.allowed_attributes", c.GroupNameAttribute)
	}
	c.GroupNameAttribute = n
	if c.NestedGroupLimit == 0 {
		c.NestedGroupLimit = DefaultNestedGroupLimit
	}
	if c.NestedGroupLimit < 1 || c.NestedGroupLimit > HardMaxNestedGroupLimit {
		return fmt.Errorf("nested_group_limit must be between 1 and %d", HardMaxNestedGroupLimit)
	}
	if err := c.Auth.normalize(); err != nil {
		return err
	}
	if c.HPKE.PreviousKeyGrace == 0 {
		c.HPKE.PreviousKeyGrace = Duration(24 * time.Hour)
	}
	if g := time.Duration(c.HPKE.PreviousKeyGrace); g < time.Minute || g > 30*24*time.Hour {
		return errors.New("hpke.previous_key_grace must be between 1m and 720h")
	}
	return nil
}

func (a *AuthConfig) normalize() error {
	intIn := func(v *int, def, lo, hi int, name string) error {
		if *v == 0 {
			*v = def
		}
		if *v < lo || *v > hi {
			return fmt.Errorf("auth.%s must be between %d and %d", name, lo, hi)
		}
		return nil
	}
	durIn := func(v *Duration, def, lo, hi time.Duration, name string) error {
		if *v == 0 {
			*v = Duration(def)
		}
		if d := time.Duration(*v); d < lo || d > hi {
			return fmt.Errorf("auth.%s must be between %s and %s", name, lo, hi)
		}
		return nil
	}
	if err := intIn(&a.MaxFailures, DefaultMaxFailures, 1, 100, "max_failures"); err != nil {
		return err
	}
	if err := durIn(&a.FailureWindow, DefaultFailureWindow, time.Minute, 24*time.Hour, "failure_window"); err != nil {
		return err
	}
	a.cooldownSet = a.Cooldown != 0
	if err := durIn(&a.Cooldown, DefaultCooldown, time.Minute, 24*time.Hour, "cooldown"); err != nil {
		return err
	}
	if err := intIn(&a.MaxConcurrent, DefaultMaxConcurrent, 1, 256, "max_concurrent"); err != nil {
		return err
	}
	return intIn(&a.RatePerMinute, DefaultRatePerMinute, 1, 10000, "rate_per_minute")
}
