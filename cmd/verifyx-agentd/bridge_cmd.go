package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/credkey"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/respkey"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/heartbeat"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/status"
)

const suiteName = "DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305 (kem 32, kdf 1, aead 3)"

// reportBridgeKeys records the key ring's public facts in the registry.
func reportBridgeKeys(reg *status.Registry, ring *credkey.Ring) {
	keys := ring.Keys()
	prevKID := ""
	var prevNotAfter *time.Time
	if len(keys) > 1 {
		prevKID, prevNotAfter = keys[1].KID, keys[1].NotAfter
	}
	reg.BridgeHPKEKey(keys[0].KID, keys[0].CreatedAt, prevKID, prevNotAfter)
}

// heartbeatKeys converts the ring's public keys to the heartbeat's
// bridge_keys entries.
func heartbeatKeys(keys []credkey.PublicKey) []heartbeat.BridgeKey {
	out := make([]heartbeat.BridgeKey, 0, len(keys))
	for _, k := range keys {
		e := heartbeat.BridgeKey{
			KID: k.KID, KEM: credkey.KEMID, KDF: credkey.KDFID, AEAD: credkey.AEADID,
			PublicKey: base64.RawURLEncoding.EncodeToString(k.Public), CreatedAt: k.CreatedAt.Unix(),
		}
		if k.NotAfter != nil {
			na := k.NotAfter.Unix()
			e.NotAfter = &na
		}
		out = append(out, e)
	}
	return out
}

// reportResponseKeys records the response-signing key's public facts in
// the registry.
func reportResponseKeys(reg *status.Registry, ring *respkey.Ring) {
	keys := ring.Keys()
	prevKID := ""
	var prevNotAfter *time.Time
	if len(keys) > 1 {
		prevKID, prevNotAfter = keys[1].KID, keys[1].NotAfter
	}
	reg.BridgeResponseKey(keys[0].KID, keys[0].CreatedAt, prevKID, prevNotAfter)
	reg.BridgeResponseSigningKey(ring.SigningKID())
}

// responseKeysHook returns the heartbeat's bridge_response_keys hook: an
// accepted answer ("stored" or "unchanged") confirms the kids that
// heartbeat sent, so the bridge signs with the newest confirmed key; any
// other answer confirms nothing and the signing key stays as it is. A
// rejection is logged when it starts, a change of signing key once (kids
// are public). Called from the heartbeat goroutine only.
func responseKeysHook(reg *status.Registry, ring *respkey.Ring) func(kids []string, result string) {
	last := ""
	return func(kids []string, result string) {
		changed := result != last
		last = result
		if !heartbeat.KeysAccepted(result) {
			if result == heartbeat.KeysResultRejected && changed {
				slog.Warn("control plane rejected the bridge response-signing keys", "event", "agentd_bridge_response_keys_rejected")
			}
			return
		}
		before := ring.SigningKID()
		ring.Confirm(kids)
		after := ring.SigningKID()
		reg.BridgeResponseSigningKey(after)
		if after != before {
			slog.Info("bridge responses are now signed with a key the control plane confirmed", "event", "agentd_bridge_response_key_confirmed", "kid", after)
		}
	}
}

// heartbeatResponseKeys converts the response-signing keys to the
// heartbeat's bridge_response_keys entries.
func heartbeatResponseKeys(keys []respkey.PublicKey) []heartbeat.BridgeResponseKey {
	out := make([]heartbeat.BridgeResponseKey, 0, len(keys))
	for _, k := range keys {
		e := heartbeat.BridgeResponseKey{
			KID: k.KID, Alg: respkey.Algorithm, Crv: respkey.Curve,
			X: base64.RawURLEncoding.EncodeToString(k.X), Y: base64.RawURLEncoding.EncodeToString(k.Y),
			CreatedAt: k.CreatedAt.Unix(),
		}
		if k.NotAfter != nil {
			na := k.NotAfter.Unix()
			e.NotAfter = &na
		}
		out = append(out, e)
	}
	return out
}

// cmdBridge: "bridge key show" and "bridge key rotate".
func cmdBridge(args []string, out io.Writer) error {
	if len(args) < 2 || args[0] != "key" || (args[1] != "show" && args[1] != "rotate") {
		return &exitError{code: 2, msg: "usage: verifyx-agentd bridge key show|rotate [--state <path>] [--bridge-config <path>] [--json]"}
	}
	sub := args[1]
	fs := flag.NewFlagSet("bridge key "+sub, flag.ContinueOnError)
	statePath := fs.String("state", "", "state file path (the keys live beside it)")
	bridgeConfig := fs.String("bridge-config", os.Getenv("VERIFYX_BRIDGE_CONFIG"), "bridge config (for hpke.previous_key_grace, which applies to both keys; the bind password is not read)")
	asJSON := fs.Bool("json", false, "show: emit JSON")
	if err := fs.Parse(args[2:]); err != nil {
		return err
	}
	path, err := statePathOrDefault(*statePath)
	if err != nil {
		return err
	}
	opts := credkey.Options{}
	if *bridgeConfig != "" {
		cfg, err := bridge.LoadConfigWithoutSecrets(*bridgeConfig)
		if err != nil {
			return err
		}
		opts.Grace = time.Duration(cfg.HPKE.PreviousKeyGrace)
	}
	keyPath := filepath.Join(filepath.Dir(path), credkey.FileName)
	respPath := filepath.Join(filepath.Dir(path), respkey.FileName)
	respOpts := respkey.Options{Grace: opts.Grace}
	var ring *credkey.Ring
	var resp *respkey.Ring
	hpkePending := false
	if sub == "rotate" {
		// Both keys rotate together, with the same grace period.
		if ring, resp, hpkePending, err = rotateBridgeKeys(keyPath, respPath, opts, respOpts); err != nil {
			return err
		}
	} else {
		if ring, err = credkey.Load(keyPath, opts); err != nil {
			return err
		}
		// An agent that last ran before response signing has no response
		// key yet; show says so instead of failing.
		if resp, err = respkey.Load(respPath, respOpts); err != nil && !errors.Is(err, respkey.ErrNoKey) {
			return err
		}
	}
	keys := ring.Keys()
	var respKeys []respkey.PublicKey
	if resp != nil {
		respKeys = resp.Keys()
	}
	if *asJSON && sub == "show" {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		doc := map[string]any{"bridge_keys": heartbeatKeys(keys)}
		if len(respKeys) > 0 {
			doc["bridge_response_keys"] = heartbeatResponseKeys(respKeys)
		}
		return enc.Encode(doc)
	}
	if sub == "rotate" {
		if hpkePending {
			fmt.Fprintln(out, "the password-encryption key was already rotated by an earlier \"bridge key rotate\" that stopped before the response-signing key; rotated only the response-signing key")
		} else {
			fmt.Fprintln(out, "rotated the bridge's password-encryption key and response-signing key")
		}
	}
	for i, k := range keys {
		label := "current key"
		if i > 0 {
			label = "previous key"
		}
		fmt.Fprintf(out, "%s:\n", label)
		fmt.Fprintf(out, "  kid:         %s\n", k.KID)
		fmt.Fprintf(out, "  suite:       %s\n", suiteName)
		fmt.Fprintf(out, "  public key:  %s\n", base64.RawURLEncoding.EncodeToString(k.Public))
		fmt.Fprintf(out, "  created:     %s\n", k.CreatedAt.UTC().Format(time.RFC3339))
		if k.NotAfter != nil {
			fmt.Fprintf(out, "  valid until: %s (then deleted)\n", k.NotAfter.UTC().Format(time.RFC3339))
		}
	}
	if len(respKeys) == 0 {
		fmt.Fprintln(out, "response-signing key: none yet (created when the agent starts with the bridge, or by \"bridge key rotate\")")
	}
	for i, k := range respKeys {
		label := "response-signing key, current"
		if i > 0 {
			label = "response-signing key, previous (published; signs until the new key is confirmed)"
		}
		fmt.Fprintf(out, "%s:\n", label)
		fmt.Fprintf(out, "  kid:         %s\n", k.KID)
		fmt.Fprintf(out, "  algorithm:   %s (%s)\n", respkey.Algorithm, respkey.Curve)
		fmt.Fprintf(out, "  x:           %s\n", base64.RawURLEncoding.EncodeToString(k.X))
		fmt.Fprintf(out, "  y:           %s\n", base64.RawURLEncoding.EncodeToString(k.Y))
		fmt.Fprintf(out, "  created:     %s\n", k.CreatedAt.UTC().Format(time.RFC3339))
		if k.NotAfter != nil {
			fmt.Fprintf(out, "  valid until: %s (then deleted)\n", k.NotAfter.UTC().Format(time.RFC3339))
		}
	}
	if sub == "rotate" {
		fmt.Fprintln(out, "\nA running agent picks the new keys up and publishes them to the control plane on its next heartbeat (within 30 s).")
	}
	return nil
}

// rotateBridgeKeys rotates both bridge keys with the same creation time.
//
// Both key files are loaded and validated (owner-only, parseable) before
// either is written, so a key file the command refuses leaves both keys as
// they were. The password-encryption key is written first. If writing the
// response-signing key then fails, the error says so, and the next run
// rotates only the response-signing key: a run that finds the
// password-encryption key rotated (it has a previous key, still in its
// grace period) and the response-signing key missing or created before it
// treats the earlier rotation as unfinished and completes it, instead of
// rotating the password-encryption key again and dropping its previous key
// before the grace period ends. A complete rotation gives both current keys
// the same creation time, so the run after it rotates both again.
//
// hpkePending reports that only the response-signing key was rotated.
func rotateBridgeKeys(keyPath, respPath string, opts credkey.Options, respOpts respkey.Options) (ring *credkey.Ring, resp *respkey.Ring, hpkePending bool, err error) {
	oldRing, err := credkey.Load(keyPath, opts)
	if err != nil && !errors.Is(err, credkey.ErrNoKey) {
		return nil, nil, false, fmt.Errorf("nothing was rotated: %w", err)
	}
	oldResp, err := respkey.Load(respPath, respOpts)
	if err != nil && !errors.Is(err, respkey.ErrNoKey) {
		return nil, nil, false, fmt.Errorf("nothing was rotated: %w", err)
	}
	if oldRing != nil && len(oldRing.Keys()) > 1 {
		hpkePending = oldResp == nil || oldResp.Keys()[0].CreatedAt.Before(oldRing.Current().CreatedAt)
	}
	at := time.Now().UTC()
	fixed := func() time.Time { return at }
	opts.Now, respOpts.Now = fixed, fixed
	if hpkePending {
		ring = oldRing
	} else if ring, err = credkey.Rotate(keyPath, opts); err != nil {
		return nil, nil, false, fmt.Errorf("nothing was rotated: %w", err)
	}
	if resp, err = rotateResponseKeyFn(respPath, respOpts); err != nil {
		return nil, nil, false, fmt.Errorf("the password-encryption key was rotated (current kid %s), the response-signing key was not: %w; "+
			"fix the cause and run \"bridge key rotate\" again: it rotates only the response-signing key", ring.Current().KID, err)
	}
	return ring, resp, hpkePending, nil
}

// Overridable for tests.
var (
	rotateResponseKeyFn           = respkey.Rotate
	stdinIsTerminalFn             = stdinIsTerminal
	promptPasswordFn              = readPasswordNoEcho
	stdinReader         io.Reader = os.Stdin
)

const verifyWarning = "This performs a real bind against the directory as this user. A wrong password counts toward the account's lockout policy."

// readPasswordSource returns the password from --password-file (a path, or
// "-" for standard input) or, without it, from a no-echo prompt on the
// terminal. Exactly one trailing newline is removed; passwords may contain
// spaces.
func readPasswordSource(file string, errOut io.Writer) ([]byte, error) {
	if file == "" {
		if !stdinIsTerminalFn() {
			return nil, errors.New("standard input is not a terminal; pass --password-file - to read the password from it")
		}
		fmt.Fprintln(errOut, verifyWarning)
		return promptPasswordFn("Password: ")
	}
	var r io.Reader
	if file == "-" {
		r = stdinReader
	} else {
		f, err := os.Open(file)
		if err != nil {
			return nil, fmt.Errorf("--password-file: %w", err)
		}
		defer f.Close()
		r = f
	}
	line, err := readLine(io.LimitReader(r, 2048))
	if err != nil {
		return nil, fmt.Errorf("--password-file: %w", err)
	}
	return line, nil
}

func trimNewline(b []byte) []byte {
	if n := len(b); n > 0 && b[n-1] == '\n' {
		b = b[:n-1]
		if n := len(b); n > 0 && b[n-1] == '\r' {
			b = b[:n-1]
		}
	}
	return b
}

// cmdDirectoryVerify runs one credential check locally through the same
// code path as POST /v1/verify-credentials, without HPKE.
func cmdDirectoryVerify(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("directory verify", flag.ContinueOnError)
	bridgeConfig := fs.String("bridge-config", os.Getenv("VERIFYX_BRIDGE_CONFIG"), "directory bridge config file")
	login := fs.String("login", "", "the identifier the user signs in with")
	passwordFile := fs.String("password-file", "", "read the password from this file; - reads standard input (default: prompt on the terminal)")
	groups := fs.String("groups", "direct", "none, direct or nested")
	attributes := fs.String("attributes", "", "comma-separated attributes to return (default: the config's default_attributes)")
	asJSON := fs.Bool("json", false, "print the result in the bridge's wire format")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *bridgeConfig == "" || *login == "" {
		return &exitError{code: 2, msg: "--bridge-config (or VERIFYX_BRIDGE_CONFIG) and --login are required"}
	}
	cfg, err := bridge.LoadConfig(*bridgeConfig)
	if err != nil {
		return err
	}
	password, err := readPasswordSource(*passwordFile, os.Stderr)
	if err != nil {
		return &exitError{code: 2, msg: err.Error()}
	}
	defer clear(password)
	if *passwordFile != "" {
		fmt.Fprintln(os.Stderr, verifyWarning)
	}
	srv, err := bridge.New(cfg, bridge.Deps{Logger: slog.New(slog.DiscardHandler), Version: version})
	if err != nil {
		return err
	}
	defer srv.Close()
	var attrs []string
	if *attributes != "" {
		for _, a := range strings.Split(*attributes, ",") {
			attrs = append(attrs, strings.TrimSpace(a))
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	res, err := srv.VerifyCredentials(ctx, bridge.VerifyRequest{Login: *login, Password: password, Attributes: attrs, Groups: *groups})
	if err != nil {
		if bridge.IsRejected(err) {
			return &exitError{code: 2, msg: "refused: " + bridge.QueryFailure(err)}
		}
		return &exitError{code: 1, msg: err.Error()}
	}
	if *asJSON {
		b, err := bridge.VerifyResponseJSON(res)
		if err != nil {
			return err
		}
		fmt.Fprintln(out, string(b))
	} else {
		writeVerifyResult(out, res)
	}
	if res.Result != bridge.ResultOK {
		return &exitError{code: 1}
	}
	return nil
}

// causeExplanations explain a logon_not_permitted cause to the operator
// running "directory verify" on the host. The cause is not part of the
// HTTP response.
var causeExplanations = map[string]string{
	bridge.CauseAccountRestriction:  "the directory refused the account (AD data 52f); a member of Protected Users cannot sign in with a password through an LDAP bind",
	bridge.CauseSmartcardRequired:   "the account requires a smart card (userAccountControl SMARTCARD_REQUIRED), so its password is random; no bind was tried",
	bridge.CauseTooManySIDs:         "the user is in too many groups for a logon token (AD data 568); reduce the user's group memberships",
	bridge.CauseLogonTypeNotGranted: "the account lacks the network logon right on the domain controller (AD data 569), for example through \"Deny access to this computer from the network\"",
}

func writeVerifyResult(out io.Writer, res *bridge.VerifyResult) {
	fmt.Fprintf(out, "result:    %s\n", res.Result)
	pv := "no (the directory's answer does not confirm the password)"
	if res.PasswordVerified {
		pv = "yes"
	}
	fmt.Fprintf(out, "password verified: %s\n", pv)
	fmt.Fprintf(out, "directory: %s\n", res.DirectoryKind)
	if res.RetryAfterSeconds > 0 {
		fmt.Fprintf(out, "retry in:  %d s (the bridge stops before the directory locks the account)\n", res.RetryAfterSeconds)
	}
	if why, ok := causeExplanations[res.Cause]; ok {
		fmt.Fprintf(out, "cause:     %s\n", why)
	}
	if res.User == nil {
		return
	}
	fmt.Fprintf(out, "dn:        %s\n", res.User.DN)
	fmt.Fprintf(out, "guid:      %s\n", res.User.ObjectGUID)
	names := make([]string, 0, len(res.User.Attributes))
	for n := range res.User.Attributes {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		for _, v := range res.User.Attributes[n].Values {
			fmt.Fprintf(out, "  %s: %s\n", n, v)
		}
	}
	if res.GroupsRequested {
		extra := ""
		if res.GroupsTruncated {
			extra = " (truncated at nested_group_limit)"
		}
		if res.GroupsFallback != "" {
			extra += " (nested not supported by this directory; direct groups shown)"
		}
		fmt.Fprintf(out, "groups: %d via %s%s\n", len(res.Groups), res.GroupsMechanism, extra)
		for _, g := range res.Groups {
			flags := ""
			if g.Primary {
				flags += " [primary]"
			}
			if g.GUIDUnavailable {
				flags += " [no guid]"
			}
			fmt.Fprintf(out, "  %s (%s)%s\n", g.Name, g.DN, flags)
		}
	}
}
