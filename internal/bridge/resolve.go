package bridge

import (
	"context"
	"errors"
	"log/slog"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/ldapconn"
)

// ResultOutOfScope: an entry with the requested id exists in the naming
// context that holds the base DN, but outside ldap.base_dn or not matching
// user_filter (POST /v1/resolve-groups only).
const ResultOutOfScope = "out_of_scope"

// ResolveResults is the closed set of POST /v1/resolve-groups results.
// ResultThrottled is part of the contract but not produced by this bridge
// (no per-user throttle applies to a lookup without a password; the global
// gate answers 429/503).
var ResolveResults = []string{
	ResultOK, ResultNotFound, ResultOutOfScope, ResultAmbiguous, ResultDirectoryDown, ResultThrottled,
}

// ErrResolveNotConfigured: the directory client cannot open service-account
// sessions, so groups cannot be resolved.
var ErrResolveNotConfigured = errors.New("bridge: group resolution is not configured")

// Active Directory account state.
const (
	// uacAccountDisable is ADS_UF_ACCOUNTDISABLE in userAccountControl.
	uacAccountDisable = 0x2
	// fileTimeUnixEpoch is 1970-01-01 in FILETIME (100 ns since 1601-01-01).
	fileTimeUnixEpoch = 116444736000000000
)

// resolveStateAttributes are read, on Active Directory, for account_enabled.
var resolveStateAttributes = []string{"userAccountControl", "accountExpires"}

// ResolveRequest is one group lookup by the user's immutable id.
type ResolveRequest struct {
	// ObjectGUID is the id /v1/verify-credentials returns as
	// user.object_guid: a canonical UUID, in either case (it is lower-cased
	// before use).
	ObjectGUID string
	// Groups is GroupsDirect or GroupsNested ("" means direct).
	Groups string
}

// ResolveResult is a completed lookup.
type ResolveResult struct {
	Result        string
	DirectoryKind string
	// AccountEnabled and AccountStateKnown are meaningful only for ok.
	AccountEnabled    bool
	AccountStateKnown bool
	Groups            []VerifyGroup
	GroupsTruncated   bool
	GroupsFallback    string
	GroupsMechanism   string
	RetryAfterSeconds int
}

type normalizedResolve struct {
	uuid   string
	groups string
}

func normalizeResolve(req ResolveRequest) (normalizedResolve, error) {
	var n normalizedResolve
	u, ok := ldapconn.CanonicalUUID(req.ObjectGUID)
	if !ok {
		return n, reject("bad_object_guid")
	}
	n.uuid = u
	switch req.Groups {
	case "":
		n.groups = GroupsDirect
	case GroupsDirect, GroupsNested:
		n.groups = req.Groups
	case GroupsNone:
		return n, reject("groups_none")
	default:
		return n, reject("bad_groups")
	}
	return n, nil
}

// ResolveGroups returns the groups and account state of the user whose
// objectGUID (or entryUUID) is req.ObjectGUID, read with the service
// account; the user is never bound as. It returns an error only when the
// lookup did not run (invalid input, not configured, rate or concurrency
// limit); every completed lookup, including a directory failure, is a
// result. The id, DNs and group names are never logged.
func (s *Server) ResolveGroups(ctx context.Context, req ResolveRequest) (*ResolveResult, error) {
	return s.resolveGroups(ctx, s.log, req)
}

func (s *Server) resolveGroups(ctx context.Context, log *slog.Logger, req ResolveRequest) (*ResolveResult, error) {
	if s.cred == nil {
		return nil, ErrResolveNotConfigured
	}
	n, err := normalizeResolve(req)
	if err != nil {
		return nil, err
	}
	// The same global gate as credential checks: no bypass.
	release, limited := s.gate.acquire()
	switch limited {
	case "rate_limited":
		return nil, ErrVerifyRateLimited
	case "busy":
		return nil, ErrVerifyBusy
	}
	defer release()
	start := s.now()
	res := s.resolve(ctx, n)
	// The one event per completed lookup: result code, duration, directory
	// kind, group count and the truncated flag. Never the id, a DN, a
	// filter or a group name.
	log.Info("bridge_resolve_groups",
		"result", res.Result,
		"duration_ms", s.now().Sub(start).Milliseconds(),
		"directory_kind", res.DirectoryKind,
		"group_count", len(res.Groups),
		"groups_truncated", res.GroupsTruncated,
	)
	return res, nil
}

func (s *Server) resolve(ctx context.Context, n normalizedResolve) *ResolveResult {
	res := &ResolveResult{Result: ResultDirectoryDown, DirectoryKind: KindUnknown}
	sess, err := s.cred.OpenSession(ctx)
	if err != nil {
		return res
	}
	defer sess.Close()
	ri, err := s.rootInfo(ctx, sess.RootDSE)
	if err != nil {
		// Without the directory kind the id attribute (objectGUID or
		// entryUUID) is unknown.
		return res
	}
	res.DirectoryKind = ri.kind
	idFilter, err := resolveIDFilter(n.uuid, ri.kind)
	if err != nil {
		return res
	}

	attrs := append([]string(nil), internalUserAttributes...)
	if ri.kind == KindActiveDirectory {
		attrs = append(attrs, resolveStateAttributes...)
	}
	entries, truncated, err := sess.SearchAll(ctx, ldapconn.SearchRequest{
		BaseDN: s.cfg.LDAP.BaseDN, Scope: ldapconn.ScopeSub, Filter: "(&" + s.cfg.UserFilter + idFilter + ")",
		Attributes: attrs, PageSize: 2, MaxBytes: verifyEntryMaxSize,
	}, 1)
	switch {
	case err != nil:
		return res
	case truncated:
		res.Result = ResultAmbiguous
		return res
	case len(entries) == 0 || entries[0].DN == "":
		out, err := s.outOfScope(ctx, sess, ri, idFilter)
		switch {
		case err != nil:
			return res
		case out:
			res.Result = ResultOutOfScope
		default:
			res.Result = ResultNotFound
		}
		return res
	}
	user := &entries[0]

	g, err := s.readGroups(ctx, sess, user.DN, user, n.groups, ri.kind)
	if err != nil {
		return res
	}
	res.Result = ResultOK
	res.Groups, res.GroupsTruncated, res.GroupsFallback, res.GroupsMechanism = g.groups, g.truncated, g.fallback, g.mechanism
	if ri.kind == KindActiveDirectory {
		res.AccountEnabled, res.AccountStateKnown = adAccountEnabled(user, s.now())
	} else {
		res.AccountEnabled, res.AccountStateKnown = true, false
	}
	return res
}

// resolveIDFilter is the id assertion for the ids entryUUID returns:
// objectGUID with every byte escaped on Active Directory; elsewhere either
// that objectGUID or entryUUID (RFC 4530), because verify-credentials
// returns objectGUID whenever an entry carries one, on any directory. A
// directory whose schema has no objectGUID evaluates that half of the OR as
// Undefined, so only entryUUID can match there. Two entries matching (one
// by each attribute) is ambiguous, never a guess.
func resolveIDFilter(uuid, kind string) (string, error) {
	guid, err := ldapconn.UUIDToGUID(uuid)
	if err != nil {
		return "", errors.New("bridge: bad uuid")
	}
	byGUID := "(objectGUID=" + escapeBytes(guid) + ")"
	if kind == KindActiveDirectory {
		return byGUID, nil
	}
	return "(|" + byGUID + "(entryUUID=" + ldap.EscapeFilter(uuid) + "))", nil
}

// outOfScope reports whether an entry with the id exists in the naming
// context that holds the base DN (after the search under the base DN with
// user_filter found none). It searches from that naming context's head
// with the id alone, asking for no attribute: the DN is used only to check
// the entry lies in that naming context, and is never returned or logged.
// When the naming contexts are unknown it reports false (not_found): the
// bridge never claims out_of_scope without evidence.
func (s *Server) outOfScope(ctx context.Context, sess ldapconn.Session, ri *rootInfo, idFilter string) (bool, error) {
	head := nearestNC(ri.ncs, s.cfg.LDAP.baseDN)
	if head == nil {
		return false, nil
	}
	entries, _, err := sess.SearchAll(ctx, ldapconn.SearchRequest{
		BaseDN: head.String(), Scope: ldapconn.ScopeSub, Filter: idFilter,
		Attributes: []string{"1.1"}, PageSize: 2, MaxBytes: verifyEntryMaxSize,
	}, 1)
	if err != nil {
		return false, err
	}
	for _, e := range entries {
		dn, err := ldap.ParseDN(e.DN)
		if err != nil || len(dn.RDNs) == 0 {
			continue
		}
		if sameNC(nearestNC(ri.ncs, dn), head) {
			return true, nil
		}
	}
	return false, nil
}

// adAccountEnabled reads account_enabled from an Active Directory user:
// false when userAccountControl has ACCOUNTDISABLE (0x2), or accountExpires
// is set (not 0 and not 0x7FFFFFFFFFFFFFFF) and not after now. A locked-out
// account is not disabled (lockout is temporary and is not in
// userAccountControl on current Active Directory). known is false, and
// enabled false (fail closed), when userAccountControl is unreadable or
// either attribute cannot be parsed.
func adAccountEnabled(e *ldapconn.Entry, now time.Time) (enabled, known bool) {
	uv, ok := firstValue(e, "userAccountControl")
	if !ok {
		return false, false
	}
	uac, err := strconv.ParseInt(strings.TrimSpace(uv), 10, 64)
	if err != nil {
		return false, false
	}
	if uac&uacAccountDisable != 0 {
		return false, true
	}
	if av, ok := firstValue(e, "accountExpires"); ok {
		exp, err := strconv.ParseInt(strings.TrimSpace(av), 10, 64)
		if err != nil || exp < 0 {
			return false, false
		}
		if exp != 0 && exp != math.MaxInt64 && !fileTime(exp).After(now) {
			return false, true
		}
	}
	return true, true
}

// fileTime converts a Windows FILETIME (100 ns intervals since 1601-01-01
// UTC) to a time.
func fileTime(ft int64) time.Time {
	d := ft - fileTimeUnixEpoch
	return time.Unix(d/10_000_000, (d%10_000_000)*100).UTC()
}
