package bridge

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/ldapconn"
)

// maxRangeReads bounds the range-retrieval loop for one attribute (with
// AD's default MaxValRange of 1500 that is 1.5 million values; the caller's
// limit stops it far earlier).
const maxRangeReads = 1000

var errRangeLoop = errors.New("bridge: range retrieval did not advance")

// rangeBounds returns the low and high bound of a normalised range option
// (";range=<low>-<high|*>" from splitAttribute); last is true for "*".
func rangeBounds(opt string) (low, high uint64, last bool) {
	r := strings.TrimPrefix(opt, ";range=")
	ls, hs, _ := strings.Cut(r, "-")
	low, _ = strconv.ParseUint(ls, 10, 64)
	if hs == "*" {
		return low, 0, true
	}
	high, _ = strconv.ParseUint(hs, 10, 64)
	return low, high, false
}

// collectRanged appends the values of attr (plain, or one range of it)
// from e. next is the low bound of the following range, or -1 when the
// entry holds the plain attribute or the last range.
func collectRanged(e *ldapconn.Entry, attr string, out [][]byte) ([][]byte, int64, bool) {
	next, found := int64(-1), false
	for _, a := range e.Attributes {
		base, opt, err := splitAttribute(a.Name)
		if err != nil || !strings.EqualFold(base, attr) {
			continue
		}
		found = true
		out = append(out, a.Values...)
		if opt != "" {
			if _, high, last := rangeBounds(opt); !last {
				next = int64(high) + 1
			}
		}
	}
	return out, next, found
}

// allValues returns the values of a multi-valued attribute of the entry dn,
// following Active Directory range retrieval: a value list longer than the
// directory's MaxValRange (1500 by default) arrives as
// "<attr>;range=0-1499", and the next part is read with
// "<attr>;range=1500-*" until a range ending in "*". It stops once more
// than limit values are known and reports truncated. e is the entry as
// already read (its first part); the further parts are read with the
// service account's session.
func (s *Server) allValues(ctx context.Context, sess ldapconn.Session, dn string, e *ldapconn.Entry, attr string, limit int) ([][]byte, bool, error) {
	out, next, _ := collectRanged(e, attr, nil)
	for reads := 0; next >= 0; reads++ {
		if len(out) > limit {
			break
		}
		if reads == maxRangeReads {
			return nil, false, errRangeLoop
		}
		entries, _, err := sess.SearchAll(ctx, ldapconn.SearchRequest{
			BaseDN: dn, Scope: ldapconn.ScopeBase, Filter: "(objectClass=*)",
			Attributes: []string{fmt.Sprintf("%s;range=%d-*", attr, next)}, PageSize: 1, MaxBytes: verifyEntryMaxSize,
		}, 1)
		if err != nil {
			return nil, false, err
		}
		if len(entries) != 1 {
			return nil, false, errUserNotFound
		}
		prev := next
		var found bool
		out, next, found = collectRanged(&entries[0], attr, out)
		if !found {
			break // the server returned no further values
		}
		if next >= 0 && next <= prev {
			return nil, false, errRangeLoop
		}
	}
	if len(out) > limit {
		return out[:limit], true, nil
	}
	return out, next >= 0, nil
}
