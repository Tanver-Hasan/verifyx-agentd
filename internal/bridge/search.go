package bridge

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"

	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/ldapconn"
	"github.com/Tanver-Hasan/verifyx-agentd/internal/bridge/reqauth"
)

const (
	maxFilterLength = 4096
	maxFilterNodes  = 256
	maxAttributes   = 64
)

// Extensible-match rules a filter may use: Active Directory bitwise AND/OR
// and LDAP_MATCHING_RULE_IN_CHAIN for nested group membership.
var allowedMatchingRules = map[string]bool{
	"1.2.840.113556.1.4.803":  true,
	"1.2.840.113556.1.4.804":  true,
	"1.2.840.113556.1.4.1941": true,
}

// Attributes returned base64-encoded regardless of content.
var binaryAttributes = map[string]bool{"objectguid": true, "objectsid": true}

type searchRequestBody struct {
	BaseDN     *string  `json:"base_dn"`
	Scope      string   `json:"scope"`
	Filter     string   `json:"filter"`
	Attributes []string `json:"attributes"`
	PageSize   int      `json:"page_size"`
	Cookie     string   `json:"cookie"`
}

type searchResponseBody struct {
	Entries []searchEntry `json:"entries"`
	Cookie  string        `json:"cookie,omitempty"`
}

type searchEntry struct {
	DN         string                    `json:"dn"`
	Attributes map[string]attributeValue `json:"attributes"`
}

type attributeValue struct {
	Values []string `json:"values"`
	// Encoding is "base64" when Values are base64 (standard, padded).
	Encoding string `json:"encoding,omitempty"`
	// UUID is the canonical form of an objectGUID value.
	UUID string `json:"uuid,omitempty"`
}

// badRequest carries a log-only reason for a 400.
type badRequest struct{ reason string }

func (b *badRequest) Error() string { return b.reason }

func reject(reason string) error { return &badRequest{reason: reason} }

func (s *Server) handleSearch(ctx context.Context, w http.ResponseWriter, log *slog.Logger, reqID string, verified *reqauth.Verified) {
	req, attrs, err := s.parseSearch(verified.Body)
	if err == nil {
		err = s.checkNamingContext(ctx, req.BaseDN)
	}
	if err != nil {
		var br *badRequest
		if !errors.As(err, &br) {
			// The naming contexts could not be read: fail closed.
			log.Warn("bridge_search_failed", "error_kind", errorKind(err))
			writeError(w, http.StatusBadGateway, "directory_unavailable", reqID)
			return
		}
		log.Warn("bridge_search_rejected", "reason", br.reason)
		writeError(w, http.StatusBadRequest, "invalid_request", reqID)
		return
	}
	res, err := s.dir.Search(ctx, req)
	if err != nil {
		kind := errorKind(err)
		log.Warn("bridge_search_failed", "error_kind", kind)
		switch kind {
		case "result_too_large":
			writeError(w, http.StatusUnprocessableEntity, "result_too_large", reqID)
		case "cursor_expired":
			// The caller restarts the search from the first page.
			writeError(w, http.StatusGone, "cursor_expired", reqID)
		case "cursor_mismatch":
			writeError(w, http.StatusBadRequest, "invalid_request", reqID)
		case "cursor_busy":
			writeError(w, http.StatusConflict, "cursor_busy", reqID)
		case "too_many_cursors":
			w.Header().Set("Retry-After", "30")
			writeError(w, http.StatusServiceUnavailable, "too_many_cursors", reqID)
		default:
			writeError(w, http.StatusBadGateway, "directory_unavailable", reqID)
		}
		return
	}
	out := searchResponseBody{Entries: make([]searchEntry, 0, len(res.Entries)), Cookie: res.Cursor}
	for _, e := range res.Entries {
		out.Entries = append(out.Entries, s.formatEntry(e, attrs))
	}
	b, err := json.Marshal(out)
	if err != nil {
		log.Error("bridge_search_encode_failed", "error", err.Error())
		writeError(w, http.StatusInternalServerError, "internal_error", reqID)
		return
	}
	if len(b) > maxResponseBytes {
		log.Warn("bridge_search_failed", "error_kind", "result_too_large")
		writeError(w, http.StatusUnprocessableEntity, "result_too_large", reqID)
		return
	}
	log.Info("bridge_search_ok",
		"scope", req.Scope,
		"page_size", req.PageSize,
		"entries", len(out.Entries),
		"attributes", len(req.Attributes),
		"filter_length", len(req.Filter),
		"more", out.Cookie != "",
	)
	writeRaw(w, http.StatusOK, b)
}

// parseSearch strictly decodes and validates a search request. It returns
// the directory request and the set of requested attributes (lower-case).
func (s *Server) parseSearch(body []byte) (ldapconn.SearchRequest, map[string]bool, error) {
	var zero ldapconn.SearchRequest
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	var in searchRequestBody
	if err := dec.Decode(&in); err != nil {
		return zero, nil, reject("malformed_json")
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return zero, nil, reject("trailing_data")
	}
	return s.validateSearch(in)
}

// validateSearch applies every search rule (base DN confinement, scope,
// filter length and walk, attribute allow-list and options, page size,
// cursor shape) to a decoded request. The HTTP handler and Query both use
// it; there is no other path to the directory.
func (s *Server) validateSearch(in searchRequestBody) (ldapconn.SearchRequest, map[string]bool, error) {
	var zero ldapconn.SearchRequest
	base := s.cfg.LDAP.BaseDN
	if in.BaseDN != nil {
		dn, err := ldap.ParseDN(*in.BaseDN)
		if err != nil || len(dn.RDNs) == 0 {
			return zero, nil, reject("bad_base_dn")
		}
		if !s.cfg.LDAP.baseDN.EqualFold(dn) && !s.cfg.LDAP.baseDN.AncestorOfFold(dn) {
			return zero, nil, reject("base_dn_out_of_scope")
		}
		base = *in.BaseDN
	}

	var scope ldapconn.Scope
	switch in.Scope {
	case "base":
		scope = ldapconn.ScopeBase
	case "one":
		scope = ldapconn.ScopeOne
	case "sub":
		scope = ldapconn.ScopeSub
	default:
		return zero, nil, reject("bad_scope")
	}

	if in.Filter == "" || len(in.Filter) > maxFilterLength {
		return zero, nil, reject("bad_filter_length")
	}
	if err := s.checkFilter(in.Filter); err != nil {
		return zero, nil, err
	}

	if len(in.Attributes) > maxAttributes {
		return zero, nil, reject("too_many_attributes")
	}
	requested := make(map[string]bool)
	var attrs []string
	names := in.Attributes
	if len(names) == 0 {
		names = s.cfg.LDAP.AllowedAttributes
	}
	seen := make(map[string]bool)
	for _, a := range names {
		// A never-returned name is refused like a name off the allow-list,
		// whatever option it carries ("unicodePwd;binary"), even if the
		// allow-list were to contain it (neverreturn.go).
		if isNeverReturned(a) {
			return zero, nil, reject("attribute_not_allowed")
		}
		base, rangeOpt, err := splitAttribute(a)
		if err != nil {
			return zero, nil, err
		}
		canonical, ok := s.allow[strings.ToLower(base)]
		if !ok {
			return zero, nil, reject("attribute_not_allowed")
		}
		requested[strings.ToLower(canonical)] = true
		name := canonical + rangeOpt
		if !seen[strings.ToLower(name)] {
			seen[strings.ToLower(name)] = true
			attrs = append(attrs, name)
		}
	}

	if in.PageSize == 0 {
		in.PageSize = s.cfg.MaxPageSize
	}
	if in.PageSize < 1 || in.PageSize > s.cfg.MaxPageSize {
		return zero, nil, reject("page_size_out_of_range")
	}

	if in.Cookie != "" && !ldapconn.ValidCursor(in.Cookie) {
		return zero, nil, reject("bad_cursor")
	}

	return ldapconn.SearchRequest{
		BaseDN:     base,
		Scope:      scope,
		Filter:     in.Filter,
		Attributes: attrs,
		PageSize:   uint32(in.PageSize),
		Cursor:     in.Cookie,
		MaxEntries: in.PageSize,
		MaxBytes:   maxResponseBytes / 2,
	}, requested, nil
}

// checkFilter compiles an RFC 4515 filter with go-ldap and walks the result:
// every attribute it names must be allow-listed.
func (s *Server) checkFilter(filter string) error {
	packet, err := ldap.CompileFilter(filter)
	if err != nil {
		return reject("malformed_filter")
	}
	nodes := 0
	return s.walkFilter(packet, &nodes)
}

func (s *Server) walkFilter(p *ber.Packet, nodes *int) error {
	*nodes++
	if *nodes > maxFilterNodes {
		return reject("filter_too_complex")
	}
	if p.ClassType != ber.ClassContext {
		return reject("malformed_filter")
	}
	switch p.Tag {
	case ldap.FilterAnd, ldap.FilterOr, ldap.FilterNot:
		if len(p.Children) == 0 {
			return reject("malformed_filter")
		}
		for _, c := range p.Children {
			if err := s.walkFilter(c, nodes); err != nil {
				return err
			}
		}
		return nil
	case ldap.FilterEqualityMatch, ldap.FilterSubstrings, ldap.FilterGreaterOrEqual,
		ldap.FilterLessOrEqual, ldap.FilterApproxMatch:
		if len(p.Children) == 0 {
			return reject("malformed_filter")
		}
		return s.checkAttr(ber.DecodeString(p.Children[0].Data.Bytes()))
	case ldap.FilterPresent:
		return s.checkAttr(ber.DecodeString(p.Data.Bytes()))
	case ldap.FilterExtensibleMatch:
		hasType := false
		for _, c := range p.Children {
			switch c.Tag {
			case ldap.MatchingRuleAssertionMatchingRule:
				if !allowedMatchingRules[ber.DecodeString(c.Data.Bytes())] {
					return reject("matching_rule_not_allowed")
				}
			case ldap.MatchingRuleAssertionType:
				hasType = true
				if err := s.checkAttr(ber.DecodeString(c.Data.Bytes())); err != nil {
					return err
				}
			case ldap.MatchingRuleAssertionMatchValue:
			case ldap.MatchingRuleAssertionDNAttributes:
				// ":dn:" also matches attributes of the entry's DN, which
				// bypasses the allow-list.
				return reject("dn_attributes_not_allowed")
			default:
				return reject("malformed_filter")
			}
		}
		if !hasType {
			return reject("extensible_match_without_attribute")
		}
		return nil
	default:
		return reject("malformed_filter")
	}
}

func (s *Server) checkAttr(name string) error {
	if isNeverReturned(name) {
		return reject("filter_attribute_not_allowed")
	}
	if _, ok := s.allow[strings.ToLower(name)]; !ok {
		return reject("filter_attribute_not_allowed")
	}
	return nil
}

func (s *Server) formatEntry(e ldapconn.Entry, requested map[string]bool) searchEntry {
	out := searchEntry{DN: e.DN, Attributes: make(map[string]attributeValue)}
	for _, a := range e.Attributes {
		// Active Directory sends a value list longer than MaxValRange as an
		// empty "member" plus "member;range=0-1499". The empty one would read
		// as "no members"; an attribute without values carries nothing.
		if len(a.Values) == 0 {
			continue
		}
		// A never-returned attribute is dropped whatever the allow-list
		// and the request say: the load-time drop and the request checks
		// already keep it out, and this keeps it out of every response
		// (search, Query, Lookup, verify) even if the directory sends it.
		if isNeverReturned(a.Name) {
			continue
		}
		// The allow-list check always uses the base name. A ranged value
		// (member;range=0-1499, final range member;range=1500-*) keeps its
		// ranged name so the caller can tell whether more values remain;
		// any other option is dropped.
		baseName, rangeOpt, err := splitAttribute(a.Name)
		if err != nil {
			continue
		}
		lower := strings.ToLower(baseName)
		canonical, ok := s.allow[lower]
		if !ok || !requested[lower] {
			continue
		}
		out.Attributes[canonical+rangeOpt] = encodeAttribute(lower, a.Values)
	}
	return out
}

// rangeOption matches the Active Directory range retrieval option
// (";range=<low>-<high>" or ";range=<low>-*").
var rangeOption = regexp.MustCompile(`^;range=([0-9]{1,10})-([0-9]{1,10}|\*)$`)

// splitAttribute splits an attribute description into its base name and an
// optional range option (returned with its leading ';', lower-case keyword).
// Any other option, or a malformed or inverted range, is rejected.
func splitAttribute(name string) (string, string, error) {
	i := strings.IndexByte(name, ';')
	if i < 0 {
		return name, "", nil
	}
	base, opt := name[:i], name[i:]
	m := rangeOption.FindStringSubmatch(strings.ToLower(opt))
	if m == nil {
		return "", "", reject("attribute_option_not_allowed")
	}
	low, err := strconv.ParseUint(m[1], 10, 64)
	if err != nil {
		return "", "", reject("attribute_option_not_allowed")
	}
	if m[2] != "*" {
		high, err := strconv.ParseUint(m[2], 10, 64)
		if err != nil || low > high {
			return "", "", reject("attribute_option_not_allowed")
		}
	}
	return base, ";range=" + m[1] + "-" + m[2], nil
}

func encodeAttribute(lowerName string, values [][]byte) attributeValue {
	binary := binaryAttributes[lowerName]
	if !binary {
		for _, v := range values {
			if !utf8.Valid(v) {
				binary = true
				break
			}
		}
	}
	av := attributeValue{Values: make([]string, 0, len(values))}
	for _, v := range values {
		if binary {
			av.Values = append(av.Values, base64.StdEncoding.EncodeToString(v))
		} else {
			av.Values = append(av.Values, string(v))
		}
	}
	if binary {
		av.Encoding = "base64"
	}
	if lowerName == "objectguid" && len(values) == 1 {
		if u, err := ldapconn.GUIDToUUID(values[0]); err == nil {
			av.UUID = u
		}
	}
	return av
}
