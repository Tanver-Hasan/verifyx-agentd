package ldapconn

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"strconv"
	"sync"
	"time"

	"github.com/go-ldap/ldap/v3"
)

// cursorIDBytes is the cursor's entropy (128 bits).
const cursorIDBytes = 16

// ValidCursor reports whether s has the shape of a bridge cursor: 16 random
// bytes, base64url without padding.
func ValidCursor(s string) bool {
	if len(s) != base64.RawURLEncoding.EncodedLen(cursorIDBytes) {
		return false
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	return err == nil && len(b) == cursorIDBytes
}

func newCursorID() string {
	var b [cursorIDBytes]byte
	_, _ = rand.Read(b[:]) // crypto/rand.Read never fails (Go 1.24+)
	return base64.RawURLEncoding.EncodeToString(b[:])
}

// fingerprint binds a cursor to the query that created it. Fields are
// length-prefixed so that no two different queries share an encoding.
func fingerprint(req SearchRequest) [32]byte {
	h := sha256.New()
	field := func(s string) {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(s)))
		h.Write(n[:])
		h.Write([]byte(s))
	}
	field(req.BaseDN)
	field(strconv.Itoa(int(req.Scope)))
	field(req.Filter)
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], uint64(len(req.Attributes)))
	h.Write(n[:])
	for _, a := range req.Attributes {
		field(a)
	}
	binary.BigEndian.PutUint64(n[:], uint64(req.PageSize))
	h.Write(n[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

type cursorEntry struct {
	conn     *ldap.Conn
	query    [32]byte
	cookie   []byte
	busy     bool
	lastUsed time.Time
}

// cursorTable holds open paged searches. All fields are guarded by mu;
// connections are closed outside the lock.
//
// When the table is full a new paged search is refused (ErrTooManyCursors)
// rather than evicting the least recently used cursor: eviction would
// silently break another caller's in-progress import, which would restart
// and evict someone else in turn. Refusal is explicit and retryable, and
// idle cursors free their slot within the idle TTL.
type cursorTable struct {
	mu      sync.Mutex
	max     int
	ttl     time.Duration
	now     func() time.Time
	entries map[string]*cursorEntry
	closed  bool
}

func newCursorTable(max int, ttl time.Duration, now func() time.Time) *cursorTable {
	return &cursorTable{max: max, ttl: ttl, now: now, entries: make(map[string]*cursorEntry)}
}

// add stores conn behind a new cursor. On error the caller still owns conn.
func (t *cursorTable) add(conn *ldap.Conn, query [32]byte, cookie []byte) (string, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return "", ErrCursorExpired
	}
	if len(t.entries) >= t.max {
		return "", ErrTooManyCursors
	}
	id := newCursorID()
	t.entries[id] = &cursorEntry{conn: conn, query: query, cookie: cookie, lastUsed: t.now()}
	return id, nil
}

// acquire marks the cursor busy for one continuation.
func (t *cursorTable) acquire(id string, query [32]byte) (*cursorEntry, error) {
	t.mu.Lock()
	e, ok := t.entries[id]
	if !ok {
		t.mu.Unlock()
		return nil, ErrCursorExpired
	}
	if e.busy {
		t.mu.Unlock()
		return nil, ErrCursorBusy
	}
	if t.now().Sub(e.lastUsed) > t.ttl {
		delete(t.entries, id)
		t.mu.Unlock()
		_ = e.conn.Close()
		return nil, ErrCursorExpired
	}
	if e.query != query {
		t.mu.Unlock()
		return nil, ErrCursorMismatch
	}
	e.busy = true
	t.mu.Unlock()
	return e, nil
}

// release returns a busy cursor to the table with the next page's cookie. If
// the table was closed meanwhile, the connection is closed and the cursor is
// reported expired.
func (t *cursorTable) release(id string, e *cursorEntry, cookie []byte) error {
	t.mu.Lock()
	if cur, ok := t.entries[id]; !ok || cur != e {
		t.mu.Unlock()
		_ = e.conn.Close()
		return ErrCursorExpired
	}
	e.cookie = cookie
	e.busy = false
	e.lastUsed = t.now()
	t.mu.Unlock()
	return nil
}

// drop removes the cursor (if it is still e) and closes its connection.
func (t *cursorTable) drop(id string, e *cursorEntry) {
	t.mu.Lock()
	if cur, ok := t.entries[id]; ok && cur == e {
		delete(t.entries, id)
	}
	t.mu.Unlock()
	_ = e.conn.Close()
}

// sweep closes cursors idle past the TTL and returns how many it closed.
func (t *cursorTable) sweep() int {
	t.mu.Lock()
	now := t.now()
	var stale []*cursorEntry
	for id, e := range t.entries {
		if !e.busy && now.Sub(e.lastUsed) > t.ttl {
			delete(t.entries, id)
			stale = append(stale, e)
		}
	}
	t.mu.Unlock()
	for _, e := range stale {
		_ = e.conn.Close()
	}
	return len(stale)
}

// closeAll closes every cursor and refuses new ones.
func (t *cursorTable) closeAll() int {
	t.mu.Lock()
	t.closed = true
	all := make([]*cursorEntry, 0, len(t.entries))
	for id, e := range t.entries {
		delete(t.entries, id)
		all = append(all, e)
	}
	t.mu.Unlock()
	for _, e := range all {
		_ = e.conn.Close()
	}
	return len(all)
}

// open reports the number of open cursors.
func (t *cursorTable) open() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return len(t.entries)
}
