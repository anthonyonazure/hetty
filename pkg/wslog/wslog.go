// Package wslog stores WebSocket messages observed by the proxy so they can be
// inspected in the admin UI — the equivalent of Burp's "WebSockets history".
// Messages are held in memory, grouped by connection.
package wslog

import (
	"encoding/json"
	"sort"
	"sync"
	"time"
	"unicode/utf8"
)

// Direction is the travel direction of a message.
type Direction string

const (
	Outgoing Direction = "outgoing" // client -> server
	Incoming Direction = "incoming" // server -> client
)

// Message is one observed WebSocket frame's payload.
type Message struct {
	ID        string    `json:"id"`
	ConnID    string    `json:"connId"`
	URL       string    `json:"url"`
	Direction Direction `json:"direction"`
	Opcode    string    `json:"opcode"`
	Text      string    `json:"text,omitempty"`
	Binary    bool      `json:"binary"`
	Length    int       `json:"length"`
	// Truncated is set when Text holds only the first maxStoredText bytes of
	// the payload; Length is always the full payload size.
	Truncated bool      `json:"truncated,omitempty"`
	Time      time.Time `json:"time"`
}

// History limits. The store lives in memory and is saved to the database as a
// single value, so without bounds a busy or hostile WebSocket could grow it
// until memory runs out or the value is too large to save. The oldest
// messages are dropped first. Variables so tests can use smaller values.
var (
	maxStoredText  = 64 << 10 // text kept per message
	maxTotalText   = 16 << 20 // text kept across all messages
	maxMessages    = 10000
	maxConnections = 1000
)

// Connection summarizes one WebSocket connection.
type Connection struct {
	ID       string    `json:"id"`
	URL      string    `json:"url"`
	OpenedAt time.Time `json:"openedAt"`
	Closed   bool      `json:"closed"`
	Messages int       `json:"messages"`
}

// Store holds observed messages and connections.
type Store struct {
	mu        sync.Mutex
	now       func() time.Time
	seq       uint64
	conns     map[string]*Connection
	messages  []Message
	textBytes int // total len(Text) across messages
}

// New returns an empty store.
func New() *Store {
	return &Store{
		now:   time.Now,
		conns: make(map[string]*Connection),
	}
}

func (s *Store) nextID() string {
	s.seq++
	const hexdigits = "0123456789abcdef"
	v := s.seq
	var out [8]byte
	for i := 0; i < 8; i++ {
		out[7-i] = hexdigits[v&0xF]
		v >>= 4
	}
	return string(out[:])
}

// Open records a new WebSocket connection and returns its ID.
func (s *Store) Open(url string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := s.nextID()
	s.conns[id] = &Connection{ID: id, URL: url, OpenedAt: s.now().UTC()}
	s.pruneConnections()
	return id
}

// Close marks a connection closed.
func (s *Store) Close(connID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c, ok := s.conns[connID]; ok {
		c.Closed = true
	}
}

// LogMessage records a message frame. It matches the proxy.WebSocketLogger
// signature so the store can be installed directly. text holds the decoded
// payload (UTF-8 for text frames); binary marks non-text payloads.
func (s *Store) LogMessage(connID, url string, outgoing bool, opcode, text string, binary bool, length int) {
	dir := Incoming
	if outgoing {
		dir = Outgoing
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	m := Message{
		ID:        s.nextID(),
		ConnID:    connID,
		URL:       url,
		Direction: dir,
		Opcode:    opcode,
		Text:      text,
		Binary:    binary,
		Length:    length,
		Time:      s.now().UTC(),
	}
	truncateText(&m)
	s.messages = append(s.messages, m)
	s.textBytes += len(m.Text)
	if c, ok := s.conns[connID]; ok {
		c.Messages++
	}
	s.enforceLimits()
}

// truncateText keeps at most maxStoredText bytes of a message's text, cut on
// a UTF-8 boundary.
func truncateText(m *Message) {
	if len(m.Text) <= maxStoredText {
		return
	}
	cut := maxStoredText
	for cut > 0 && !utf8.RuneStart(m.Text[cut]) {
		cut--
	}
	// Copy so the full payload is not kept alive by the shortened string.
	m.Text = string([]byte(m.Text[:cut]))
	m.Truncated = true
}

// enforceLimits drops the oldest messages until the store is within its
// message and text limits, then prunes connections. Callers hold s.mu.
func (s *Store) enforceLimits() {
	drop := 0
	for drop < len(s.messages) && (len(s.messages)-drop > maxMessages || s.textBytes > maxTotalText) {
		old := s.messages[drop]
		s.textBytes -= len(old.Text)
		if c, ok := s.conns[old.ConnID]; ok && c.Messages > 0 {
			c.Messages--
		}
		drop++
	}
	if drop > 0 {
		// Copy rather than reslice, so dropped messages can be collected.
		s.messages = append([]Message(nil), s.messages[drop:]...)
	}
	s.pruneConnections()
}

// pruneConnections removes closed connections with no stored messages, then
// the oldest connections (and their messages) while there are too many.
func (s *Store) pruneConnections() {
	for id, c := range s.conns {
		if c.Closed && c.Messages <= 0 {
			delete(s.conns, id)
		}
	}
	if len(s.conns) <= maxConnections {
		return
	}
	byAge := make([]*Connection, 0, len(s.conns))
	for _, c := range s.conns {
		byAge = append(byAge, c)
	}
	// Closed connections go before open ones, then oldest first; IDs are
	// fixed-width sequence numbers, so they break ties between connections
	// opened within the same clock tick.
	sort.Slice(byAge, func(i, j int) bool {
		if byAge[i].Closed != byAge[j].Closed {
			return byAge[i].Closed
		}
		if !byAge[i].OpenedAt.Equal(byAge[j].OpenedAt) {
			return byAge[i].OpenedAt.Before(byAge[j].OpenedAt)
		}
		return byAge[i].ID < byAge[j].ID
	})
	gone := map[string]bool{}
	for _, c := range byAge[:len(byAge)-maxConnections] {
		gone[c.ID] = true
		delete(s.conns, c.ID)
	}
	kept := s.messages[:0:0]
	for _, m := range s.messages {
		if gone[m.ConnID] {
			s.textBytes -= len(m.Text)
			continue
		}
		kept = append(kept, m)
	}
	s.messages = kept
}

// Messages returns all messages, optionally filtered by connection ID.
func (s *Store) Messages(connID string) []Message {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Message, 0, len(s.messages))
	for _, m := range s.messages {
		if connID == "" || m.ConnID == connID {
			out = append(out, m)
		}
	}
	return out
}

// Connections returns all connections, newest first.
func (s *Store) Connections() []Connection {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Connection, 0, len(s.conns))
	for _, c := range s.conns {
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].OpenedAt.After(out[j].OpenedAt) })
	return out
}

// Clear empties the store.
func (s *Store) Clear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.conns = make(map[string]*Connection)
	s.messages = nil
	s.textBytes = 0
}

type wsSnapshot struct {
	Seq      uint64                 `json:"seq"`
	Conns    map[string]*Connection `json:"conns"`
	Messages []Message              `json:"messages"`
}

// Snapshot serializes the store for persistence.
func (s *Store) Snapshot() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return json.Marshal(wsSnapshot{Seq: s.seq, Conns: s.conns, Messages: s.messages})
}

// Restore loads connections and messages from a snapshot.
func (s *Store) Restore(data []byte) error {
	if len(data) == 0 {
		return nil
	}
	var snap wsSnapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if snap.Conns != nil {
		s.conns = snap.Conns
	}
	// Apply the same limits to saved history, which may predate them.
	s.messages = snap.Messages
	s.textBytes = 0
	for i := range s.messages {
		truncateText(&s.messages[i])
		s.textBytes += len(s.messages[i].Text)
	}
	s.seq = snap.Seq
	s.enforceLimits()
	return nil
}
