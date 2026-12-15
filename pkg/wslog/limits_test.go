package wslog

import (
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// withLimits runs a test with small history limits.
func withLimits(t *testing.T, text, total, msgs, conns int) {
	t.Helper()
	saved := [4]int{maxStoredText, maxTotalText, maxMessages, maxConnections}
	maxStoredText, maxTotalText, maxMessages, maxConnections = text, total, msgs, conns
	t.Cleanup(func() {
		maxStoredText, maxTotalText, maxMessages, maxConnections = saved[0], saved[1], saved[2], saved[3]
	})
}

func TestLongMessagesAreTruncated(t *testing.T) {
	// 17 bytes ends inside the ninth two-byte character, so the cut must step
	// back to 16 bytes to keep the text valid.
	withLimits(t, 17, 1<<20, 100, 10)
	s := New()
	id := s.Open("ws://example.com/")
	s.LogMessage(id, "ws://example.com/", false, "text", strings.Repeat("é", 20), false, 40)
	m := s.Messages("")[0]
	if len(m.Text) > 17 || !m.Truncated || m.Length != 40 {
		t.Fatalf("stored %d bytes (truncated=%v, length=%d), want at most 17, truncated, length 40", len(m.Text), m.Truncated, m.Length)
	}
	if !utf8.ValidString(m.Text) || m.Text != strings.Repeat("é", 8) {
		t.Fatalf("truncation split a character: %q", m.Text)
	}
}

func TestOldestMessagesDropFirst(t *testing.T) {
	withLimits(t, 1<<10, 1<<20, 5, 10)
	s := New()
	id := s.Open("ws://example.com/")
	for i := 0; i < 8; i++ {
		s.LogMessage(id, "ws://example.com/", true, "text", string(rune('a'+i)), false, 1)
	}
	msgs := s.Messages("")
	if len(msgs) != 5 || msgs[0].Text != "d" || msgs[4].Text != "h" {
		t.Fatalf("kept %d messages starting %q, want the newest 5 (d to h)", len(msgs), msgs[0].Text)
	}
	if c := s.Connections()[0]; c.Messages != 5 {
		t.Fatalf("connection counts %d messages, want 5", c.Messages)
	}
}

func TestTotalTextIsBounded(t *testing.T) {
	withLimits(t, 1000, 4000, 1000, 10)
	s := New()
	id := s.Open("ws://example.com/")
	for i := 0; i < 50; i++ {
		s.LogMessage(id, "ws://example.com/", false, "text", strings.Repeat("x", 1000), false, 1000)
	}
	total := 0
	for _, m := range s.Messages("") {
		total += len(m.Text)
	}
	if total > 4000 {
		t.Fatalf("stored %d bytes of text, want at most 4000", total)
	}
}

// The saved value must stay small even when every byte needs escaping in JSON
// (a control character becomes six bytes).
func TestWorstCaseSnapshotIsBounded(t *testing.T) {
	withLimits(t, 64<<10, 1<<20, 10000, 100)
	s := New()
	id := s.Open("ws://example.com/")
	worst := strings.Repeat("\x00", 64<<10)
	for i := 0; i < 200; i++ { // 12.5 MB of raw payload
		s.LogMessage(id, "ws://example.com/", false, "text", worst, false, len(worst))
	}
	snap, err := s.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if limit := 6*(1<<20) + 1<<20; len(snap) > limit {
		t.Fatalf("snapshot is %d bytes, want at most %d", len(snap), limit)
	}
}

func TestClosedEmptyAndExcessConnectionsArePruned(t *testing.T) {
	withLimits(t, 1<<10, 1<<20, 2, 3)
	s := New()
	first := s.Open("ws://one/")
	s.LogMessage(first, "ws://one/", false, "text", "a", false, 1)
	s.Close(first)
	second := s.Open("ws://two/")
	s.LogMessage(second, "ws://two/", false, "text", "b", false, 1)
	s.LogMessage(second, "ws://two/", false, "text", "c", false, 1) // pushes out "a"
	for _, c := range s.Connections() {
		if c.ID == first {
			t.Fatal("a closed connection with no stored messages was kept")
		}
	}
	for i := 0; i < 10; i++ {
		s.Open("ws://many/")
	}
	if n := len(s.Connections()); n > 3 {
		t.Fatalf("kept %d connections, want at most 3", n)
	}
}

// Over the connection cap, closed connections are forgotten before open
// ones, however old the open ones are.
func TestClosedConnectionsArePrunedBeforeOpenOnes(t *testing.T) {
	withLimits(t, 1<<10, 1<<20, 100, 3)
	s := New()
	longLived := s.Open("ws://long-lived/")
	var closed []string
	for i := 0; i < 3; i++ {
		id := s.Open("ws://short/")
		s.LogMessage(id, "ws://short/", false, "text", "x", false, 1)
		s.Close(id)
		closed = append(closed, id)
	}
	newest := s.Open("ws://newest/")
	kept := map[string]bool{}
	for _, c := range s.Connections() {
		kept[c.ID] = true
	}
	if !kept[longLived] || !kept[newest] {
		t.Fatalf("an open connection was dropped while closed ones were kept: kept %v", kept)
	}
	if kept[closed[0]] || !kept[closed[2]] {
		t.Fatalf("the oldest closed connection should go first: kept %v", kept)
	}
}

// History saved before these limits existed is brought within them on load.
func TestRestoreAppliesLimits(t *testing.T) {
	withLimits(t, 1<<20, 1<<20, 1<<20, 100)
	big := New()
	id := big.Open("ws://example.com/")
	for i := 0; i < 30; i++ {
		big.LogMessage(id, "ws://example.com/", false, "text", strings.Repeat("y", 100), false, 100)
	}
	snap, err := big.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	withLimits(t, 50, 500, 20, 100)
	s := New()
	if err := s.Restore(snap); err != nil {
		t.Fatal(err)
	}
	msgs := s.Messages("")
	total := 0
	for _, m := range msgs {
		total += len(m.Text)
		if len(m.Text) > 50 {
			t.Fatalf("restored message keeps %d bytes, want at most 50", len(m.Text))
		}
	}
	if len(msgs) > 20 || total > 500 {
		t.Fatalf("restored %d messages and %d bytes, want at most 20 and 500", len(msgs), total)
	}
}

// Connections opened within the same clock tick are pruned oldest first, so
// the one just opened survives.
func TestPruneKeepsNewestOnTimestampTies(t *testing.T) {
	withLimits(t, 1<<10, 1<<20, 100, 2)
	s := New()
	s.now = func() time.Time { return time.Unix(1, 0) } // every connection "opens" at the same instant
	var last string
	for i := 0; i < 5; i++ {
		last = s.Open("ws://same-tick/")
	}
	found := false
	for _, c := range s.Connections() {
		if c.ID == last {
			found = true
		}
	}
	if !found {
		t.Fatal("the connection just opened was pruned")
	}
}
