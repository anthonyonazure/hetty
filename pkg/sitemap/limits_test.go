package sitemap

import (
	"fmt"
	"net/url"
	"strings"
	"testing"
	"unsafe"
)

// withLimits runs a test with small site map limits.
func withLimits(t *testing.T, hosts, nodes, depth, segment, str, items, bytes int) {
	t.Helper()
	saved := []int{maxHosts, maxNodes, maxDepth, maxSegment, maxString, maxSetItems, maxBytes}
	maxHosts, maxNodes, maxDepth, maxSegment, maxString, maxSetItems, maxBytes = hosts, nodes, depth, segment, str, items, bytes
	t.Cleanup(func() {
		maxHosts, maxNodes, maxDepth, maxSegment, maxString, maxSetItems, maxBytes =
			saved[0], saved[1], saved[2], saved[3], saved[4], saved[5], saved[6]
	})
}

// walk visits every node of the tree with its depth below its host.
func walk(tree Tree, fn func(n *Node, depth int)) {
	var visit func(n *Node, depth int)
	visit = func(n *Node, depth int) {
		fn(n, depth)
		for _, c := range n.Children {
			visit(c, depth+1)
		}
	}
	for _, h := range tree.Hosts {
		visit(h, 0)
	}
}

func countNodes(tree Tree) int {
	n := 0
	walk(tree, func(*Node, int) { n++ })
	return n
}

// Unique paths (IDs in URLs) stop adding nodes at the limit; paths already in
// the map keep counting.
func TestUniquePathsStopAtTheNodeLimit(t *testing.T) {
	withLimits(t, 100, 50, 32, 128, 256, 50, 1<<20)
	s := New()
	for i := 0; i < 1000; i++ {
		s.Add(Entry{URL: fmt.Sprintf("https://ex.com/item/%d", i), Method: "GET"})
	}
	s.Add(Entry{URL: "https://ex.com/item/0", Method: "GET"})
	tree := s.Tree()
	if n := countNodes(tree); n > 50 {
		t.Fatalf("kept %d nodes, want at most 50", n)
	}
	if !tree.Truncated {
		t.Error("the tree was not marked truncated")
	}
	first := findChild(findChild(tree.Hosts[0], "item"), "0")
	if first == nil || first.Count != 2 {
		t.Fatalf("an existing path stopped counting: %+v", first)
	}
}

func TestManyHostsStopAtTheHostLimit(t *testing.T) {
	withLimits(t, 10, 1000, 32, 128, 256, 50, 1<<20)
	s := New()
	for i := 0; i < 100; i++ {
		s.Add(Entry{URL: fmt.Sprintf("https://h%d.example/", i)})
	}
	if n := s.HostCount(); n > 10 {
		t.Fatalf("kept %d hosts, want at most 10", n)
	}
}

// Very deep paths stop at the depth limit and long segments are shortened.
func TestDeepAndLongPathsAreShortened(t *testing.T) {
	withLimits(t, 10, 1000, 4, 8, 256, 50, 1<<20)
	s := New()
	s.Add(Entry{URL: "https://ex.com/" + strings.Repeat("a/", 50) + "end"})
	s.Add(Entry{URL: "https://ex.com/" + strings.Repeat("x", 100)})
	tree := s.Tree()
	walk(tree, func(n *Node, depth int) {
		if depth > 4 {
			t.Errorf("node %q is %d levels deep, want at most 4", n.Path, depth)
		}
		if depth > 0 && len(n.Name) > 8 {
			t.Errorf("segment %q is %d bytes, want at most 8", n.Name, len(n.Name))
		}
		if len(n.URL) > len("https://ex.com")+4*9 {
			t.Errorf("URL %q is longer than its shortened path", n.URL)
		}
	})
}

// Value lists (parameters, methods, statuses...) and their values are capped.
func TestValueListsAreCapped(t *testing.T) {
	withLimits(t, 10, 1000, 32, 128, 16, 5, 1<<20)
	s := New()
	for i := 0; i < 100; i++ {
		s.Add(Entry{URL: "https://ex.com/form", Method: fmt.Sprintf("M%d", i), Status: 100 + i,
			Params: []string{fmt.Sprintf("p%d", i), strings.Repeat("q", 100)}, Server: fmt.Sprintf("srv%d", i)})
	}
	tree := s.Tree()
	form := findChild(tree.Hosts[0], "form")
	if len(form.Params) > 5 || len(form.Methods) > 5 || len(form.Statuses) > 5 || len(tree.Tech[0].Servers) > 5 {
		t.Fatalf("lists over the limit: %d params, %d methods, %d statuses, %d servers",
			len(form.Params), len(form.Methods), len(form.Statuses), len(tree.Tech[0].Servers))
	}
	for _, p := range form.Params {
		if len(p) > 16 {
			t.Fatalf("parameter %q is %d bytes, want at most 16", p, len(p))
		}
	}
}

// Whatever is thrown at it, the saved map (one database record) stays within
// a fixed size.
func TestWorstCaseSnapshotIsBounded(t *testing.T) {
	const budget = 256 << 10
	withLimits(t, 200, 2000, 32, 128, 256, 50, budget)
	s := New()
	long := strings.Repeat("z", 1000)
	for i := 0; i < 5000; i++ {
		s.Add(Entry{
			URL:    fmt.Sprintf("https://%d.%s.example/%s/%d/%s?%s%d=1", i%300, long[:200], long, i, strings.Repeat("d/", 40), long[:100], i),
			Method: long, Status: i, ContentType: long, Server: long, Powered: long, Source: long,
			Params: []string{long + fmt.Sprint(i)},
		})
	}
	snap, err := s.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	// The text budget plus a fixed JSON overhead per node.
	if limit := 2*budget + 2000*400; len(snap) > limit {
		t.Fatalf("snapshot is %d bytes, want at most %d", len(snap), limit)
	}
}

// The text budget alone bounds the map when every other limit is generous:
// deep paths of long segments repeat their whole prefix in each node.
func TestTextBudgetBoundsStoredText(t *testing.T) {
	const budget = 64 << 10
	withLimits(t, 1000, 100000, 32, 128, 256, 50, budget)
	s := New()
	for i := 0; i < 300; i++ {
		var segs []string
		for d := 0; d < 32; d++ {
			segs = append(segs, fmt.Sprintf("%03d-%03d-%s", i, d, strings.Repeat("s", 120)))
		}
		s.Add(Entry{URL: "https://ex.com/" + strings.Join(segs, "/")})
	}
	snap, err := s.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	tree := s.Tree()
	if limit := 2*budget + countNodes(tree)*400; len(snap) > limit {
		t.Fatalf("snapshot is %d bytes for %d nodes, want at most %d", len(snap), countNodes(tree), limit)
	}
	if !tree.Truncated {
		t.Error("the tree was not marked truncated")
	}
}

// Maps saved before the limits existed are brought within them on load.
func TestRestoreAppliesLimits(t *testing.T) {
	withLimits(t, 1000, 100000, 64, 1024, 1024, 1000, 64<<20)
	big := New()
	for i := 0; i < 500; i++ {
		big.Add(Entry{URL: fmt.Sprintf("https://ex.com/item/%d/%s", i, strings.Repeat("deep/", 20)),
			Params: []string{fmt.Sprintf("p%d", i)}})
	}
	for i := 0; i < 30; i++ {
		big.Add(Entry{URL: "https://ex.com/form", Params: []string{fmt.Sprintf("p%d", i)}})
	}
	snap, err := big.Snapshot()
	if err != nil {
		t.Fatal(err)
	}

	withLimits(t, 10, 100, 8, 128, 256, 10, 4<<20) // room to read it, few nodes to keep
	s := New()
	if err := s.Restore(snap); err != nil {
		t.Fatal(err)
	}
	tree := s.Tree()
	if n := countNodes(tree); n > 100 {
		t.Fatalf("restored %d nodes, want at most 100", n)
	}
	walk(tree, func(n *Node, depth int) {
		if depth > 8 {
			t.Fatalf("restored a node %d levels deep, want at most 8", depth)
		}
		if len(n.Params) > 10 {
			t.Fatalf("restored %d parameters on one node, want at most 10", len(n.Params))
		}
	})
	if !tree.Truncated {
		t.Error("the restored tree was not marked truncated")
	}
}

// Whatever characters traffic carries (quotes, backslashes, control
// characters, invalid UTF-8, HTML), a full map saves within what Restore reads
// back, and is read back.
func TestSavedMapStaysWithinWhatRestoreReads(t *testing.T) {
	for name, chars := range map[string]string{
		"control characters": "\x01\x02\x1f\x7f",
		"invalid UTF-8":      "\xff\xfe\xc3",
		"HTML":               "<>&",
		"quotes":             `"\`,
		"line separators":    "  ",
	} {
		withLimits(t, 1000, 100000, 32, 128, 256, 50, 256<<10)
		s := New()
		seg := strings.Repeat(chars, 100)
		for i := 0; !s.truncated && i < 100000; i++ {
			s.Add(Entry{
				URL:    fmt.Sprintf("https://h%d.example/%s/%d", i%50, url.PathEscape(seg), i),
				Method: seg, Status: i, Params: []string{seg + fmt.Sprint(i)}, Server: seg, Source: seg,
			})
		}
		snap, err := s.Snapshot()
		if err != nil {
			t.Fatal(err)
		}
		// The count is each value's saved size, escapes included.
		if limit := s.bytes + 1<<10; len(snap) > limit {
			t.Errorf("%s: saved as %d bytes for %d counted, want at most %d", name, len(snap), s.bytes, limit)
		}
		if err := New().Restore(snap); err != nil {
			t.Errorf("%s: a full map could not be read back: %v", name, err)
		}
	}
}

// The count covers the JSON around each node, not just the text: plain text
// saves within the count.
func TestSavedSizeCountsTheStructure(t *testing.T) {
	withLimits(t, 1000, 100000, 32, 128, 256, 50, 64<<10)
	s := New()
	for i := 0; i < 20000; i++ {
		s.Add(Entry{URL: fmt.Sprintf("https://ex.com/%d", i)})
	}
	snap, _ := s.Snapshot()
	if limit := s.bytes + 1<<10; len(snap) > limit {
		t.Fatalf("tiny paths saved as %d bytes for %d counted, want at most %d", len(snap), s.bytes, limit)
	}
}

func TestRestoreRefusesOversizedSavedMaps(t *testing.T) {
	withLimits(t, 1000, 100000, 32, 128, 256, 50, 16<<10)
	s := New()
	s.Add(Entry{URL: "https://kept.example/"})
	big := []byte(`{"hosts":[{"name":"` + strings.Repeat("a", maxSnapshot()) + `"}]}`)
	if err := s.Restore(big); err == nil {
		t.Fatal("an oversized saved map was read")
	}
}

// What the map keeps is a copy: a clipped segment or value does not hold the
// rest of a long URL in memory.
func TestStoredTextDoesNotPinTheURL(t *testing.T) {
	withLimits(t, 1000, 100000, 32, 16, 16, 50, 1<<20)
	long := "https://ex.com/" + strings.Repeat("s", 1<<20) + "?" + strings.Repeat("p", 1<<20) + "=1"
	s := New()
	s.Add(Entry{URL: long})
	start := uintptr(unsafe.Pointer(unsafe.StringData(long)))
	end := start + uintptr(len(long))
	inLong := func(v string) bool {
		if v == "" {
			return false
		}
		p := uintptr(unsafe.Pointer(unsafe.StringData(v)))
		return p >= start && p < end
	}
	for host, ha := range s.hosts {
		if inLong(host) {
			t.Error("the host name points into the URL")
		}
		for name, child := range ha.root.children {
			if inLong(name) || inLong(child.name) || inLong(child.path) || inLong(child.url) {
				t.Errorf("node %q points into the URL", name)
			}
			for p := range child.params.strs {
				if inLong(p) {
					t.Errorf("parameter %q points into the URL", p)
				}
			}
		}
	}
}

// Paths keep their identity: nothing is replaced, so paths that differ only in
// unusual characters stay apart, no "?" (a query delimiter) is introduced, and
// a save and load changes nothing.
func TestUnusualCharactersKeepPathsApart(t *testing.T) {
	s := New()
	for _, p := range []string{"/a%01b", "/a%02b", "/a%E2%80%A8b", "/a%EF%BF%BDb", "/a%25b"} {
		s.Add(Entry{URL: "https://ex.com" + p})
	}
	tree := s.Tree()
	names := map[string]bool{}
	for _, c := range tree.Hosts[0].Children {
		names[c.Name] = true
		if strings.Contains(c.Name, "?") || strings.Contains(c.URL, "?") {
			t.Errorf("a %q appeared in %q / %q", "?", c.Name, c.URL)
		}
	}
	if len(names) != 5 {
		t.Fatalf("5 distinct paths became %d nodes: %v", len(names), names)
	}
	snap, _ := s.Snapshot()
	again := New()
	if err := again.Restore(snap); err != nil {
		t.Fatal(err)
	}
	snap2, _ := again.Snapshot()
	if string(snap) != string(snap2) {
		t.Fatal("saving and loading changed the map")
	}
}

// Paths that differ only in invalid UTF-8 bytes are recorded the way they will
// be saved (as U+FFFD), so the map is the same before and after a save and
// load, rather than merging later.
func TestInvalidUTF8IsRecordedAsSaved(t *testing.T) {
	s := New()
	for _, p := range []string{"/a%FFb", "/a%FEb", "/c%C3"} {
		s.Add(Entry{URL: "https://ex.com" + p, Params: []string{"p\xff"}})
	}
	before := countNodes(s.Tree())
	snap, _ := s.Snapshot()
	again := New()
	if err := again.Restore(snap); err != nil {
		t.Fatal(err)
	}
	if after := countNodes(again.Tree()); after != before {
		t.Fatalf("the map had %d nodes before saving and %d after loading", before, after)
	}
	snap2, _ := again.Snapshot()
	if string(snap) != string(snap2) {
		t.Fatal("saving and loading changed the map")
	}
	if n := jsonLen("\xff"); n != 6 {
		t.Fatalf("an invalid byte counts as %d saved bytes, want 6 (\\ufffd)", n)
	}
}

// A clipped value is already within its limit after invalid bytes are
// replaced, so loading a saved map clips nothing further and keeps every
// distinct name.
func TestClippedNamesSurviveSaveAndLoad(t *testing.T) {
	withLimits(t, 1000, 100000, 32, 16, 16, 50, 1<<20)
	s := New()
	// Seven invalid bytes between letters (each becomes 3 bytes) then a
	// distinguishing letter: replacing after clipping would pass 16 bytes.
	for _, tail := range []string{"a", "b", "c"} {
		s.Add(Entry{URL: "https://ex.com/" + strings.Repeat("%FFz", 7) + tail + "/x"})
	}
	before := countNodes(s.Tree())
	walk(s.Tree(), func(n *Node, depth int) {
		if depth > 0 && len(n.Name) > 16 {
			t.Errorf("name %q is %d bytes, over the 16-byte limit", n.Name, len(n.Name))
		}
	})
	snap, _ := s.Snapshot()
	again := New()
	if err := again.Restore(snap); err != nil {
		t.Fatal(err)
	}
	if after := countNodes(again.Tree()); after != before {
		t.Fatalf("%d nodes before saving, %d after loading", before, after)
	}
}
