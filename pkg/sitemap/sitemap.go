// Package sitemap aggregates observed HTTP traffic into a per-host path tree —
// Hetty's analogue of Burp's site map / target tree. It is fed automatically
// from proxied responses and can also ingest spider and content-discovery
// results, giving the tester a single organized view of a target's surface:
// which endpoints exist, what methods and status codes they answer, which
// parameters they take, and what technology each host appears to run.
package sitemap

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"unicode/utf8"
)

// Limits keep the map, and the single database record it is saved as, bounded
// however much traffic passes through (unique IDs in paths, junk parameters,
// many hosts). Past a limit, new hosts, paths and values are not recorded and
// the tree is marked truncated; what is already there keeps counting. Variables
// so tests can use small values.
var (
	maxHosts    = 2000     // distinct hosts
	maxNodes    = 100000   // path nodes, hosts included
	maxDepth    = 32       // path segments below a host
	maxSegment  = 128      // bytes kept of one path segment
	maxString   = 256      // bytes kept of a host, parameter, method, server... value
	maxSetItems = 50       // values kept per list (parameters, methods, statuses...)
	maxBytes    = 32 << 20 // approximate saved size: text plus the JSON around it
)

// Approximate saved size of the JSON around each node, host and value.
const (
	nodeOverhead  = 160
	valueOverhead = 4
	numberSize    = 12
)

// maxSnapshot bounds a saved map Restore will read. The budget counts each
// value at its saved size (jsonLen), so Hetty never writes more than this.
func maxSnapshot() int { return maxBytes + 64<<10 }

// Entry is a single observation to fold into the map.
type Entry struct {
	URL         string
	Method      string
	Status      int
	ContentType string
	Params      []string
	Server      string
	Powered     string
	Source      string // "proxy", "spider", "discovery", "sender", ...
}

// Node is a node in the rendered tree.
type Node struct {
	Name         string  `json:"name"`
	Path         string  `json:"path"`
	URL          string  `json:"url,omitempty"`
	Methods      []string `json:"methods,omitempty"`
	Statuses     []int    `json:"statuses,omitempty"`
	Params       []string `json:"params,omitempty"`
	ContentTypes []string `json:"contentTypes,omitempty"`
	Sources      []string `json:"sources,omitempty"`
	Count        int      `json:"count"`
	Children     []*Node  `json:"children,omitempty"`
}

// Tech is detected technology for a host.
type Tech struct {
	Host    string   `json:"host"`
	Servers []string `json:"servers,omitempty"`
	Powered []string `json:"powered,omitempty"`
}

// Tree is the rendered site map.
type Tree struct {
	Hosts []*Node `json:"hosts"`
	Tech  []Tech  `json:"tech"`
	// Truncated is set once a limit stopped something from being recorded.
	Truncated bool `json:"truncated,omitempty"`
}

type set struct {
	strs map[string]struct{}
	ints map[int]struct{}
}

func newSet() *set { return &set{strs: map[string]struct{}{}, ints: map[int]struct{}{}} }

func (s *set) addStr(v string) {
	if v != "" {
		s.strs[v] = struct{}{}
	}
}
func (s *set) addInt(v int) {
	if v != 0 {
		s.ints[v] = struct{}{}
	}
}
func (s *set) sortedStr() []string {
	out := make([]string, 0, len(s.strs))
	for v := range s.strs {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}
func (s *set) sortedInt() []int {
	out := make([]int, 0, len(s.ints))
	for v := range s.ints {
		out = append(out, v)
	}
	sort.Ints(out)
	return out
}

type node struct {
	name     string
	path     string
	url      string
	methods  *set
	statuses *set
	params   *set
	ctypes   *set
	sources  *set
	count    int
	children map[string]*node
}

func newNode(name, path string) *node {
	return &node{
		name:     name,
		path:     path,
		methods:  newSet(),
		statuses: newSet(),
		params:   newSet(),
		ctypes:   newSet(),
		sources:  newSet(),
		children: map[string]*node{},
	}
}

type hostAgg struct {
	root    *node
	servers *set
	powered *set
}

// Store accumulates observations and renders the tree on demand.
type Store struct {
	mu        sync.Mutex
	hosts     map[string]*hostAgg
	nodes     int  // path nodes, host roots included
	bytes     int  // text stored in names, paths, URLs and value lists
	truncated bool // a limit has dropped something
}

// reserve accounts for n more bytes of stored text, or reports that the
// budget is spent.
func (s *Store) reserve(n int) bool {
	if s.bytes+n > maxBytes {
		s.truncated = true
		return false
	}
	s.bytes += n
	return true
}

// newChild adds a path node under parent, within the node and text limits.
func (s *Store) newChild(parent *node, name, path string) *node {
	if s.nodes >= maxNodes || !s.reserve(jsonLen(name)+jsonLen(path)+nodeOverhead) {
		s.truncated = true
		return nil
	}
	child := newNode(name, path)
	parent.children[name] = child
	s.nodes++
	return child
}

// newHost adds a host, within the host, node and text limits.
func (s *Store) newHost(host string) *hostAgg {
	// The host is saved twice (its node and its technology entry).
	if len(s.hosts) >= maxHosts || s.nodes >= maxNodes || !s.reserve(2*jsonLen(host)+2*nodeOverhead) {
		s.truncated = true
		return nil
	}
	ha := &hostAgg{root: newNode(host, ""), servers: newSet(), powered: newSet()}
	s.hosts[host] = ha
	s.nodes++
	return ha
}

// addStr records v in a value list, within the list and text limits.
func (s *Store) addStr(set *set, v string) {
	v = clip(v, maxString)
	if v == "" {
		return
	}
	if _, ok := set.strs[v]; ok {
		return
	}
	if len(set.strs) >= maxSetItems || !s.reserve(jsonLen(v)+valueOverhead) {
		s.truncated = true
		return
	}
	set.strs[v] = struct{}{}
}

// addInt records v in a number list, within the list limit.
func (s *Store) addInt(set *set, v int) {
	if v == 0 {
		return
	}
	if _, ok := set.ints[v]; ok {
		return
	}
	if len(set.ints) >= maxSetItems || !s.reserve(numberSize) {
		s.truncated = true
		return
	}
	set.ints[v] = struct{}{}
}

// setURL records a node's URL, keeping the text budget in step.
func (s *Store) setURL(n *node, u string) {
	u = validUTF8(u)
	if u == n.url {
		return
	}
	if !s.reserve(jsonLen(u) - jsonLen(n.url)) {
		return
	}
	n.url = u
}

// clip keeps at most max bytes of v, cut on a UTF-8 boundary, as a fresh copy
// (a slice of a long URL would keep all of it in memory) in valid UTF-8. The
// limit is applied after invalid bytes are replaced (which can lengthen the
// text), so a clipped value clips to itself when a saved map is loaded.
func clip(v string, max int) string {
	v = validUTF8(cutRunes(v, max))
	return strings.Clone(cutRunes(v, max))
}

// cutRunes keeps at most max bytes of v, cut where a character starts.
func cutRunes(v string, max int) string {
	if len(v) <= max {
		return v
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(v[cut]) {
		cut--
	}
	return v[:cut]
}

// validUTF8 replaces invalid UTF-8 bytes with the replacement character
// U+FFFD. Saving would do so anyway (JSON strings are UTF-8), so doing it as
// values are recorded keeps the map the same before and after a save and
// load, instead of paths that differed only in invalid bytes merging later.
func validUTF8(v string) string {
	return strings.ToValidUTF8(v, "\uFFFD")
}

// jsonLen is how many bytes v takes once saved as a JSON string (without its
// quotes): control characters and the line separators become six-byte
// escapes, quotes and backslashes two bytes. Counting this, rather than
// changing the text, keeps every path as it was. (Invalid UTF-8, replaced
// before storing, would be a six-byte escape too.)
func jsonLen(v string) int {
	n := 0
	for i := 0; i < len(v); {
		r, size := utf8.DecodeRuneInString(v[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			n += 6
		case r == '"' || r == '\\':
			n += 2
		case r < 0x20 || r == '\u2028' || r == '\u2029':
			n += 6
		default:
			n += size
		}
		i += size
	}
	return n
}

// New returns an empty site map store.
func New() *Store {
	return &Store{hosts: map[string]*hostAgg{}}
}

// Add folds one observation into the map.
func (s *Store) Add(e Entry) {
	u, err := url.Parse(e.URL)
	if err != nil || u.Host == "" {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	host := clip(u.Host, maxString)
	ha, ok := s.hosts[host]
	if !ok {
		if ha = s.newHost(host); ha == nil {
			return
		}
	}
	s.addStr(ha.servers, e.Server)
	s.addStr(ha.powered, e.Powered)

	// Walk/extend the path tree. Very deep paths stop at maxDepth and long
	// segments are shortened; the node then stands for that prefix.
	cur := ha.root
	segs := splitPath(u.Path)
	shortened := false
	if len(segs) > maxDepth {
		segs = segs[:maxDepth]
		shortened = true
	}
	accum := ""
	for _, seg := range segs {
		name := clip(seg, maxSegment)
		if name != seg {
			shortened = true
		}
		accum += "/" + name
		child, ok := cur.children[name]
		if !ok {
			if child = s.newChild(cur, name, accum); child == nil {
				return
			}
		}
		cur = child
	}

	path := u.Path
	if shortened {
		path = accum
	}
	s.setURL(cur, scheme(u)+"://"+host+path)
	cur.count++
	s.addStr(cur.methods, strings.ToUpper(e.Method))
	s.addInt(cur.statuses, e.Status)
	s.addStr(cur.ctypes, shortContentType(e.ContentType))
	s.addStr(cur.sources, e.Source)
	for _, p := range e.Params {
		s.addStr(cur.params, p)
	}
	// Query params from the URL itself.
	for k := range u.Query() {
		s.addStr(cur.params, k)
	}
}

// ObserveResponse folds a live proxied response into the map.
func (s *Store) ObserveResponse(res *http.Response, source string) {
	if res == nil || res.Request == nil || res.Request.URL == nil {
		return
	}
	req := res.Request
	var params []string
	if err := req.ParseForm(); err == nil {
		for k := range req.PostForm {
			params = append(params, k)
		}
	}
	s.Add(Entry{
		URL:         req.URL.String(),
		Method:      req.Method,
		Status:      res.StatusCode,
		ContentType: res.Header.Get("Content-Type"),
		Params:      params,
		Server:      res.Header.Get("Server"),
		Powered:     res.Header.Get("X-Powered-By"),
		Source:      source,
	})
}

// Tree renders the accumulated observations.
func (s *Store) Tree() Tree {
	s.mu.Lock()
	defer s.mu.Unlock()

	t := Tree{Truncated: s.truncated}
	hostNames := make([]string, 0, len(s.hosts))
	for h := range s.hosts {
		hostNames = append(hostNames, h)
	}
	sort.Strings(hostNames)

	for _, h := range hostNames {
		ha := s.hosts[h]
		t.Hosts = append(t.Hosts, render(ha.root))
		t.Tech = append(t.Tech, Tech{
			Host:    h,
			Servers: ha.servers.sortedStr(),
			Powered: ha.powered.sortedStr(),
		})
	}
	return t
}

// HostCount returns the number of distinct hosts observed.
func (s *Store) HostCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.hosts)
}

// Clear empties the store.
func (s *Store) Clear() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reset()
}

func (s *Store) reset() {
	s.hosts = map[string]*hostAgg{}
	s.nodes, s.bytes, s.truncated = 0, 0, false
}

// Snapshot serializes the rendered tree (which carries all aggregated state)
// for persistence. HTML characters are not escaped, so the saved size stays
// within maxSnapshot.
func (s *Store) Snapshot() ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(s.Tree()); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// Restore rebuilds the internal aggregation tree from a snapshot.
func (s *Store) Restore(data []byte) error {
	if len(data) == 0 {
		return nil
	}
	if len(data) > maxSnapshot() {
		return fmt.Errorf("sitemap: the saved site map is %d bytes, more than the %d Hetty reads; starting with an empty map",
			len(data), maxSnapshot())
	}
	var tree Tree
	if err := json.Unmarshal(data, &tree); err != nil {
		return err
	}

	techByHost := make(map[string]Tech, len(tree.Tech))
	for _, t := range tree.Tech {
		techByHost[t.Host] = t
	}

	// Saved maps go through the same limits, so one saved before they
	// existed, or edited by hand, is brought within them.
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reset()
	s.truncated = tree.Truncated
	for _, hostNode := range tree.Hosts {
		if hostNode == nil {
			continue
		}
		host := clip(hostNode.Name, maxString)
		if _, dup := s.hosts[host]; dup {
			continue
		}
		ha := s.newHost(host)
		if ha == nil {
			break
		}
		s.restoreNode(ha.root, hostNode, 0)
		if t, ok := techByHost[hostNode.Name]; ok {
			for _, srv := range t.Servers {
				s.addStr(ha.servers, srv)
			}
			for _, pw := range t.Powered {
				s.addStr(ha.powered, pw)
			}
		}
	}
	return nil
}

// restoreNode copies a saved node's values into nd and rebuilds its children,
// within the limits. depth is nd's depth below its host.
func (s *Store) restoreNode(nd *node, n *Node, depth int) {
	s.setURL(nd, clip(n.URL, maxDepth*(maxSegment+1)+2*maxString))
	nd.count = n.Count
	for _, m := range n.Methods {
		s.addStr(nd.methods, m)
	}
	for _, st := range n.Statuses {
		s.addInt(nd.statuses, st)
	}
	for _, p := range n.Params {
		s.addStr(nd.params, p)
	}
	for _, ct := range n.ContentTypes {
		s.addStr(nd.ctypes, ct)
	}
	for _, src := range n.Sources {
		s.addStr(nd.sources, src)
	}
	if len(n.Children) > 0 && depth >= maxDepth {
		s.truncated = true
		return
	}
	for _, c := range n.Children {
		if c == nil {
			continue
		}
		name := clip(c.Name, maxSegment)
		if _, dup := nd.children[name]; dup {
			continue
		}
		child := s.newChild(nd, name, nd.path+"/"+name)
		if child == nil {
			return
		}
		s.restoreNode(child, c, depth+1)
	}
}

func render(n *node) *Node {
	out := &Node{
		Name:         n.name,
		Path:         n.path,
		URL:          n.url,
		Methods:      n.methods.sortedStr(),
		Statuses:     n.statuses.sortedInt(),
		Params:       n.params.sortedStr(),
		ContentTypes: n.ctypes.sortedStr(),
		Sources:      n.sources.sortedStr(),
		Count:        n.count,
	}

	childNames := make([]string, 0, len(n.children))
	for name := range n.children {
		childNames = append(childNames, name)
	}
	sort.Strings(childNames)
	for _, name := range childNames {
		out.Children = append(out.Children, render(n.children[name]))
	}
	return out
}

func splitPath(p string) []string {
	p = strings.Trim(p, "/")
	if p == "" {
		return nil
	}
	return strings.Split(p, "/")
}

func scheme(u *url.URL) string {
	if u.Scheme != "" {
		return u.Scheme
	}
	return "http"
}

func shortContentType(ct string) string {
	if i := strings.IndexByte(ct, ';'); i >= 0 {
		return strings.TrimSpace(ct[:i])
	}
	return strings.TrimSpace(ct)
}
