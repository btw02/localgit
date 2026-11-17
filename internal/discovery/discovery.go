// Package discovery announces and finds localgit nodes on the local network
// with mDNS/DNS-SD. Everything received from the network is untrusted: the
// results are hints for where to connect, never proof of identity.
package discovery

import (
	"context"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/libp2p/zeroconf/v2"
)

const (
	service = "_localgit._tcp"
	domain  = "local"
	version = "1"

	// maxPeers bounds what Browse returns and holds, so a noisy or hostile
	// network cannot make us allocate without limit.
	maxPeers = 256
	// maxTXTStrings bounds how many TXT strings of one entry are inspected.
	maxTXTStrings = 16
	// maxLabel is the DNS limit for one label (the instance name).
	maxLabel = 63
	// maxAddrs bounds the addresses returned per peer; maxCandidates bounds
	// what is collected per peer before ordering.
	maxAddrs      = 8
	maxCandidates = 32
)

// Peer is a node found on the network. All fields come from the network and
// are unauthenticated; Fingerprint in particular is only a hint.
type Peer struct {
	// Addrs holds every "host:port" candidate for the peer, most likely
	// reachable first. Some may be unreachable from here (such as a docker
	// bridge on the peer), so callers should try them in order with a short
	// timeout; the order is an optimisation only.
	Addrs       []string
	RepoID      string // genesis commit oid advertised by the peer
	Fingerprint string // peer's key fingerprint (64 hex chars) as advertised
	Instance    string // mDNS instance name
}

// Advertise announces this node on the local network until stop is called or
// ctx is done. stop is idempotent.
func Advertise(ctx context.Context, repoID, fingerprint string, port int) (stop func(), err error) {
	if repoID == "" || len(repoID) > 128 || strings.ContainsAny(repoID, "= \x00") {
		return nil, fmt.Errorf("discovery: invalid repo id %q", repoID)
	}
	if !validFingerprint(fingerprint) {
		return nil, fmt.Errorf("discovery: invalid fingerprint %q", fingerprint)
	}
	if port < 1 || port > 65535 {
		return nil, fmt.Errorf("discovery: invalid port %d", port)
	}

	instance := "localgit-" + prefix(repoID, 8) + "-" + prefix(fingerprint, 8)
	ifaces := multicastInterfaces()
	ips := localIPs(ifaces)
	if len(ips) == 0 {
		return nil, fmt.Errorf("discovery: no multicast-capable network interface with an address")
	}
	txt := []string{"id=" + repoID, "fp=" + fingerprint, "v=" + version}
	// The host name is derived from the instance, not os.Hostname: two
	// laptops with the same host name would otherwise pool their addresses.
	// Interfaces are passed explicitly because RegisterProxy does not pick
	// any itself and would then never announce.
	srv, err := zeroconf.RegisterProxy(instance, service, domain, port, instance, ips, txt, ifaces)
	if err != nil {
		return nil, fmt.Errorf("discovery: register mDNS service: %w", err)
	}

	var once sync.Once
	done := make(chan struct{})
	stop = func() {
		once.Do(func() {
			close(done)
			srv.Shutdown()
		})
	}
	go func() {
		select {
		case <-ctx.Done():
			stop()
		case <-done:
		}
	}()
	return stop, nil
}

// Browse listens for wait and returns the peers advertising exactly repoID,
// one per node (fingerprint and instance) with all its addresses merged, sorted
// by fingerprint then instance. When selfFingerprint is non-empty,
// announcements carrying it are left out. A network without working multicast
// yields an empty list, not an error.
func Browse(ctx context.Context, repoID, selfFingerprint string, wait time.Duration) ([]Peer, error) {
	if repoID == "" {
		return nil, fmt.Errorf("discovery: empty repo id")
	}
	if wait <= 0 {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()

	entries := make(chan *zeroconf.ServiceEntry)
	errc := make(chan error, 1)
	go func() {
		errc <- zeroconf.Browse(ctx, service, domain, entries)
	}()

	found := map[string]Peer{}
	// Keep draining until Browse has returned: zeroconf blocks sending to an
	// unread channel and would never notice the cancelled context.
	for {
		select {
		case e, ok := <-entries:
			if !ok {
				entries = nil
				continue
			}
			p, ok := parseEntry(repoID, e.Instance, e.Text, e.AddrIPv4, e.AddrIPv6, e.Port)
			// A valid fingerprint is never empty, so this also covers selfFingerprint == "".
			if ok && p.Fingerprint != selfFingerprint {
				add(found, p)
			}
		case <-errc:
			// An error here means there is no usable multicast interface or
			// socket; that is "nobody to find", not a failure of the caller.
			return finish(found, localNets()), nil
		}
	}
}

// parseEntry validates one untrusted DNS-SD entry and collects its usable addresses.
func parseEntry(wantRepoID, instance string, txt []string, v4, v6 []net.IP, port int) (Peer, bool) {
	if port < 1 || port > 65535 || len(instance) > maxLabel || hasControl(instance) {
		return Peer{}, false
	}
	kv := parseTXT(txt)
	if kv["v"] != version || kv["id"] != wantRepoID || !validFingerprint(kv["fp"]) {
		return Peer{}, false
	}
	hosts := candidateHosts(v4, v6)
	if len(hosts) == 0 {
		return Peer{}, false
	}
	addrs := make([]string, len(hosts))
	for i, h := range hosts {
		addrs[i] = net.JoinHostPort(h, strconv.Itoa(port))
	}
	return Peer{
		Addrs:       addrs,
		RepoID:      kv["id"],
		Fingerprint: kv["fp"],
		Instance:    instance,
	}, true
}

// parseTXT decodes "key=value" strings. Keys are case-insensitive and the
// first occurrence wins (RFC 6763 section 6.4).
func parseTXT(txt []string) map[string]string {
	kv := map[string]string{}
	if len(txt) > maxTXTStrings {
		txt = txt[:maxTXTStrings]
	}
	for _, s := range txt {
		if len(s) > 255 {
			continue
		}
		k, v, ok := strings.Cut(s, "=")
		if !ok {
			continue
		}
		k = strings.ToLower(k)
		if _, dup := kv[k]; !dup {
			kv[k] = v
		}
	}
	return kv
}

// candidateHosts returns the distinct IPv4 and global IPv6 addresses worth
// dialling, sorted for determinism. Link-local IPv6 addresses are skipped: the
// entry carries no interface, so they cannot be dialled. Loopback, unspecified
// and multicast addresses are never legitimate announcements.
func candidateHosts(v4, v6 []net.IP) []string {
	seen := map[string]bool{}
	var hosts []string
	for _, ip := range append(append([]net.IP{}, v4...), v6...) {
		if ip == nil || ip.IsLoopback() || ip.IsUnspecified() || ip.IsMulticast() {
			continue
		}
		if ip4 := ip.To4(); ip4 != nil {
			ip = ip4
		} else if !ip.IsGlobalUnicast() {
			continue
		}
		if s := ip.String(); !seen[s] {
			seen[s] = true
			hosts = append(hosts, s)
		}
	}
	sort.Strings(hosts)
	if len(hosts) > maxCandidates {
		hosts = hosts[:maxCandidates]
	}
	return hosts
}

// add stores p, merging its addresses into an existing entry for the same
// node (fingerprint and instance). New nodes beyond the cap are ignored.
func add(found map[string]Peer, p Peer) {
	k := p.Fingerprint + "|" + p.Instance
	old, ok := found[k]
	if !ok {
		if len(found) < maxPeers {
			found[k] = p
		}
		return
	}
	for _, a := range p.Addrs {
		if len(old.Addrs) >= maxCandidates {
			break
		}
		if !contains(old.Addrs, a) {
			old.Addrs = append(old.Addrs, a)
		}
	}
	found[k] = old
}

// finish orders every peer's addresses and sorts the peers.
func finish(found map[string]Peer, local []*net.IPNet) []Peer {
	peers := make([]Peer, 0, len(found))
	for _, p := range found {
		p.Addrs = orderAddrs(p.Addrs, local)
		peers = append(peers, p)
	}
	sort.Slice(peers, func(i, j int) bool {
		if peers[i].Fingerprint != peers[j].Fingerprint {
			return peers[i].Fingerprint < peers[j].Fingerprint
		}
		return peers[i].Instance < peers[j].Instance
	})
	return peers
}

// orderAddrs sorts "host:port" candidates by how likely they are reachable
// from a host whose interfaces have the given networks: first addresses inside
// one of our own networks, then other IPv4, then IPv6. An address equal to one
// of our own is dropped, since it cannot be the remote peer (a docker bridge
// 172.17.0.1 on both laptops, say), unless every address is ours, which means
// the peer runs on this very host. At most maxAddrs are returned.
func orderAddrs(addrs []string, local []*net.IPNet) []string {
	type cand struct {
		addr  string
		class int // 0 on a local network, 1 other IPv4, 2 IPv6
		own   bool
	}
	var cands []cand
	foreign := false
	for _, a := range addrs {
		host, _, err := net.SplitHostPort(a)
		if err != nil {
			continue
		}
		ip := net.ParseIP(host)
		if ip == nil {
			continue
		}
		c := cand{addr: a, class: 1}
		if ip.To4() == nil {
			c.class = 2
		}
		for _, n := range local {
			if n.IP.Equal(ip) {
				c.own = true
			}
			if n.Contains(ip) {
				c.class = 0
			}
		}
		foreign = foreign || !c.own
		cands = append(cands, c)
	}
	var kept []cand
	for _, c := range cands {
		if !c.own || !foreign {
			kept = append(kept, c)
		}
	}
	sort.SliceStable(kept, func(i, j int) bool {
		if kept[i].class != kept[j].class {
			return kept[i].class < kept[j].class
		}
		return kept[i].addr < kept[j].addr
	})
	if len(kept) > maxAddrs {
		kept = kept[:maxAddrs]
	}
	out := make([]string, len(kept))
	for i, c := range kept {
		out[i] = c.addr
	}
	return out
}

func contains(ss []string, s string) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}

func validFingerprint(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func hasControl(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return true
		}
	}
	return false
}

func prefix(s string, n int) string {
	if len(s) < n {
		return s
	}
	return s[:n]
}

// multicastInterfaces lists the up, multicast-capable interfaces that report
// link (cable plugged in, wireless associated), which excludes for instance a
// bridge with nothing attached. If none reports running, the flag is not
// trusted on this platform and every up multicast interface is used. Whether
// an interface that does have link is a real LAN path cannot be told without
// guessing from names, so those are all announced and the browser orders them.
func multicastInterfaces() []net.Interface {
	all, _ := net.Interfaces()
	var up, running []net.Interface
	for _, ifi := range all {
		if ifi.Flags&net.FlagUp != 0 && ifi.Flags&net.FlagMulticast != 0 {
			up = append(up, ifi)
			if ifi.Flags&net.FlagRunning != 0 {
				running = append(running, ifi)
			}
		}
	}
	if len(running) > 0 {
		return running
	}
	return up
}

// localNets returns the networks of every address on this host, loopback excluded.
func localNets() []*net.IPNet {
	var nets []*net.IPNet
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && !n.IP.IsLoopback() {
			nets = append(nets, n)
		}
	}
	return nets
}

// localIPs returns the IPv4 and global IPv6 addresses to announce.
func localIPs(ifaces []net.Interface) []string {
	var ips []string
	for _, ifi := range ifaces {
		addrs, _ := ifi.Addrs()
		for _, a := range addrs {
			n, ok := a.(*net.IPNet)
			if !ok || n.IP.IsLoopback() {
				continue
			}
			if n.IP.To4() != nil || n.IP.IsGlobalUnicast() {
				ips = append(ips, n.IP.String())
			}
		}
	}
	return ips
}
