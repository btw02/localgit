package discovery

import (
	"context"
	"fmt"
	"net"
	"runtime"
	"strings"
	"testing"
	"time"
)

const (
	repo = "0123456789abcdef0123456789abcdef01234567"
	fpA  = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	fpB  = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

func txt(id, fp, v string) []string {
	return []string{"id=" + id, "fp=" + fp, "v=" + v}
}

func ips(ss ...string) []net.IP {
	var out []net.IP
	for _, s := range ss {
		out = append(out, net.ParseIP(s))
	}
	return out
}

func TestParseEntry(t *testing.T) {
	v4 := ips("192.168.1.5")
	tests := []struct {
		name     string
		instance string
		txt      []string
		v4, v6   []net.IP
		port     int
		want     string // expected Addr; "" means rejected
	}{
		{"ok", "inst", txt(repo, fpA, "1"), v4, nil, 2222, "192.168.1.5:2222"},
		{"wrong repo", "inst", txt(repo[:39]+"8", fpA, "1"), v4, nil, 2222, ""},
		{"repo prefix only", "inst", txt(repo[:20], fpA, "1"), v4, nil, 2222, ""},
		{"repo case differs", "inst", txt(strings.ToUpper(repo), fpA, "1"), v4, nil, 2222, ""},
		{"missing id", "inst", []string{"fp=" + fpA, "v=1"}, v4, nil, 2222, ""},
		{"unknown version", "inst", txt(repo, fpA, "2"), v4, nil, 2222, ""},
		{"missing version", "inst", []string{"id=" + repo, "fp=" + fpA}, v4, nil, 2222, ""},
		{"short fp", "inst", txt(repo, fpA[:63], "1"), v4, nil, 2222, ""},
		{"long fp", "inst", txt(repo, fpA+"a", "1"), v4, nil, 2222, ""},
		{"upper fp", "inst", txt(repo, strings.ToUpper(fpA), "1"), v4, nil, 2222, ""},
		{"non-hex fp", "inst", txt(repo, strings.Repeat("g", 64), "1"), v4, nil, 2222, ""},
		{"port 0", "inst", txt(repo, fpA, "1"), v4, nil, 0, ""},
		{"port too big", "inst", txt(repo, fpA, "1"), v4, nil, 65536, ""},
		{"port max", "inst", txt(repo, fpA, "1"), v4, nil, 65535, "192.168.1.5:65535"},
		{"no address", "inst", txt(repo, fpA, "1"), nil, nil, 2222, ""},
		{"loopback only", "inst", txt(repo, fpA, "1"), ips("127.0.0.1"), ips("::1"), 2222, ""},
		{"link-local v6 only", "inst", txt(repo, fpA, "1"), nil, ips("fe80::1"), 2222, ""},
		{"long instance", strings.Repeat("x", 64), txt(repo, fpA, "1"), v4, nil, 2222, ""},
		{"control char in instance", "in\nst", txt(repo, fpA, "1"), v4, nil, 2222, ""},
		{"duplicate key first wins", "inst", append(txt(repo, fpA, "1"), "fp="+fpB), v4, nil, 2222, "192.168.1.5:2222"},
		{"key case-insensitive", "inst", []string{"ID=" + repo, "FP=" + fpA, "V=1"}, v4, nil, 2222, "192.168.1.5:2222"},
		{"garbage strings ignored", "inst", append([]string{"", "=", "noequals", strings.Repeat("a", 300)}, txt(repo, fpA, "1")...), v4, nil, 2222, "192.168.1.5:2222"},
		{"too many txt strings", "inst", append(make([]string, maxTXTStrings), txt(repo, fpA, "1")...), v4, nil, 2222, ""},
		{"v6 global", "inst", txt(repo, fpA, "1"), nil, ips("2001:db8::1"), 2222, "[2001:db8::1]:2222"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, ok := parseEntry(repo, tt.instance, tt.txt, tt.v4, tt.v6, tt.port)
			if ok != (tt.want != "") {
				t.Fatalf("ok = %v, want %v (peer %+v)", ok, tt.want != "", p)
			}
			if ok {
				if p.Addrs[0] != tt.want || p.RepoID != repo || p.Instance != tt.instance || len(p.Fingerprint) != 64 {
					t.Fatalf("got %+v, want addr %s", p, tt.want)
				}
			}
		})
	}
}

func TestCandidateHosts(t *testing.T) {
	got := candidateHosts(
		ips("10.0.0.9", "10.0.0.10", "10.0.0.9", "0.0.0.0", "224.0.0.251", "127.0.0.1", "::ffff:10.1.1.1"),
		ips("fe80::1", "2001:db8::1", "::1", "ff02::fb"))
	want := []string{"10.0.0.10", "10.0.0.9", "10.1.1.1", "2001:db8::1"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("got %v, want %v", got, want)
	}
	if len(candidateHosts(nil, ips("fe80::1"))) != 0 {
		t.Fatal("link-local IPv6 alone must yield nothing")
	}
}

func nets(t *testing.T, cidrs ...string) []*net.IPNet {
	t.Helper()
	var out []*net.IPNet
	for _, c := range cidrs {
		ip, n, err := net.ParseCIDR(c)
		if err != nil {
			t.Fatal(err)
		}
		n.IP = ip // like net.InterfaceAddrs: the host address with the network mask
		out = append(out, n)
	}
	return out
}

func TestOrderAddrs(t *testing.T) {
	tests := []struct {
		name  string
		addrs []string
		local []string
		want  string
	}{
		{
			// The reported bug: peer advertises its docker bridge and its LAN address.
			"docker bridge sorts after LAN address",
			[]string{"172.17.0.1:22", "192.168.1.20:22"},
			[]string{"192.168.1.7/24"},
			"192.168.1.20:22,172.17.0.1:22",
		},
		{
			// We also own 172.17.0.1/16: the peer's 172.17.0.1 is our own bridge and must go.
			"own docker bridge address is dropped",
			[]string{"172.17.0.1:22", "192.168.1.20:22"},
			[]string{"192.168.1.7/24", "172.17.0.1/16"},
			"192.168.1.20:22",
		},
		{
			"same subnet as our bridge but not our address is kept first",
			[]string{"10.9.9.9:22", "172.17.0.5:22", "192.168.1.20:22"},
			[]string{"172.17.0.1/16"},
			"172.17.0.5:22,10.9.9.9:22,192.168.1.20:22",
		},
		{
			"IPv4 before IPv6, local IPv6 prefix first",
			[]string{"[2001:db8:1::5]:22", "[2001:db8:2::5]:22", "10.0.0.2:22"},
			[]string{"2001:db8:2::1/64"},
			"[2001:db8:2::5]:22,10.0.0.2:22,[2001:db8:1::5]:22",
		},
		{
			"peer on this very host keeps all addresses",
			[]string{"172.17.0.1:22", "192.168.1.7:22"},
			[]string{"192.168.1.7/24", "172.17.0.1/16"},
			"172.17.0.1:22,192.168.1.7:22",
		},
		{
			"no local networks, stable order",
			[]string{"10.0.0.2:22", "10.0.0.10:22", "[2001:db8::1]:22"},
			nil,
			"10.0.0.10:22,10.0.0.2:22,[2001:db8::1]:22",
		},
		{"malformed ignored", []string{"nonsense", "host:22", "10.0.0.2:22"}, nil, "10.0.0.2:22"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := strings.Join(orderAddrs(tt.addrs, nets(t, tt.local...)), ",")
			if got != tt.want {
				t.Fatalf("got %s, want %s", got, tt.want)
			}
		})
	}

	var many []string
	for i := 1; i <= 20; i++ {
		many = append(many, fmt.Sprintf("10.0.0.%d:22", i))
	}
	if got := orderAddrs(many, nil); len(got) != maxAddrs {
		t.Fatalf("cap: got %d addrs, want %d", len(got), maxAddrs)
	}
}

func TestAddMergeCapAndOrder(t *testing.T) {
	found := map[string]Peer{}
	add(found, Peer{Addrs: []string{"10.0.0.2:1"}, Fingerprint: fpB, Instance: "b"})
	add(found, Peer{Addrs: []string{"10.0.0.2:1", "172.17.0.1:1"}, Fingerprint: fpB, Instance: "b"}) // same node, merged
	add(found, Peer{Addrs: []string{"10.0.0.9:1"}, Fingerprint: fpA, Instance: "a2"})
	add(found, Peer{Addrs: []string{"10.0.0.1:1"}, Fingerprint: fpA, Instance: "a1"}) // same key, other instance: another node
	got := finish(found, nil)
	if len(got) != 3 {
		t.Fatalf("got %d peers, want 3: %+v", len(got), got)
	}
	want := []string{"a1 10.0.0.1:1", "a2 10.0.0.9:1", "b 10.0.0.2:1,172.17.0.1:1"}
	for i, p := range got {
		if g := p.Instance + " " + strings.Join(p.Addrs, ","); g != want[i] {
			t.Errorf("peer %d = %q, want %q", i, g, want[i])
		}
	}

	capped := map[string]Peer{}
	for i := 0; i < maxPeers+50; i++ {
		add(capped, Peer{Addrs: []string{"10.0.0.1:1"}, Fingerprint: fpA, Instance: fmt.Sprintf("n%d", i)})
	}
	one := map[string]Peer{}
	for i := 0; i < maxCandidates+20; i++ {
		add(one, Peer{Addrs: []string{fmt.Sprintf("10.0.0.%d:1", i)}, Fingerprint: fpA, Instance: "x"})
	}
	if len(one) != 1 || len(one[fpA+"|x"].Addrs) != maxCandidates {
		t.Fatalf("candidate cap: %+v", one)
	}
	if len(capped) != maxPeers {
		t.Fatalf("cap: got %d peers, want %d", len(capped), maxPeers)
	}
}

func TestAdvertiseRejectsBadInput(t *testing.T) {
	ctx := context.Background()
	for name, f := range map[string]func() (func(), error){
		"empty repo": func() (func(), error) { return Advertise(ctx, "", fpA, 1234) },
		"bad fp":     func() (func(), error) { return Advertise(ctx, repo, "abc", 1234) },
		"port 0":     func() (func(), error) { return Advertise(ctx, repo, fpA, 0) },
		"port big":   func() (func(), error) { return Advertise(ctx, repo, fpA, 70000) },
	} {
		if stop, err := f(); err == nil {
			stop()
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestBrowseEmptyRepo(t *testing.T) {
	if _, err := Browse(context.Background(), "", "", time.Millisecond); err == nil {
		t.Fatal("expected an error for an empty repo id")
	}
}

// TestLoopback advertises and browses inside one process over the real
// network stack. It is skipped when multicast does not work on this host.
func TestLoopback(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	before := runtime.NumGoroutine()

	stop, err := Advertise(ctx, repo, fpA, 4242)
	if err != nil {
		t.Skipf("multicast not available: cannot advertise: %v", err)
	}
	defer stop()

	var peers []Peer
	deadline := time.Now().Add(8 * time.Second)
	for len(peers) == 0 && time.Now().Before(deadline) {
		peers, err = Browse(ctx, repo, "", 2*time.Second)
		if err != nil {
			t.Fatalf("Browse: %v", err)
		}
	}
	if len(peers) == 0 {
		t.Skip("multicast not available: own advertisement was not seen within 8s")
	}

	var found *Peer
	for i := range peers {
		if peers[i].Fingerprint == fpA {
			found = &peers[i]
		}
	}
	if found == nil {
		t.Fatalf("advertised peer missing from %+v", peers)
	}
	if len(found.Addrs) == 0 || found.RepoID != repo || found.Instance != "localgit-"+repo[:8]+"-"+fpA[:8] {
		t.Fatalf("unexpected peer %+v", found)
	}
	for _, a := range found.Addrs {
		host, port, err := net.SplitHostPort(a)
		if err != nil || port != "4242" || net.ParseIP(host) == nil {
			t.Fatalf("bad address %q in %+v (err %v)", a, found, err)
		}
	}

	if other, err := Browse(ctx, repo[:39]+"8", "", 2*time.Second); err != nil || len(other) != 0 {
		t.Fatalf("different repo: got %+v, err %v; want none", other, err)
	}
	if self, err := Browse(ctx, repo, fpA, 2*time.Second); err != nil || len(self) != 0 {
		t.Fatalf("own fingerprint: got %+v, err %v; want none", self, err)
	}

	stop()
	stop() // idempotent
	cancel()
	// Shutdown and Browse goroutines must be gone shortly after stop.
	for i := 0; i < 50 && runtime.NumGoroutine() > before; i++ {
		time.Sleep(100 * time.Millisecond)
	}
	if n := runtime.NumGoroutine(); n > before {
		buf := make([]byte, 1<<16)
		t.Errorf("goroutines: %d before, %d after\n%s", before, n, buf[:runtime.Stack(buf, true)])
	}
}

func TestAdvertiseStopsOnContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	stop, err := Advertise(ctx, repo, fpB, 4243)
	if err != nil {
		t.Skipf("multicast not available: cannot advertise: %v", err)
	}
	cancel()
	time.Sleep(200 * time.Millisecond)
	stop() // must not block or panic after ctx already stopped it
}
