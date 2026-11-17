package node

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/btw02/localgit/internal/chain"
	"github.com/btw02/localgit/internal/identity"
	"github.com/btw02/localgit/internal/policy"
	"golang.org/x/crypto/ssh"
)

// TestMain isolates every git and ssh call from the developer's machine: no
// global or system config, a fixed identity, an empty HOME and no agent.
func TestMain(m *testing.M) {
	home, err := os.MkdirTemp("", "node-test-home-")
	if err != nil {
		panic(err)
	}
	for _, k := range []string{"GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY",
		"GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_NAMESPACE", "GIT_CONFIG_PARAMETERS", "GIT_CONFIG_COUNT",
		"GIT_SSH", "GIT_SSH_COMMAND"} {
		os.Unsetenv(k)
	}
	for k, v := range map[string]string{
		"HOME": home, "XDG_CONFIG_HOME": filepath.Join(home, ".config"),
		"GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1",
		"GIT_CEILING_DIRECTORIES": filepath.Dir(home),
		"GIT_AUTHOR_NAME":         "Test", "GIT_AUTHOR_EMAIL": "test@example.com",
		"GIT_COMMITTER_NAME": "Test", "GIT_COMMITTER_EMAIL": "test@example.com",
		"GIT_TERMINAL_PROMPT": "0", "SSH_AUTH_SOCK": "",
	} {
		os.Setenv(k, v)
	}
	code := m.Run()
	os.RemoveAll(home)
	os.Exit(code)
}

// laptop is one participant: a person with a repository and, once started, a
// server.
type laptop struct {
	t    *testing.T
	name string
	id   *identity.Identity
	dir  string
	node *Node
	addr string // server address, "" until serve is called
}

func newKey(t *testing.T, name string) *identity.Identity {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	id, err := identity.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func gitIn(dir string, args ...string) (string, error) {
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	if err != nil {
		err = errors.New("git " + strings.Join(args, " ") + ": " + err.Error() + ": " + errb.String())
	}
	return strings.TrimSpace(out.String()), err
}

func (l *laptop) git(args ...string) string {
	l.t.Helper()
	out, err := gitIn(l.dir, args...)
	if err != nil {
		l.t.Fatalf("%s: %v", l.name, err)
	}
	return out
}

func (l *laptop) write(file, content string) {
	l.t.Helper()
	path := filepath.Join(l.dir, file)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		l.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		l.t.Fatal(err)
	}
}

func (l *laptop) read(file string) string {
	data, err := os.ReadFile(filepath.Join(l.dir, file))
	if err != nil {
		return ""
	}
	return string(data)
}

// branchWith commits file on a new branch cut from main and returns to main.
func (l *laptop) branchWith(branch, file, content string) {
	l.t.Helper()
	l.git("switch", "-q", "-c", branch, "main")
	l.write(file, content)
	l.git("add", file)
	l.git("commit", "-q", "-m", "add "+file)
	l.git("switch", "-q", "main")
}

func (l *laptop) tip() string {
	l.t.Helper()
	tip, err := l.node.Repo.Tip()
	if err != nil {
		l.t.Fatal(err)
	}
	return tip
}

func (l *laptop) propose(rev, msg string) string {
	l.t.Helper()
	c, err := l.node.Repo.Propose(rev, msg)
	if err != nil {
		l.t.Fatalf("%s propose: %v", l.name, err)
	}
	return c
}

func (l *laptop) approve(c string) *chain.Report {
	l.t.Helper()
	rep, err := l.node.Repo.Approve(l.id, c)
	if err != nil {
		l.t.Fatalf("%s approve: %v", l.name, err)
	}
	return rep
}

func (l *laptop) verify() {
	l.t.Helper()
	if err := l.node.Repo.Verify(); err != nil {
		l.t.Fatalf("%s verify: %v", l.name, err)
	}
}

func (l *laptop) hasObject(oid string) bool {
	_, err := gitIn(l.dir, "cat-file", "-e", oid)
	return err == nil
}

func (l *laptop) target() PeerTarget { return PeerTarget{Name: l.name, Addrs: []string{l.addr}} }

func (l *laptop) pub() ssh.PublicKey { return l.id.Signer.PublicKey() }

func newAdmin(t *testing.T, name string) *laptop {
	t.Helper()
	l := &laptop{t: t, name: name, id: newKey(t, name), dir: t.TempDir()}
	l.git("init", "-q", "-b", "main")
	l.write("README", "hello\n")
	l.git("add", "README")
	l.git("commit", "-q", "-m", "initial")
	repo, err := chain.Init(l.dir, l.id, name)
	if err != nil {
		t.Fatal(err)
	}
	l.node = &Node{Repo: repo, ID: l.id}
	return l
}

func newJoiner(t *testing.T, name, genesis string) *laptop {
	t.Helper()
	l := &laptop{t: t, name: name, id: newKey(t, name), dir: t.TempDir()}
	l.git("init", "-q", "-b", "main")
	repo, err := chain.Join(l.dir, genesis, l.id)
	if err != nil {
		t.Fatal(err)
	}
	l.node = &Node{Repo: repo, ID: l.id}
	return l
}

// serve starts the laptop's server on 127.0.0.1 with a free port.
func (l *laptop) serve() {
	l.t.Helper()
	srv, err := l.node.Listen("127.0.0.1:0")
	if err != nil {
		l.t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { srv.Serve(ctx); close(done) }()
	l.t.Cleanup(func() { cancel(); srv.Close(); <-done })
	l.addr = srv.Addr().String()
}

var ctx = context.Background()

// syncFrom syncs from the given laptops and fails unless every peer worked.
func (l *laptop) syncFrom(hostKeys []ssh.PublicKey, from ...*laptop) *chain.Report {
	l.t.Helper()
	var peers []PeerTarget
	for _, f := range from {
		peers = append(peers, f.target())
	}
	rep, results, err := l.node.Sync(ctx, peers, hostKeys)
	if err != nil {
		l.t.Fatalf("%s sync: %v", l.name, err)
	}
	for _, r := range results {
		if r.Err != nil {
			l.t.Fatalf("%s sync from %s: %v", l.name, r.Peer.Name, r.Err)
		}
	}
	if out := l.git("for-each-ref", "refs/lg-staging"); out != "" {
		l.t.Fatalf("%s: staging refs left behind:\n%s", l.name, out)
	}
	return rep
}

// changePolicy changes the policy the proper way: a branch with a commit, a
// proposal and the admin's approval. It returns the new tip.
func (l *laptop) changePolicy(edit func(*policy.Policy)) string {
	l.t.Helper()
	pol, err := l.node.Repo.Policy()
	if err != nil {
		l.t.Fatal(err)
	}
	edit(pol)
	data, err := pol.Marshal()
	if err != nil {
		l.t.Fatal(err)
	}
	l.git("switch", "-q", "-c", "policy-change", "main")
	l.write(policy.Path, string(data))
	l.git("add", policy.Path)
	l.git("commit", "-q", "-m", "change the policy")
	l.git("switch", "-q", "main")
	cand := l.propose("policy-change", "change the policy")
	l.approve(cand)
	return cand
}

func assertTips(t *testing.T, want string, ls ...*laptop) {
	t.Helper()
	for _, l := range ls {
		if got := l.tip(); got != want {
			t.Fatalf("%s tip %.12s, want %.12s", l.name, got, want)
		}
	}
}

func TestThreeNodesAndMore(t *testing.T) {
	// a. A inits and makes A, B, C maintainers (2 of 3) and D a reader,
	// through a proposal that only the admin approves.
	a := newAdmin(t, "alice")
	a.serve()
	genesis := a.node.Repo.Genesis()
	b := newJoiner(t, "bob", genesis)
	c := newJoiner(t, "carol", genesis)
	d := newJoiner(t, "dave", genesis)
	e := newJoiner(t, "eve", genesis)

	member := func(l *laptop) policy.Member { return policy.Member{Name: l.name, Key: l.id.AuthorizedKey()} }
	cand := a.changePolicy(func(p *policy.Policy) {
		p.Maintainers = policy.Group{Threshold: 2, Members: []policy.Member{member(a), member(b), member(c)}}
		p.Readers = []policy.Member{member(d)}
	})
	assertTips(t, cand, a)
	if got := a.git("rev-parse", "main"); got != cand {
		t.Fatalf("alice's main %.12s, want %.12s", got, cand)
	}
	if !strings.Contains(a.read(policy.Path), b.id.AuthorizedKey()) {
		t.Fatal("alice's work tree has no new policy")
	}
	a.verify()
	teamTip := cand

	// b. B, C, D join by fetching from A, trusting only A's key.
	for _, l := range []*laptop{b, c, d} {
		rep := l.syncFrom([]ssh.PublicKey{a.pub()}, a)
		if rep.OldTip != "" || rep.NewTip != teamTip {
			t.Fatalf("%s join:\n%s", l.name, rep)
		}
		assertTips(t, teamTip, l)
		l.verify()
		if got := l.git("rev-parse", "main"); got != teamTip {
			t.Fatalf("%s main %.12s", l.name, got)
		}
	}
	b.serve()
	c.serve()

	// c. A stranger is refused and learns nothing. A wrong host key is a
	// per-peer error too.
	rep, results, err := e.node.Sync(ctx, []PeerTarget{a.target()}, []ssh.PublicKey{a.pub()})
	if !errors.Is(err, ErrNoRepo) || !strings.Contains(err.Error(), genesis) {
		t.Fatalf("eve sync: err %v, rep %v", err, rep)
	}
	if len(results) != 1 || results[0].Err == nil {
		t.Fatalf("eve results: %+v", results)
	}
	if e.hasObject(genesis) || e.hasObject(teamTip) {
		t.Fatal("eve has repository objects")
	}
	counts := e.git("count-objects", "-v")
	for _, line := range strings.Split(counts, "\n") {
		if (strings.HasPrefix(line, "count:") || strings.HasPrefix(line, "in-pack:")) && !strings.HasSuffix(line, " 0") {
			t.Fatalf("eve object store is not empty: %s", counts)
		}
	}
	_, results, err = b.node.Sync(ctx, []PeerTarget{a.target()}, []ssh.PublicKey{e.pub()})
	if err != nil || len(results) != 1 || results[0].Err == nil {
		t.Fatalf("wrong host key: err %v results %+v", err, results)
	}
	assertTips(t, teamTip, b)

	// d. B proposes and approves; C approves after syncing from B only; A
	// then follows C, B follows A, D follows anyone.
	b.branchWith("feat", "feat.txt", "feature\n")
	feat := b.propose("feat", "add the feature")
	b.approve(feat)
	assertTips(t, teamTip, b)
	rep = c.syncFrom(nil, b)
	assertTips(t, teamTip, c)
	cands, err := c.node.Repo.Candidates()
	if err != nil || len(cands) != 1 || cands[0].Commit != feat || !slices.Equal(cands[0].Approvers, []string{"bob"}) {
		t.Fatalf("carol's candidates: %+v err %v", cands, err)
	}
	if rep, err := c.node.Repo.Approve(c.id, feat[:12]); err != nil || rep.NewTip != feat {
		t.Fatalf("carol approve: %v %v", rep, err)
	}
	assertTips(t, feat, c)
	a.syncFrom(nil, c)
	assertTips(t, feat, a)
	b.syncFrom(nil, a)
	d.syncFrom(nil, b)
	assertTips(t, feat, a, b, c, d)
	for _, l := range []*laptop{a, b, c, d} {
		l.verify()
		if l.read("feat.txt") != "feature\n" || l.git("rev-parse", "main") != feat {
			t.Fatalf("%s: main or work tree lacks the change", l.name)
		}
	}

	// e. C's direct commit on main and its private branch never leave C.
	c.write("direct.txt", "direct\n")
	c.git("add", "direct.txt")
	c.git("commit", "-q", "-m", "direct")
	direct := c.git("rev-parse", "HEAD")
	c.git("switch", "-q", "-c", "secret", "main~1")
	c.write("secret.txt", "secret\n")
	c.git("add", "secret.txt")
	c.git("commit", "-q", "-m", "secret")
	secret := c.git("rev-parse", "HEAD")
	c.git("switch", "-q", "main")
	for _, l := range []*laptop{a, b} {
		rep := l.syncFrom(nil, c)
		if rep.OldTip != feat || rep.NewTip != feat {
			t.Fatalf("%s moved by syncing from carol:\n%s", l.name, rep)
		}
		if l.hasObject(direct) || l.hasObject(secret) {
			t.Fatalf("%s received carol's private commits", l.name)
		}
	}

	// f. A reader cannot approve. One approval of a maintainer pair is not
	// enough anywhere.
	d.branchWith("dprop", "dave.txt", "dave\n")
	dp := d.propose("dprop", "from the reader")
	if _, err := d.node.Repo.Approve(d.id, dp); err == nil {
		t.Fatal("a reader's approval was accepted")
	}
	assertTips(t, feat, d)
	b.branchWith("bonly", "bonly.txt", "bonly\n")
	bonly := b.propose("bonly", "needs a second approval")
	b.approve(bonly)
	everyone := []*laptop{a, b, c}
	for round := 0; round < 2; round++ {
		for _, l := range []*laptop{a, b, c, d} {
			l.syncFrom(nil, everyone...)
		}
	}
	assertTips(t, feat, a, b, c, d)
	if cands, err := a.node.Repo.Candidates(); err != nil || len(cands) != 1 || cands[0].Commit != bonly {
		t.Fatalf("alice's candidates: %+v err %v", cands, err)
	}

	// g. Partition: B and C advance with Y; A alone advances with the
	// admin-approved sibling X. Syncing everything makes X win.
	b.branchWith("y", "y.txt", "y\n")
	y := b.propose("y", "maintainers' Y")
	b.approve(y)
	c.syncFrom(nil, b)
	c.approve(y)
	b.syncFrom(nil, c)
	assertTips(t, y, b, c)
	a.branchWith("x", "x.txt", "x\n")
	x := a.propose("x", "admin's X")
	a.approve(x)
	assertTips(t, x, a)
	var reports []*chain.Report
	for round := 0; round < 2; round++ {
		for _, l := range []*laptop{a, b, c, d} {
			rep := l.syncFrom(nil, everyone...)
			if l == b || l == c {
				reports = append(reports, rep)
			}
		}
	}
	assertTips(t, x, a, b, c, d)
	for _, l := range []*laptop{a, b, c, d} {
		l.verify()
	}
	overridden := false
	for _, rep := range reports {
		for _, o := range rep.Overrides {
			if o.Adopted == x && slices.Contains(o.Dropped, y) {
				overridden = true
			}
		}
	}
	if !overridden {
		t.Fatalf("no report shows X overriding Y")
	}

	// h. A dead peer is a per-peer error; the live one still works, and a
	// dead first address falls through to the next one.
	dead := closedAddr(t)
	rep, results, err = d.node.Sync(ctx, []PeerTarget{{Name: "dead", Addrs: []string{dead}}, a.target()}, nil)
	if err != nil || rep == nil || rep.NewTip != x {
		t.Fatalf("sync with a dead peer: %v %v", rep, err)
	}
	if len(results) != 2 || results[0].Err == nil || results[1].Err != nil || results[1].Addr != a.addr {
		t.Fatalf("results: %+v", results)
	}
	_, results, err = d.node.Sync(ctx, []PeerTarget{{Name: "two", Addrs: []string{dead, a.addr}}}, nil)
	if err != nil || len(results) != 1 || results[0].Err != nil || results[0].Addr != a.addr {
		t.Fatalf("fallback address: %v %+v", err, results)
	}
	_, results, err = d.node.Sync(ctx, []PeerTarget{{Name: "dead", Addrs: []string{dead}}}, nil)
	if err != nil || len(results) != 1 || results[0].Err == nil {
		t.Fatalf("only a dead peer: %v %+v", err, results)
	}
	assertTips(t, x, d)
}

func closedAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

// safeBuffer is a Writer that the test can read while Serve writes.
type safeBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *safeBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *safeBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestServeSyncsAndStops(t *testing.T) {
	a := newAdmin(t, "alice")
	a.serve()
	b := newJoiner(t, "bob", a.node.Repo.Genesis())
	a.changePolicy(func(p *policy.Policy) {
		p.Readers = []policy.Member{{Name: "bob", Key: b.id.AuthorizedKey()}}
	})
	b.syncFrom([]ssh.PublicKey{a.pub()}, a)

	out := &safeBuffer{}
	sctx, stop := context.WithCancel(context.Background())
	defer stop()
	served := make(chan error, 1)
	go func() {
		served <- b.node.Serve(sctx, ServeOptions{
			Listen: "127.0.0.1:0", Interval: 100 * time.Millisecond, NoMDNS: true,
			Peers: []string{a.addr, closedAddr(t)}, Out: out,
		})
	}()
	waitFor(t, "serve to listen", func() bool { return strings.Contains(out.String(), "listening on 127.0.0.1:") })

	a.branchWith("f", "f.txt", "f\n")
	cand := a.propose("f", "an update")
	a.approve(cand)
	waitFor(t, "bob to follow alice", func() bool { return b.tip() == cand })
	waitFor(t, "the tip change line", func() bool { return strings.Contains(out.String(), "main: ") })

	stop()
	select {
	case err := <-served:
		if err != nil {
			t.Fatalf("serve: %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("serve did not stop")
	}
	text := out.String()
	if strings.Count(text, "peer "+a.addr) != 0 {
		t.Fatalf("a healthy peer was reported:\n%s", text)
	}
	if strings.Count(text, "connect: connection refused") != 1 {
		t.Fatalf("dead peer should be reported exactly once:\n%s", text)
	}
}

func TestServeFallsBackFromTakenDefaultPort(t *testing.T) {
	a := newAdmin(t, "alice")
	// Hold the default port, or find that somebody else does.
	if ln, err := net.Listen("tcp", ":7420"); err == nil {
		defer ln.Close()
	}
	out := &safeBuffer{}
	sctx, stop := context.WithCancel(context.Background())
	defer stop()
	served := make(chan error, 1)
	go func() { served <- a.node.Serve(sctx, ServeOptions{NoMDNS: true, Out: out}) }()
	waitFor(t, "serve to listen", func() bool { return strings.Contains(out.String(), "listening on") })
	stop()
	if err := <-served; err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "using a random port") {
		t.Fatalf("no fallback notice:\n%s", out.String())
	}
}

func TestSyncNeedsHostKeysBeforeFirstFetch(t *testing.T) {
	a := newAdmin(t, "alice")
	b := newJoiner(t, "bob", a.node.Repo.Genesis())
	_, _, err := b.node.Sync(ctx, []PeerTarget{{Name: "x", Addrs: []string{"127.0.0.1:1"}}}, nil)
	if err == nil || !strings.Contains(err.Error(), "host keys") {
		t.Fatalf("err %v", err)
	}
}
