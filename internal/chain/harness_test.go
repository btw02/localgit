package chain

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/btw02/localgit/internal/identity"
	"github.com/btw02/localgit/internal/policy"
	"golang.org/x/crypto/ssh"
)

// TestMain isolates every git call (ours and the helpers') from the
// developer's machine: no global or system config, a fixed identity, an empty
// HOME and a discovery ceiling above the temporary directories.
func TestMain(m *testing.M) {
	home, err := os.MkdirTemp("", "chain-test-home-")
	if err != nil {
		panic(err)
	}
	for _, k := range []string{"GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY",
		"GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_NAMESPACE", "GIT_CONFIG_PARAMETERS", "GIT_CONFIG_COUNT"} {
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

// person is one key holder.
type person struct {
	name string
	id   *identity.Identity
}

func newPerson(t *testing.T, name string) *person {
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
	return &person{name: name, id: id}
}

func (p *person) fp() string { return p.id.Fingerprint() }

func (p *person) member() policy.Member {
	return policy.Member{Name: p.name, Key: p.id.AuthorizedKey()}
}

// runGit runs git in dir with extra environment and returns trimmed stdout.
func runGit(dir string, stdin []byte, env []string, args ...string) (string, error) {
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), env...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return strings.TrimSpace(out.String()), fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, errb.String())
	}
	return strings.TrimSpace(out.String()), nil
}

func mustGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	out, err := runGit(dir, nil, nil, args...)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// node is one laptop: a repository with its own work tree.
type node struct {
	t    *testing.T
	dir  string
	repo *Repo
}

func newInitNode(t *testing.T, admin *person) *node {
	t.Helper()
	dir := t.TempDir()
	mustGit(t, dir, "init", "-q", "-b", "main")
	if err := os.WriteFile(filepath.Join(dir, "README"), []byte("hello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	mustGit(t, dir, "add", "README")
	mustGit(t, dir, "commit", "-q", "-m", "initial")
	repo, err := Init(dir, admin.id, admin.name)
	if err != nil {
		t.Fatal(err)
	}
	return &node{t: t, dir: dir, repo: repo}
}

func newJoinNode(t *testing.T, genesis string, p *person) *node {
	t.Helper()
	dir := t.TempDir()
	mustGit(t, dir, "init", "-q", "-b", "main")
	repo, err := Join(dir, genesis, p.id)
	if err != nil {
		t.Fatal(err)
	}
	return &node{t: t, dir: dir, repo: repo}
}

// in returns the same node reporting failures to t (for subtests).
func (n *node) in(t *testing.T) *node { return &node{t: t, dir: n.dir, repo: n.repo} }

func (n *node) git(args ...string) string {
	n.t.Helper()
	return mustGit(n.t, n.dir, args...)
}

func (n *node) tip() string {
	n.t.Helper()
	tip, err := n.repo.Tip()
	if err != nil {
		n.t.Fatal(err)
	}
	return tip
}

// refs returns name -> oid for every ref under prefix.
func (n *node) refs(prefix string) map[string]string {
	n.t.Helper()
	out := n.git("for-each-ref", "--format=%(objectname) %(refname)", prefix)
	m := map[string]string{}
	for _, l := range strings.Split(out, "\n") {
		if oid, name, ok := strings.Cut(l, " "); ok {
			m[name] = oid
		}
	}
	return m
}

func (n *node) refNames(prefix string) []string {
	var out []string
	for name := range n.refs(prefix) {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// fetch copies src's refs/localgit/ into staging slot i, the way sync will.
func (n *node) fetch(src *node, i int) string {
	n.t.Helper()
	n.git("fetch", "-q", "--no-tags", src.dir, fmt.Sprintf("+refs/localgit/*:refs/lg-staging/%d/*", i))
	return fmt.Sprintf("refs/lg-staging/%d", i)
}

func (n *node) dropStaging() {
	n.t.Helper()
	out := n.git("for-each-ref", "--format=delete %(refname)", "refs/lg-staging")
	if out != "" {
		if _, err := runGit(n.dir, []byte(out+"\n"), nil, "update-ref", "--stdin"); err != nil {
			n.t.Fatal(err)
		}
	}
}

// sync fetches from every src into its own staging slot, reconciles and drops
// staging.
func (n *node) sync(srcs ...*node) *Report {
	n.t.Helper()
	var prefixes []string
	for i, s := range srcs {
		prefixes = append(prefixes, n.fetch(s, i))
	}
	rep, err := n.repo.Reconcile(prefixes...)
	if err != nil {
		n.t.Fatalf("reconcile: %v", err)
	}
	n.dropStaging()
	return rep
}

func (n *node) reconcile(staging ...string) *Report {
	n.t.Helper()
	rep, err := n.repo.Reconcile(staging...)
	if err != nil {
		n.t.Fatalf("reconcile: %v", err)
	}
	return rep
}

const (
	deleted  = "\x00delete"
	linkPref = "\x00link:"
)

// commit creates a commit with the given parents whose tree is the first
// parent's tree with files changed (deleted removes a path, linkPref+target
// makes a symlink), without touching the work tree.
func (n *node) commit(parents []string, files map[string]string, msg string) string {
	n.t.Helper()
	env := []string{"GIT_INDEX_FILE=" + filepath.Join(n.t.TempDir(), "index")}
	run := func(stdin []byte, args ...string) string {
		out, err := runGit(n.dir, stdin, env, args...)
		if err != nil {
			n.t.Fatal(err)
		}
		return out
	}
	if len(parents) > 0 {
		run(nil, "read-tree", parents[0])
	}
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	// Deletions first, so a directory can be replaced by a file.
	sort.Slice(paths, func(i, j int) bool {
		di, dj := files[paths[i]] == deleted, files[paths[j]] == deleted
		if di != dj {
			return di
		}
		return paths[i] < paths[j]
	})
	for _, p := range paths {
		content := files[p]
		if content == deleted {
			run(nil, "update-index", "--force-remove", "--", p)
			continue
		}
		mode := "100644"
		if target, ok := strings.CutPrefix(content, linkPref); ok {
			mode, content = "120000", target
		}
		blob := run([]byte(content), "hash-object", "-w", "--stdin")
		run(nil, "update-index", "--add", "--cacheinfo", mode+","+blob+","+p)
	}
	tree := run(nil, "write-tree")
	args := []string{"commit-tree", tree, "-m", msg}
	for _, p := range parents {
		args = append(args, "-p", p)
	}
	return run(nil, args...)
}

// propose commits files on top of the tip and proposes that commit.
func (n *node) propose(files map[string]string, msg string) string {
	n.t.Helper()
	c := n.commit([]string{n.tip()}, files, msg)
	cand, err := n.repo.Propose(c, "merge: "+msg)
	if err != nil {
		n.t.Fatal(err)
	}
	return cand
}

func (n *node) approve(p *person, cand string) *Report {
	n.t.Helper()
	rep, err := n.repo.Approve(p.id, cand)
	if err != nil {
		n.t.Fatalf("approve as %s: %v", p.name, err)
	}
	return rep
}

func (n *node) policy() *policy.Policy {
	n.t.Helper()
	p, err := n.repo.Policy()
	if err != nil {
		n.t.Fatal(err)
	}
	return p
}

// policyBytes returns the tip policy changed by edit, encoded canonically.
func (n *node) policyBytes(edit func(*policy.Policy)) string {
	n.t.Helper()
	data, err := n.policy().Marshal()
	if err != nil {
		n.t.Fatal(err)
	}
	var p policy.Policy
	if err := json.Unmarshal(data, &p); err != nil {
		n.t.Fatal(err)
	}
	edit(&p)
	out, err := p.Marshal()
	if err != nil {
		n.t.Fatal(err)
	}
	return string(out)
}

func (n *node) proposePolicy(edit func(*policy.Policy), msg string) string {
	n.t.Helper()
	return n.propose(map[string]string{policy.Path: n.policyBytes(edit)}, msg)
}

func (n *node) verify() {
	n.t.Helper()
	if err := n.repo.Verify(); err != nil {
		n.t.Fatalf("verify: %v", err)
	}
}

// writeObject stores raw bytes as an object of type typ, unchecked.
func (n *node) writeObject(typ string, data []byte) string {
	n.t.Helper()
	out, err := runGit(n.dir, data, nil, "hash-object", "-t", typ, "-w", "--literally", "--stdin")
	if err != nil {
		n.t.Fatal(err)
	}
	return out
}

func (n *node) setRef(name, oid string) {
	n.t.Helper()
	n.git("update-ref", name, oid)
}

const testTagger = "Mallory <m@example.com> 1700000000 +0000"

// approvalObject builds a signed approval tag object by hand.
func approvalObject(t *testing.T, signer *person, commit, genesis, nameFP string) []byte {
	t.Helper()
	obj, err := identity.SignTag(signer.id.Signer, identity.ApprovalPayload(commit, genesis, testTagger, nameFP))
	if err != nil {
		t.Fatal(err)
	}
	return obj
}

// forgeApproval stores a correct approval of commit by signer directly as a
// ref, without Approve's checks (which would refuse readers and strangers).
func (n *node) forgeApproval(signer *person, commit string) string {
	n.t.Helper()
	tag := n.writeObject("tag", approvalObject(n.t, signer, commit, n.repo.Genesis(), signer.fp()))
	n.setRef(approvalRef(commit, signer.fp()), tag)
	return tag
}

// team is an admin, three maintainers (2 of 3) and a reader, set up on node a
// through an admin-approved policy change.
type team struct {
	admin  *person
	m      []*person
	reader *person
	a      *node
}

func newTeam(t *testing.T) *team {
	t.Helper()
	tm := &team{admin: newPerson(t, "admin"), reader: newPerson(t, "reader")}
	for i := 1; i <= 3; i++ {
		tm.m = append(tm.m, newPerson(t, fmt.Sprintf("m%d", i)))
	}
	tm.a = newInitNode(t, tm.admin)
	cand := tm.a.proposePolicy(func(p *policy.Policy) {
		p.Maintainers = policy.Group{Threshold: 2, Members: []policy.Member{tm.m[0].member(), tm.m[1].member(), tm.m[2].member()}}
		p.Readers = []policy.Member{tm.reader.member()}
	}, "add maintainers")
	tm.a.approve(tm.admin, cand)
	if tm.a.tip() != cand {
		t.Fatalf("team policy change not accepted")
	}
	return tm
}

// step proposes files on n and has the given people approve it; it fails the
// test unless the tip moved to the candidate.
func (n *node) step(files map[string]string, msg string, by ...*person) string {
	n.t.Helper()
	cand := n.propose(files, msg)
	for _, p := range by {
		n.approve(p, cand)
	}
	if n.tip() != cand {
		n.t.Fatalf("step %q: tip %s, want %s", msg, short(n.tip()), short(cand))
	}
	return cand
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func reasonsContain(rep *Report, sub string) bool {
	for _, r := range rep.IgnoredReasons {
		if strings.Contains(r, sub) {
			return true
		}
	}
	return false
}
