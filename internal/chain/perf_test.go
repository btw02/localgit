package chain

import (
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/btw02/localgit/internal/identity"
)

// TestLongChain builds a chain of thousands of admin-approved steps and
// checks that reconcile, a late join and Verify stay usable, and that a
// reconcile with nothing new does not walk the chain again.
func TestLongChain(t *testing.T) {
	if testing.Short() {
		t.Skip("long chain")
	}
	const steps = 3000
	admin := newPerson(t, "admin")
	a := newInitNode(t, admin)
	g := a.repo.Genesis()
	tree := a.git("rev-parse", g+"^{tree}")
	tagger := "Test <test@example.com> 1700000000 +0000"

	dir := t.TempDir()
	var commitPaths, tagPaths, commits, tags []string
	write := func(kind string, i int, data []byte) (path, oid string) {
		path = filepath.Join(dir, fmt.Sprintf("%s-%d", kind, i))
		if err := os.WriteFile(path, data, 0o644); err != nil {
			t.Fatal(err)
		}
		sum := sha1.Sum(append([]byte(fmt.Sprintf("%s %d\x00", kind, len(data))), data...))
		return path, hex.EncodeToString(sum[:])
	}
	prev := g
	for i := 0; i < steps; i++ {
		body := fmt.Sprintf("tree %s\nparent %s\nauthor T <t@example.com> 1700000000 +0000\ncommitter T <t@example.com> 1700000000 +0000\n\nstep %d\n", tree, prev, i)
		p, c := write("commit", i, []byte(body))
		obj, err := identity.SignTag(admin.id.Signer, identity.ApprovalPayload(c, g, tagger, admin.fp()))
		if err != nil {
			t.Fatal(err)
		}
		tp, tg := write("tag", i, obj)
		commitPaths, commits = append(commitPaths, p), append(commits, c)
		tagPaths, tags = append(tagPaths, tp), append(tags, tg)
		prev = c
	}
	store := func(kind string, paths, want []string) {
		out, err := runGit(a.dir, []byte(strings.Join(paths, "\n")+"\n"), nil, "hash-object", "-w", "-t", kind, "--stdin-paths")
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Split(out, "\n"); strings.Join(got, ",") != strings.Join(want, ",") {
			t.Fatalf("%s ids differ", kind)
		}
	}
	store("commit", commitPaths, commits)
	store("tag", tagPaths, tags)
	var refs strings.Builder
	for i, c := range commits {
		fmt.Fprintf(&refs, "create %s %s\n", approvalRef(c, admin.fp()), tags[i])
	}
	if _, err := runGit(a.dir, []byte(refs.String()), nil, "update-ref", "--stdin"); err != nil {
		t.Fatal(err)
	}

	timed := func(what string, f func()) time.Duration {
		start := time.Now()
		f()
		d := time.Since(start)
		t.Logf("%s: %v", what, d)
		return d
	}
	timed("node a: reconcile through all steps", func() { a.reconcile() })
	if a.tip() != prev {
		t.Fatalf("a tip %s", short(a.tip()))
	}
	timed("node a: verify", a.verify)

	b := newJoinNode(t, g, admin)
	timed("node b: join and reconcile from staging", func() { b.sync(a) })
	if b.tip() != prev {
		t.Fatal("b did not reach the tip")
	}
	timed("node b: verify", b.verify)

	// Nothing new: no walk from genesis, no signature checks.
	staging := b.fetch(a, 0)
	idle := timed("node b: reconcile with the same staging again", func() { b.reconcile(staging) })
	b.dropStaging()
	fresh, err := Open(b.dir)
	if err != nil {
		t.Fatal(err)
	}
	timed("node b: first reconcile in a new process (one rev-list walk)", func() {
		if _, err := fresh.Reconcile(); err != nil {
			t.Fatal(err)
		}
	})
	if idle > 10*time.Second {
		t.Fatalf("an idle reconcile took %v", idle)
	}
}
