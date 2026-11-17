package chain

import (
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/btw02/localgit/internal/policy"
)

func TestProposeRefusals(t *testing.T) {
	admin := newPerson(t, "admin")
	a := newInitNode(t, admin)
	tip := a.tip()
	refuse := func(rev, msg, want string) {
		t.Helper()
		if _, err := a.repo.Propose(rev, msg); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("Propose(%q): %v, want %q", rev, err, want)
		}
	}
	refuse("main", "m", "nothing to propose")
	refuse(tip, "m", "nothing to propose")
	// Built on the commit before genesis: does not contain the tip.
	before := a.git("rev-parse", tip+"^")
	side := a.commit([]string{before}, map[string]string{policy.Path: a.policyBytes(func(*policy.Policy) {}), "s": "s\n"}, "side")
	refuse(side, "m", "merge or rebase onto main first")
	refuse(a.commit([]string{tip}, files(policy.Path, "{}"), "bad"), "m", "cannot be accepted")
	refuse(a.commit([]string{tip}, map[string]string{policy.Path: deleted}, "gone"), "m", "missing")
	refuse("nope", "m", "not a commit")
	refuse("--upload-pack=x", "m", "invalid revision")
	refuse("main", "  \n", "message is empty")
	if len(a.refs("refs/localgit/candidates/")) != 0 {
		t.Fatal("a refused proposal left a candidate")
	}

	// A branch that contains the tip through a merge (second parent) is fine;
	// the candidate has the branch's tree and parents [tip, branch].
	other := a.commit([]string{before}, files("o", "o"), "other")
	merge := a.commit([]string{other, tip}, map[string]string{policy.Path: a.policyBytes(func(*policy.Policy) {}), "m": "m\n"}, "merge")
	a.setRef("refs/heads/feature", merge)
	cand, err := a.repo.Propose("feature", "take feature")
	if err != nil {
		t.Fatal(err)
	}
	if got := a.git("rev-list", "--parents", "-n1", cand); got != cand+" "+tip+" "+merge {
		t.Fatalf("parents: %s", got)
	}
	if a.git("rev-parse", cand+"^{tree}") != a.git("rev-parse", merge+"^{tree}") {
		t.Fatal("tree differs")
	}
	if a.refs("refs/localgit/")[candidateRef(cand)] != cand {
		t.Fatal("candidate ref missing")
	}
	a.approve(admin, cand)
	if a.tip() != cand {
		t.Fatal("not accepted")
	}
	a.verify()
}

func TestApproveRefusals(t *testing.T) {
	admin := newPerson(t, "admin")
	a := newInitNode(t, admin)
	tip := a.tip()
	refuse := func(s, want string) {
		t.Helper()
		if _, err := a.repo.Approve(admin.id, s); err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("Approve(%q): %v, want %q", s, err, want)
		}
	}
	loose := a.commit([]string{tip}, files("l", "l"), "loose")
	refuse(loose, "not an open candidate")
	refuse(tip, "not an open candidate")
	refuse("abc", "prefix of at least 4")
	refuse("zzzz", "prefix of at least 4")
	refuse("-rf", "prefix of at least 4")
	refuse(tip+"0", "prefix of at least 4")

	// Two candidates whose ids share a 4-digit prefix, found by hashing
	// commit objects here.
	tree := a.git("rev-parse", tip+"^{tree}")
	seen := map[string]string{}
	var c1, c2 string
	for i := 0; c2 == ""; i++ {
		body := fmt.Sprintf("tree %s\nparent %s\nauthor T <t@example.com> 1700000000 +0000\ncommitter T <t@example.com> 1700000000 +0000\n\nc%d\n", tree, tip, i)
		sum := sha1.Sum([]byte(fmt.Sprintf("commit %d\x00%s", len(body), body)))
		oid := hex.EncodeToString(sum[:])
		if prev, ok := seen[oid[:4]]; ok {
			c1, c2 = a.writeObject("commit", []byte(prev)), a.writeObject("commit", []byte(body))
			if c2 != oid {
				t.Fatalf("hash mismatch %s %s", c2, oid)
			}
		}
		seen[oid[:4]] = body
	}
	a.setRef(candidateRef(c1), c1)
	a.setRef(candidateRef(c2), c2)
	refuse(c1[:4], "ambiguous")
	n := 4
	for c1[:n] == c2[:n] {
		n++
	}
	rep, err := a.repo.Approve(admin.id, strings.ToUpper(c1[:n]))
	if err != nil || a.tip() != c1 || rep.NewTip != c1 {
		t.Fatalf("approve by unique prefix: %v", err)
	}
	// c2 is now stale and gone; approving it is refused.
	refuse(c2, "not an open candidate")
	if len(a.refs("refs/localgit/candidates/")) != 1 {
		t.Fatalf("candidates %v", a.refNames("refs/localgit/candidates/"))
	}
}

func TestBranchHandling(t *testing.T) {
	admin := newPerson(t, "admin")
	a := newInitNode(t, admin)
	readme := filepath.Join(a.dir, "README")

	// A local change that the fast-forward would overwrite: left alone.
	old := a.tip()
	x := a.propose(files("README", "changed"), "change readme")
	os.WriteFile(readme, []byte("local edit\n"), 0o644)
	rep := a.approve(admin, x)
	if a.tip() != x || rep.Branch.State != BranchDirty || rep.Branch.Detail == "" {
		t.Fatalf("dirty: %+v", rep.Branch)
	}
	if a.git("rev-parse", "refs/heads/main") != old {
		t.Fatal("branch moved despite local changes")
	}
	if data, _ := os.ReadFile(readme); string(data) != "local edit\n" {
		t.Fatal("local edit lost")
	}
	a.git("checkout", "--", "README")
	if rep := a.reconcile(); rep.Branch.State != BranchFastForwarded || a.git("rev-parse", "HEAD") != x {
		t.Fatalf("after cleanup: %+v", rep.Branch)
	}

	// Not checked out: moved as a ref, HEAD stays where it is.
	a.git("checkout", "-q", "-b", "work")
	y := a.propose(files("y", "y"), "y")
	rep = a.approve(admin, y)
	if rep.Branch.State != BranchFastForwarded || a.git("rev-parse", "refs/heads/main") != y || a.git("symbolic-ref", "HEAD") != "refs/heads/work" {
		t.Fatalf("not checked out: %+v", rep.Branch)
	}

	// Local commits on top of the tip: ahead, left alone.
	local := a.commit([]string{y}, files("l", "l"), "local")
	a.setRef("refs/heads/main", local)
	if rep := a.reconcile(); rep.Branch.State != BranchAhead || a.git("rev-parse", "refs/heads/main") != local {
		t.Fatalf("ahead: %+v", rep.Branch)
	}
	// Diverged: left alone.
	div := a.commit([]string{old}, files("d", "d"), "diverged")
	a.setRef("refs/heads/main", div)
	if rep := a.reconcile(); rep.Branch.State != BranchDiverged || a.git("rev-parse", "refs/heads/main") != div {
		t.Fatalf("diverged: %+v", rep.Branch)
	}
	// Missing: created.
	a.git("update-ref", "-d", "refs/heads/main")
	if rep := a.reconcile(); rep.Branch.State != BranchCreated || a.git("rev-parse", "refs/heads/main") != y {
		t.Fatalf("missing: %+v", rep.Branch)
	}
	// Checked out in a linked work tree: fast-forwarded there.
	wt := filepath.Join(t.TempDir(), "wt")
	a.git("worktree", "add", "-q", wt, "main")
	z := a.propose(files("z", "z"), "z")
	rep = a.approve(admin, z)
	if rep.Branch.State != BranchFastForwarded || mustGit(t, wt, "rev-parse", "HEAD") != z {
		t.Fatalf("linked work tree: %+v", rep.Branch)
	}
	if _, err := os.Stat(filepath.Join(wt, "z")); err != nil {
		t.Fatal("linked work tree not updated")
	}
}

// Another process moves refs/localgit/main between our reads and our write:
// the compare-and-swap fails and Reconcile starts over.
func TestReconcileRetriesOnConflict(t *testing.T) {
	tm := newTeam(t)
	a := tm.a
	b := newJoinNode(t, a.repo.Genesis(), tm.m[0])
	b.sync(a)
	s := a.step(files("s", "s"), "s", tm.m[0], tm.m[1])
	staging := b.fetch(a, 0)
	other, err := Open(b.dir)
	if err != nil {
		t.Fatal(err)
	}
	var fired atomic.Bool
	beforeRefWrite = func() {
		if fired.CompareAndSwap(false, true) {
			if _, err := other.Reconcile(staging); err != nil {
				t.Error(err)
			}
		}
	}
	defer func() { beforeRefWrite = nil }()
	rep, err := b.repo.Reconcile(staging)
	if err != nil {
		t.Fatal(err)
	}
	if !fired.Load() || b.tip() != s || rep.OldTip != s || rep.NewTip != s {
		t.Fatalf("after conflict: tip %s report %+v", short(b.tip()), rep)
	}
	b.dropStaging()
	b.verify()
}

func TestConcurrentReconcile(t *testing.T) {
	tm := newTeam(t)
	a, m := tm.a, tm.m
	for i := 0; i < 5; i++ {
		a.step(files("f", fmt.Sprint(i)), fmt.Sprint("s", i), m[i%3], m[(i+1)%3])
	}
	open := a.propose(files("f", "open"), "open")
	a.approve(m[0], open)
	g := a.repo.Genesis()

	// Reference result: one node, one reconcile.
	ref := newJoinNode(t, g, m[0])
	ref.sync(a)
	want := ref.refs("refs/localgit/")

	b := newJoinNode(t, g, m[1])
	staging := b.fetch(a, 0)
	repos := []*Repo{b.repo}
	for i := 0; i < 3; i++ {
		r, err := Open(b.dir)
		if err != nil {
			t.Fatal(err)
		}
		repos = append(repos, r)
	}
	var wg sync.WaitGroup
	errs := make([]error, len(repos)*2)
	for i, r := range repos {
		for j := 0; j < 2; j++ {
			wg.Add(1)
			go func(k int, r *Repo) {
				defer wg.Done()
				_, errs[k] = r.Reconcile(staging)
			}(2*i+j, r)
		}
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	b.dropStaging()
	if got := b.refs("refs/localgit/"); !reflect.DeepEqual(got, want) {
		t.Fatalf("concurrent result differs:\n got %v\nwant %v", got, want)
	}
	b.verify()

	// Approving on one handle while others reconcile.
	wg.Add(3)
	var approveErr error
	go func() { defer wg.Done(); _, approveErr = repos[1].Approve(m[1].id, open) }()
	go func() { defer wg.Done(); repos[2].Reconcile() }()
	go func() { defer wg.Done(); repos[3].Reconcile() }()
	wg.Wait()
	if approveErr != nil {
		t.Fatal(approveErr)
	}
	b.reconcile()
	if b.tip() != open {
		t.Fatalf("tip %s, want %s", short(b.tip()), short(open))
	}
	b.verify()
}
