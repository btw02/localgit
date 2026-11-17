package chain

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/btw02/localgit/internal/policy"
)

func TestTwoNodes(t *testing.T) {
	tm := newTeam(t)
	a, m := tm.a, tm.m
	g := a.repo.Genesis()
	p1 := a.tip()
	s1 := a.step(map[string]string{"one.txt": "1\n"}, "one", m[0], m[1])
	s2 := a.step(map[string]string{"two.txt": "2\n"}, "two", tm.admin)
	// Two open candidates on top of s2; one gets a reader and a stranger
	// approval too.
	open := a.propose(map[string]string{"three.txt": "3\n"}, "three")
	a.approve(m[0], open)
	stranger := newPerson(t, "stranger")
	a.forgeApproval(tm.reader, open)
	a.forgeApproval(stranger, open)
	other := a.propose(map[string]string{"three.txt": "other\n"}, "three, other")
	a.approve(m[2], other)

	b := newJoinNode(t, g, m[2])
	rep := b.sync(a)
	if b.tip() != s2 || rep.OldTip != "" || rep.NewTip != s2 {
		t.Fatalf("b tip %s\n%s", short(b.tip()), rep)
	}
	if !reflect.DeepEqual(rep.Advanced, []string{g, p1, s1, s2}) {
		t.Fatalf("advanced %v", rep.Advanced)
	}
	if rep.Branch.State != BranchCreated || b.git("rev-parse", "HEAD") != s2 || b.git("symbolic-ref", "HEAD") != "refs/heads/main" {
		t.Fatalf("branch %+v", rep.Branch)
	}
	if data, err := os.ReadFile(filepath.Join(b.dir, "two.txt")); err != nil || string(data) != "2\n" {
		t.Fatal("work tree not checked out")
	}
	want := []string{
		approvalRef(p1, tm.admin.fp()),
		approvalRef(s1, m[0].fp()), approvalRef(s1, m[1].fp()),
		approvalRef(s2, tm.admin.fp()),
		candidateRef(open), approvalRef(open, m[0].fp()), approvalRef(open, tm.reader.fp()),
		candidateRef(other), approvalRef(other, m[2].fp()),
		mainRef,
	}
	sort.Strings(want)
	if got := b.refNames("refs/localgit/"); !reflect.DeepEqual(got, want) {
		t.Fatalf("b refs:\n got %v\nwant %v", got, want)
	}
	if !reasonsContain(rep, "not in the policy") {
		t.Fatalf("stranger approval not reported:\n%s", rep)
	}
	if len(b.refs("refs/lg-staging/")) != 0 {
		t.Fatal("staging not dropped")
	}
	b.verify()
	before := b.refs("refs/")
	if rep := b.sync(a); rep.Stored != 0 || rep.Removed != 0 || rep.NewTip != s2 {
		t.Fatalf("second sync changed things:\n%s", rep)
	}
	if !reflect.DeepEqual(before, b.refs("refs/")) {
		t.Fatal("second sync changed refs")
	}

	// a accepts open; other becomes stale on both nodes.
	rep = a.approve(m[1], open)
	if a.tip() != open || rep.Removed != 2 {
		t.Fatalf("a: %s", rep)
	}
	rep = b.sync(a)
	if b.tip() != open || rep.Removed != 2 || rep.Branch.State != BranchFastForwarded {
		t.Fatalf("b: %s", rep)
	}
	for name := range b.refs("refs/localgit/") {
		if strings.Contains(name, other) {
			t.Fatalf("stale ref %s kept", name)
		}
	}
	// The reader's approval of a chain commit is kept: it is valid and by a
	// key of the policy; it simply did not count.
	if _, ok := b.refs("refs/localgit/")[approvalRef(open, tm.reader.fp())]; !ok {
		t.Fatal("reader approval of a chain commit dropped")
	}
	b.verify()

	// b can now serve a third node on its own.
	c := newJoinNode(t, g, tm.reader)
	c.sync(b)
	if c.tip() != open {
		t.Fatal("c did not follow b")
	}
	c.verify()
}

// A late joiner verifies a long chain with two policy changes from genesis.
// If one approval needed in the middle is missing or corrupt, it stops at the
// commit before.
func TestLateJoiner(t *testing.T) {
	tm := newTeam(t)
	a, m := tm.a, tm.m
	m4 := newPerson(t, "m4")
	var chain []string
	weak := map[string]*person{} // steps approved by exactly the threshold, with one of the approvers
	for i := 0; i < 24; i++ {
		files := map[string]string{"log.txt": fmt.Sprintf("entry %d\n", i)}
		msg := fmt.Sprintf("step %d", i)
		var s string
		switch {
		case i == 7:
			s = a.step(map[string]string{policy.Path: a.policyBytes(func(p *policy.Policy) {
				p.Maintainers.Members = append(p.Maintainers.Members, m4.member())
				p.Maintainers.Threshold = 3
			})}, "add m4", tm.admin)
		case i == 15:
			s = a.step(map[string]string{policy.Path: a.policyBytes(func(p *policy.Policy) {
				p.Maintainers.Members = p.Maintainers.Members[1:] // drop m1
				p.Maintainers.Threshold = 3
			})}, "drop m1, 3 of 3", tm.admin)
		case i < 7:
			s = a.step(files, msg, m[i%3], m[(i+1)%3])
			weak[s] = m[i%3]
		case i < 15:
			s = a.step(files, msg, m[0], m[1], m4)
			weak[s] = m4
		default:
			s = a.step(files, msg, m[1], m[2], m4)
			weak[s] = m[2]
		}
		chain = append(chain, s)
	}
	// m1 is no longer a maintainer: alone with m2 and m3 it cannot pass.
	x := a.propose(map[string]string{"log.txt": "late\n"}, "late")
	a.forgeApproval(m[0], x)
	a.approve(m[1], x)
	a.approve(m[2], x)
	if a.tip() != chain[len(chain)-1] {
		t.Fatal("removed maintainer still counted")
	}
	a.verify()

	g := a.repo.Genesis()
	b := newJoinNode(t, g, m4)
	rep := b.sync(a)
	if b.tip() != a.tip() || len(rep.Advanced) != 2+len(chain) {
		t.Fatalf("b tip %s, advanced %d\n%s", short(b.tip()), len(rep.Advanced), rep)
	}
	b.verify()

	for _, k := range []int{5, 12, 20} {
		target := chain[k]
		signer := weak[target]
		name := approvalRef(target, signer.fp())
		staged := "refs/lg-staging/0/" + strings.TrimPrefix(name, "refs/localgit/")
		t.Run(fmt.Sprintf("missing approval at step %d", k), func(t *testing.T) {
			c := newJoinNode(t, g, m4)
			c.fetch(a, 0)
			c.git("update-ref", "-d", staged)
			rep := c.reconcile("refs/lg-staging/0")
			c.dropStaging()
			if c.tip() != chain[k-1] {
				t.Fatalf("tip %s, want %s\n%s", short(c.tip()), short(chain[k-1]), rep)
			}
			c.verify()
			// With the complete data it catches up.
			c.sync(a)
			if c.tip() != a.tip() {
				t.Fatal("did not catch up")
			}
			c.verify()
		})
		t.Run(fmt.Sprintf("corrupt approval at step %d", k), func(t *testing.T) {
			c := newJoinNode(t, g, m4)
			c.fetch(a, 0)
			obj := []byte(c.git("cat-file", "tag", c.git("rev-parse", staged)) + "\n")
			obj = []byte(strings.Replace(string(obj), "tagger Test", "tagger Tset", 1))
			c.setRef(staged, c.writeObject("tag", obj))
			rep := c.reconcile("refs/lg-staging/0")
			c.dropStaging()
			if c.tip() != chain[k-1] {
				t.Fatalf("tip %s, want %s", short(c.tip()), short(chain[k-1]))
			}
			if !reasonsContain(rep, "verify signature") {
				t.Fatalf("corruption not reported:\n%s", rep)
			}
			if _, ok := c.refs("refs/localgit/")[name]; ok {
				t.Fatal("corrupt approval stored")
			}
			c.verify()
		})
	}

	// Verify notices a local approval that is gone or broken.
	b.git("update-ref", "-d", approvalRef(chain[12], weak[chain[12]].fp()))
	if err := b.repo.Verify(); err == nil || !strings.Contains(err.Error(), short(chain[12])) {
		t.Fatalf("verify after removing an approval: %v", err)
	}
}

// A broken local approval of a commit that joins the chain in this reconcile
// is replaced by the valid one from staging, so Verify keeps working.
func TestBrokenLocalApprovalReplaced(t *testing.T) {
	tm := newTeam(t)
	a, m := tm.a, tm.m
	b := newJoinNode(t, a.repo.Genesis(), m[2])
	b.sync(a)
	s := a.step(files("s", "s"), "s", m[0], m[1])
	b.git("fetch", "-q", a.dir, s) // b has the commit, not yet the refs
	junk := b.writeObject("tag", approvalObject(t, m[0], s, strings.Repeat("ab", 20), m[0].fp()))
	b.setRef(approvalRef(s, m[0].fp()), junk)
	rep := b.sync(a)
	if b.tip() != s {
		t.Fatalf("b tip %s\n%s", short(b.tip()), rep)
	}
	want := a.refs("refs/localgit/")[approvalRef(s, m[0].fp())]
	if got := b.refs("refs/localgit/")[approvalRef(s, m[0].fp())]; got != want {
		t.Fatalf("approval not replaced: got %s, want %s", got, want)
	}
	b.verify()
}
