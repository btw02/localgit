package chain

import (
	"reflect"
	"strings"
	"testing"

	"github.com/btw02/localgit/internal/policy"
)

// forkSetup returns a team whose node a is at p, and a second node c that
// has synced to p.
func forkSetup(t *testing.T) (tm *team, c *node, p string) {
	t.Helper()
	tm = newTeam(t)
	c = newJoinNode(t, tm.a.repo.Genesis(), tm.m[2])
	c.sync(tm.a)
	if c.tip() != tm.a.tip() {
		t.Fatal("setup: c did not sync")
	}
	return tm, c, tm.a.tip()
}

func files(path, content string) map[string]string { return map[string]string{path: content + "\n"} }

func TestForkSameClass(t *testing.T) {
	tm, c, p := forkSetup(t)
	a, m := tm.a, tm.m
	y := a.step(files("f", "y"), "y", m[0], m[1])
	x := c.step(files("f", "x"), "x", m[1], m[2])

	rep := a.sync(c)
	if a.tip() != y || len(rep.Overrides) != 0 {
		t.Fatalf("a: %s", rep)
	}
	want := []Fork{{Parent: p, Kept: y, Rejected: x, Signers: []string{"m2", "m3"}}}
	if !reflect.DeepEqual(rep.Forks, want) {
		t.Fatalf("forks %+v", rep.Forks)
	}
	for name := range a.refs("refs/localgit/") {
		if strings.Contains(name, x) {
			t.Fatalf("a stored %s", name)
		}
	}
	if !strings.Contains(rep.String(), "fork at "+short(p)) {
		t.Fatalf("report text:\n%s", rep)
	}
	// First seen wins on both sides.
	if rep := c.sync(a); c.tip() != x || len(rep.Forks) != 1 || rep.Forks[0].Kept != x {
		t.Fatalf("c: %s", rep)
	}

	// A node that sees both at once takes the lowest oid and reports the
	// maintainer who approved both.
	b := newJoinNode(t, a.repo.Genesis(), tm.reader)
	rep = b.reconcile(b.fetch(a, 0), b.fetch(c, 1))
	b.dropStaging()
	low, high := min(x, y), max(x, y)
	if b.tip() != low {
		t.Fatalf("b tip %s, want lowest %s", short(b.tip()), short(low))
	}
	wantEq := []Equivocation{{Parent: p, Commits: []string{low, high}, Signers: []string{"m2"}}}
	if !reflect.DeepEqual(rep.Equivocations, wantEq) {
		t.Fatalf("equivocations %+v", rep.Equivocations)
	}
	if len(rep.Forks) != 1 || rep.Forks[0].Rejected != high {
		t.Fatalf("forks %+v", rep.Forks)
	}
	b.verify()
}

func TestAdminOverride(t *testing.T) {
	t.Run("replaces maintainer commits", func(t *testing.T) {
		tm, c, p := forkSetup(t)
		a, m := tm.a, tm.m
		y := a.step(files("f", "y"), "y", m[0], m[1])
		z := a.step(files("g", "z"), "z", m[0], m[1])
		if a.git("rev-parse", "refs/heads/main") != z {
			t.Fatal("setup: branch not at z")
		}
		x := c.step(files("f", "x"), "x", tm.admin)
		rep := a.sync(c)
		if a.tip() != x {
			t.Fatalf("tip %s\n%s", short(a.tip()), rep)
		}
		wantO := []Override{{Parent: p, Adopted: x, Dropped: []string{y, z}}}
		if !reflect.DeepEqual(rep.Overrides, wantO) || !reflect.DeepEqual(rep.Advanced, []string{x}) {
			t.Fatalf("report %+v", rep)
		}
		if rep.Branch.State != BranchDiverged || a.git("rev-parse", "refs/heads/main") != z {
			t.Fatalf("branch %+v", rep.Branch)
		}
		for name := range a.refs("refs/localgit/") {
			if strings.Contains(name, y) || strings.Contains(name, z) {
				t.Fatalf("dropped commit's ref kept: %s", name)
			}
		}
		if !strings.Contains(rep.String(), "override at "+short(p)) || !strings.Contains(rep.String(), "diverged") {
			t.Fatalf("report text:\n%s", rep)
		}
		a.verify()
		// The override is final: a later reconcile changes nothing.
		if rep := a.sync(c); rep.NewTip != x || len(rep.Overrides) != 0 {
			t.Fatalf("again: %s", rep)
		}
	})

	t.Run("policy change after the fork point blocks it", func(t *testing.T) {
		tm, c, p := forkSetup(t)
		a, m := tm.a, tm.m
		y := a.step(files("f", "y"), "y", m[0], m[1])
		r2 := newPerson(t, "reader2")
		z := a.step(map[string]string{policy.Path: a.policyBytes(func(pol *policy.Policy) {
			pol.Readers = append(pol.Readers, r2.member())
		})}, "add reader2", tm.admin)
		x := c.step(files("f", "x"), "x", tm.admin)
		rep := a.sync(c)
		if a.tip() != z || len(rep.Overrides) != 0 {
			t.Fatalf("override across a policy change:\n%s", rep)
		}
		if !reflect.DeepEqual(rep.Forks, []Fork{{Parent: p, Kept: y, Rejected: x, Signers: []string{"admin"}}}) {
			t.Fatalf("forks %+v", rep.Forks)
		}
	})

	t.Run("admin-class Y is final", func(t *testing.T) {
		tm, c, p := forkSetup(t)
		a := tm.a
		y := a.step(files("f", "y"), "y", tm.admin)
		x := c.step(files("f", "x"), "x", tm.admin)
		rep := a.sync(c)
		if a.tip() != y || len(rep.Overrides) != 0 || len(rep.Forks) != 1 || rep.Forks[0].Rejected != x || rep.Forks[0].Parent != p {
			t.Fatalf("%s", rep)
		}
	})

	t.Run("admin approval of Y held later also makes it final", func(t *testing.T) {
		tm, c, _ := forkSetup(t)
		a, m := tm.a, tm.m
		y := a.step(files("f", "y"), "y", m[0], m[1])
		a.forgeApproval(tm.admin, y) // arrives after y was accepted
		c.step(files("f", "x"), "x", tm.admin)
		if rep := a.sync(c); a.tip() != y || len(rep.Overrides) != 0 {
			t.Fatalf("%s", rep)
		}
	})

	t.Run("removed admin cannot override", func(t *testing.T) {
		tm, c, p := forkSetup(t)
		a, m := tm.a, tm.m
		admin2 := newPerson(t, "admin2")
		y := a.step(files("f", "y"), "y", m[0], m[1])
		z := a.step(map[string]string{policy.Path: a.policyBytes(func(pol *policy.Policy) {
			pol.Admins = policy.Group{Threshold: 1, Members: []policy.Member{admin2.member()}}
		})}, "replace admin", tm.admin)
		// The old admin, still admin at p, signs a sibling of y.
		x := c.step(files("f", "x"), "x", tm.admin)
		rep := a.sync(c)
		if a.tip() != z || len(rep.Overrides) != 0 {
			t.Fatalf("removed admin overrode:\n%s", rep)
		}
		if len(rep.Forks) != 1 || rep.Forks[0].Rejected != x || rep.Forks[0].Kept != y || rep.Forks[0].Parent != p {
			t.Fatalf("forks %+v", rep.Forks)
		}
		// Nor can they approve anything on top of z.
		w := a.propose(files("w", "w"), "w")
		if _, err := a.repo.Approve(tm.admin.id, w); err == nil {
			t.Fatal("removed admin could approve")
		}
		a.forgeApproval(tm.admin, w)
		if a.reconcile(); a.tip() != z {
			t.Fatal("removed admin's approval counted")
		}
		a.approve(admin2, w)
		if a.tip() != w {
			t.Fatal("new admin's approval did not count")
		}
		a.verify()
	})

	t.Run("override by a policy change", func(t *testing.T) {
		tm, c, p := forkSetup(t)
		a, m := tm.a, tm.m
		y := a.step(files("f", "y"), "y", m[0], m[1])
		r2 := newPerson(t, "reader2")
		x := c.step(map[string]string{policy.Path: c.policyBytes(func(pol *policy.Policy) {
			pol.Readers = append(pol.Readers, r2.member())
		})}, "add reader2", tm.admin)
		rep := a.sync(c)
		if a.tip() != x || !reflect.DeepEqual(rep.Overrides, []Override{{Parent: p, Adopted: x, Dropped: []string{y}}}) {
			t.Fatalf("%s", rep)
		}
		if a.policy().NameOf(r2.fp()) != "reader2" {
			t.Fatal("policy of the adopted commit not in effect")
		}
		a.verify()
	})

	t.Run("override chain arriving at once", func(t *testing.T) {
		tm, c, p := forkSetup(t)
		a, m := tm.a, tm.m
		y := a.step(files("f", "y"), "y", m[0], m[1])
		x1 := c.step(files("f", "x1"), "x1", tm.admin)
		x2 := c.step(files("f", "x2"), "x2", m[0], m[1])
		x3 := c.propose(files("f", "x3"), "x3")
		c.approve(m[0], x3)
		rep := a.sync(c)
		if a.tip() != x2 {
			t.Fatalf("tip %s\n%s", short(a.tip()), rep)
		}
		if !reflect.DeepEqual(rep.Overrides, []Override{{Parent: p, Adopted: x1, Dropped: []string{y}}}) ||
			!reflect.DeepEqual(rep.Advanced, []string{x1, x2}) {
			t.Fatalf("%s", rep)
		}
		if _, ok := a.refs("refs/localgit/")[candidateRef(x3)]; !ok {
			t.Fatal("open candidate on the new tip not stored")
		}
		a.verify()
	})

	t.Run("approvals are judged by the policy at P, not at X", func(t *testing.T) {
		tm, c, p := forkSetup(t)
		a, m := tm.a, tm.m
		y := a.step(files("f", "y"), "y", m[0], m[1])
		// X makes m3 the only admin and is approved by m3 alone.
		x := c.proposePolicy(func(pol *policy.Policy) {
			pol.Admins = policy.Group{Threshold: 1, Members: []policy.Member{m[2].member()}}
		}, "m3 takes over")
		c.approve(m[2], x)
		if c.tip() != p {
			t.Fatal("c accepted x")
		}
		rep := a.sync(c)
		if a.tip() != y || len(rep.Overrides) != 0 || len(rep.Forks) != 0 {
			t.Fatalf("%s", rep)
		}
	})

	t.Run("two admin siblings", func(t *testing.T) {
		tm, c, p := forkSetup(t)
		a, m := tm.a, tm.m
		d := newJoinNode(t, a.repo.Genesis(), tm.reader)
		d.sync(a)
		a.step(files("f", "y"), "y", m[0], m[1])
		x1 := c.step(files("f", "x1"), "x1", tm.admin)
		x2 := d.step(files("f", "x2"), "x2", tm.admin)
		rep := a.reconcile(a.fetch(c, 0), a.fetch(d, 1))
		a.dropStaging()
		low, high := min(x1, x2), max(x1, x2)
		if a.tip() != low || len(rep.Overrides) != 1 || rep.Overrides[0].Adopted != low {
			t.Fatalf("%s", rep)
		}
		if len(rep.Equivocations) != 1 || !reflect.DeepEqual(rep.Equivocations[0].Signers, []string{"admin"}) {
			t.Fatalf("equivocations %+v", rep.Equivocations)
		}
		if !reflect.DeepEqual(rep.Forks, []Fork{{Parent: p, Kept: low, Rejected: high, Signers: []string{"admin"}}}) {
			t.Fatalf("forks %+v", rep.Forks)
		}
	})
}
