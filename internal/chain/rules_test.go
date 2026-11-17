package chain

import (
	"strings"
	"testing"

	"github.com/btw02/localgit/internal/policy"
)

func TestMaintainerQuorum(t *testing.T) {
	tm := newTeam(t)
	a, m := tm.a, tm.m
	p := a.tip()
	x := a.propose(map[string]string{"f": "1\n"}, "change f")

	a.approve(m[0], x)
	if a.tip() != p {
		t.Fatal("one of two maintainer approvals moved the tip")
	}
	cands, err := a.repo.Candidates()
	if err != nil || len(cands) != 1 {
		t.Fatalf("candidates: %v %+v", err, cands)
	}
	c := cands[0]
	if c.Commit != x || c.Class != policy.ClassNone || c.PolicyChanged || len(c.Approvers) != 1 || c.Approvers[0] != "m1" ||
		!strings.Contains(c.Missing, "1 more maintainer") || c.Subject != "merge: change f" {
		t.Fatalf("candidate %+v", c)
	}

	// Approving again with the same key changes nothing.
	a.approve(m[0], x)
	if a.tip() != p {
		t.Fatal("repeated approval moved the tip")
	}

	// Readers and strangers cannot approve through Approve, and a valid
	// signature from them stored by hand does not count either.
	stranger := newPerson(t, "stranger")
	for _, who := range []*person{tm.reader, stranger} {
		if _, err := a.repo.Approve(who.id, x); err == nil || !strings.Contains(err.Error(), "neither an admin nor a maintainer") {
			t.Fatalf("approve as %s: %v", who.name, err)
		}
		a.forgeApproval(who, x)
	}
	if rep := a.reconcile(); a.tip() != p || rep.NewTip != p {
		t.Fatal("reader/stranger approvals counted")
	}
	cands, _ = a.repo.Candidates()
	if got := strings.Join(cands[0].Approvers, ","); !strings.Contains(got, "reader") || !strings.Contains(got, "unknown key") {
		t.Fatalf("approvers %q", got)
	}

	// A second, different tag by the same maintainer arriving from a peer
	// (another tagger time) is still one key.
	b := newJoinNode(t, a.repo.Genesis(), m[1])
	b.sync(a)
	if b.tip() != p {
		t.Fatalf("b tip %s", short(b.tip()))
	}
	c2 := newJoinNode(t, a.repo.Genesis(), m[2])
	c2.sync(a)
	tag := c2.writeObject("tag", approvalObject(t, m[0], x, a.repo.Genesis(), m[0].fp()))
	c2.setRef(approvalRef(x, m[0].fp()), tag)
	if a.refs("refs/localgit/approvals/")[approvalRef(x, m[0].fp())] == tag {
		t.Fatal("test setup: tags should differ")
	}
	b.fetch(a, 0)
	b.fetch(c2, 1)
	rep := b.reconcile("refs/lg-staging/0", "refs/lg-staging/1")
	b.dropStaging()
	if b.tip() != p || rep.NewTip != p {
		t.Fatal("duplicate approvals by one key counted twice")
	}

	rep = a.approve(m[1], x)
	if a.tip() != x || !contains(rep.Advanced, x) {
		t.Fatalf("second maintainer approval did not advance: %s", rep)
	}
	a.verify()
	// The reader's and stranger's approvals of x stay with x but do not
	// matter; Verify only needs the maintainers'.
	if rep := b.sync(a); b.tip() != x {
		t.Fatalf("b did not follow: %s", rep)
	}
	b.verify()
	if _, ok := b.refs("refs/localgit/")[approvalRef(x, stranger.fp())]; ok {
		t.Fatal("stranger approval copied to b")
	}
}

func TestPolicyChangeNeedsAdmins(t *testing.T) {
	tm := newTeam(t)
	a, m := tm.a, tm.m
	newAdmin := newPerson(t, "newadmin")
	m4 := newPerson(t, "m4")
	p := a.tip()

	// X makes newAdmin an admin and m4 a maintainer.
	x := a.proposePolicy(func(pol *policy.Policy) {
		pol.Admins.Members = append(pol.Admins.Members, newAdmin.member())
		pol.Admins.Threshold = 2
		pol.Maintainers.Members = append(pol.Maintainers.Members, m4.member())
		pol.Maintainers.Threshold = 3
	}, "promote")
	a.approve(m[0], x)
	a.approve(m[1], x)
	a.approve(m[2], x)
	if a.tip() != p {
		t.Fatal("maintainers alone accepted a policy change")
	}
	// The keys X itself adds count for nothing on X: X is judged by the
	// policy at P, where they are not members.
	a.forgeApproval(newAdmin, x)
	a.forgeApproval(m4, x)
	a.reconcile()
	if a.tip() != p {
		t.Fatal("approval judged under the policy at X")
	}
	cands, _ := a.repo.Candidates()
	if len(cands) != 1 || !cands[0].PolicyChanged || !strings.Contains(cands[0].Missing, "admin") {
		t.Fatalf("candidates %+v", cands)
	}

	a.approve(tm.admin, x)
	if a.tip() != x {
		t.Fatal("admin approval did not accept the policy change")
	}
	// From the next step on the new policy applies: one admin is no longer
	// enough, and newAdmin counts.
	y := a.propose(map[string]string{"f": "y\n"}, "after promote")
	a.approve(tm.admin, y)
	if a.tip() != x {
		t.Fatal("one admin of the new 2-of-2 was enough")
	}
	a.approve(newAdmin, y)
	if a.tip() != y {
		t.Fatal("new admin did not count on the next step")
	}
	// Maintainers now need 3 of 4, including m4.
	z := a.propose(map[string]string{"f": "z\n"}, "maintainers")
	a.approve(m[0], z)
	a.approve(m[1], z)
	if a.tip() != y {
		t.Fatal("2 of 4 maintainers accepted")
	}
	a.approve(m4, z)
	if a.tip() != z {
		t.Fatal("3 of 4 maintainers did not accept")
	}
	a.verify()
}

// Candidates whose policy file is broken are never valid steps, whoever
// approves them. Propose refuses them; here they are built by hand.
func TestInvalidPolicyNeverValid(t *testing.T) {
	tm := newTeam(t)
	a := tm.a
	p := a.tip()
	cur := a.policyBytes(func(*policy.Policy) {})
	cases := map[string]map[string]string{
		"bad json": {policy.Path: cur[:len(cur)/2]},
		"1 of 2 threshold": {policy.Path: a.policyBytes(func(pol *policy.Policy) {
			pol.Maintainers.Members = pol.Maintainers.Members[:2]
			pol.Maintainers.Threshold = 1
		})},
		"no admins":           {policy.Path: a.policyBytes(func(pol *policy.Policy) { pol.Admins = policy.Group{Threshold: 0, Members: []policy.Member{}} })},
		"file deleted":        {policy.Path: deleted},
		"symlink":             {policy.Path: linkPref + strings.TrimSpace(cur)},
		"directory is a file": {policy.Path: deleted, ".localgit": cur},
		"unknown field":       {policy.Path: strings.Replace(cur, `"version": 1,`, `"version": 1, "extra": true,`, 1)},
	}
	for name, files := range cases {
		t.Run(name, func(t *testing.T) {
			a := a.in(t)
			src := a.commit([]string{p}, files, name)
			if _, err := a.repo.Propose(src, name); err == nil {
				t.Fatal("Propose accepted an invalid policy")
			}
			x := a.commit([]string{p, src}, files, name)
			a.setRef(candidateRef(x), x)
			a.forgeApproval(tm.admin, x)
			for _, mm := range tm.m {
				a.forgeApproval(mm, x)
			}
			if _, err := a.repo.Approve(tm.admin.id, x); err == nil {
				t.Fatal("Approve accepted a candidate with an invalid policy")
			}
			rep := a.reconcile()
			if a.tip() != p || rep.NewTip != p {
				t.Fatal("invalid policy accepted")
			}
			cands, _ := a.repo.Candidates()
			found := false
			for _, c := range cands {
				if c.Commit == x {
					found = true
					if !strings.Contains(c.Missing, "cannot be accepted") {
						t.Fatalf("missing: %q", c.Missing)
					}
				}
			}
			if !found {
				t.Fatal("candidate not listed")
			}
			// A peer never copies it.
			b := newJoinNode(t, a.repo.Genesis(), tm.m[0])
			rep = b.sync(a)
			if b.tip() != p {
				t.Fatal("peer accepted invalid policy")
			}
			if _, ok := b.refs("refs/localgit/")[candidateRef(x)]; ok {
				t.Fatal("peer stored a candidate with an invalid policy")
			}
			if !reasonsContain(rep, "invalid policy") {
				t.Fatalf("not reported:\n%s", rep)
			}
			// Clean up so the next case starts from the same refs.
			for name := range a.refs("refs/localgit/") {
				if strings.Contains(name, x) {
					a.git("update-ref", "-d", name)
				}
			}
		})
	}
}
