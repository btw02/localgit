package chain

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/btw02/localgit/internal/policy"
)

// Every case gives node b a staging namespace prepared by an attacker node.
// None may move b's tip or put anything into b's refs/localgit/, and the
// reconcile must still succeed and report what it ignored.
func TestAdversarialStaging(t *testing.T) {
	tm := newTeam(t)
	a := tm.a
	a.step(map[string]string{"f": "1\n"}, "one", tm.m[0], tm.m[1])
	tip := a.tip()
	g := a.repo.Genesis()
	b := newJoinNode(t, g, tm.m[2])
	b.sync(a)
	baseline := b.refs("refs/localgit/")
	stranger := newPerson(t, "stranger")
	admin := tm.admin

	type attack struct {
		name string
		// prepare changes the attacker's refs and returns a substring the
		// report must contain ("" if the input is silently not followed).
		prepare func(m *node) string
	}
	childOfTip := func(m *node, tag string) string {
		return m.commit([]string{tip}, map[string]string{"evil": tag + "\n"}, tag)
	}
	stagedName := func(m *node, name string) string { return "refs/localgit/" + name }
	attacks := []attack{
		{"approval tag for another commit", func(m *node) string {
			x, y := childOfTip(m, "x"), childOfTip(m, "y")
			tag := m.writeObject("tag", approvalObject(t, admin, y, g, admin.fp()))
			m.setRef(approvalRef(x, admin.fp()), tag)
			m.setRef(mainRef, x) // so that x is fetched too
			return "approval is for"
		}},
		{"signed by K stored under L", func(m *node) string {
			x := childOfTip(m, "x")
			tag := m.writeObject("tag", approvalObject(t, tm.m[0], x, g, admin.fp()))
			m.setRef(approvalRef(x, admin.fp()), tag)
			return "signed by key"
		}},
		{"approval for another repository", func(m *node) string {
			x := childOfTip(m, "x")
			tag := m.writeObject("tag", approvalObject(t, admin, x, strings.Repeat("ab", 20), admin.fp()))
			m.setRef(approvalRef(x, admin.fp()), tag)
			return "another repository"
		}},
		{"payload tampered after signing", func(m *node) string {
			x := childOfTip(m, "x")
			obj := strings.Replace(string(approvalObject(t, admin, x, g, admin.fp())), "Mallory", "Mallorz", 1)
			m.setRef(approvalRef(x, admin.fp()), m.writeObject("tag", []byte(obj)))
			return "verify signature"
		}},
		{"approval ref to a commit", func(m *node) string {
			x := childOfTip(m, "x")
			m.setRef(approvalRef(x, admin.fp()), x)
			return "not a tag"
		}},
		{"approval ref to a blob", func(m *node) string {
			x := childOfTip(m, "x")
			m.setRef(approvalRef(x, admin.fp()), m.writeObject("blob", approvalObject(t, admin, x, g, admin.fp())))
			m.setRef(mainRef, x)
			return "not a tag"
		}},
		{"approval ref to a tree", func(m *node) string {
			x := childOfTip(m, "x")
			m.setRef(approvalRef(x, admin.fp()), m.git("rev-parse", x+"^{tree}"))
			m.setRef(mainRef, x)
			return "not a tag"
		}},
		{"nested tag", func(m *node) string {
			x := childOfTip(m, "x")
			inner := m.writeObject("tag", approvalObject(t, admin, x, g, admin.fp()))
			outer := strings.Replace(string(approvalObject(t, admin, inner, g, admin.fp())), "type commit", "type tag", 1)
			m.setRef(approvalRef(x, admin.fp()), m.writeObject("tag", []byte(outer)))
			return "approval"
		}},
		{"garbage tag object", func(m *node) string {
			x := childOfTip(m, "x")
			obj := "object " + x + "\ntype commit\ntag t\ntagger T <t@example.com> 1 +0000\n\nhello\n"
			m.setRef(approvalRef(x, admin.fp()), m.writeObject("tag", []byte(obj)))
			return "no SSH signature"
		}},
		{"oversized tag object", func(m *node) string {
			x := childOfTip(m, "x")
			big := append(approvalObject(t, admin, x, g, admin.fp()), strings.Repeat("A", maxTagSize)...)
			m.setRef(approvalRef(x, admin.fp()), m.writeObject("tag", big))
			return "too large"
		}},
		{"approval by a stranger", func(m *node) string {
			m.forgeApproval(stranger, childOfTip(m, "x"))
			return "not in the policy"
		}},
		{"stranger approves a chain commit", func(m *node) string {
			m.forgeApproval(stranger, tip)
			return "not in the policy"
		}},
		{"approval of genesis", func(m *node) string {
			m.forgeApproval(admin, g)
			return "genesis"
		}},
		{"candidate whose first parent is not on the chain", func(m *node) string {
			w := childOfTip(m, "w")
			x := m.commit([]string{w}, map[string]string{"evil": "x\n"}, "x")
			m.setRef(candidateRef(x), x)
			m.forgeApproval(admin, x)
			return "not on the chain"
		}},
		{"candidate whose second parent is the tip", func(m *node) string {
			w := childOfTip(m, "w")
			x := m.commit([]string{w, tip}, map[string]string{"evil": "x\n"}, "x")
			m.setRef(candidateRef(x), x)
			m.forgeApproval(admin, x)
			return "not on the chain"
		}},
		{"candidate not descending from genesis", func(m *node) string {
			root := m.commit(nil, map[string]string{policy.Path: m.policyBytes(func(*policy.Policy) {})}, "root")
			x := m.commit([]string{root}, map[string]string{"evil": "x\n"}, "x")
			for _, c := range []string{root, x} {
				m.setRef(candidateRef(c), c)
				m.forgeApproval(admin, c)
			}
			return "has no parent"
		}},
		{"candidate ref pointing elsewhere", func(m *node) string {
			x, y := childOfTip(m, "x"), childOfTip(m, "y")
			m.setRef(candidateRef(x), y)
			return "points at"
		}},
		{"candidate with an oversized policy", func(m *node) string {
			x := m.commit([]string{tip}, map[string]string{policy.Path: strings.Repeat(" ", maxPolicySize+1)}, "x")
			m.setRef(candidateRef(x), x)
			m.forgeApproval(admin, x)
			return "too large"
		}},
		{"garbage ref names", func(m *node) string {
			x := childOfTip(m, "x")
			tag := m.writeObject("tag", approvalObject(t, admin, x, g, admin.fp()))
			for _, name := range []string{
				"approvals/" + strings.ToUpper(x) + "/" + admin.fp(),
				"approvals/" + x + "/" + strings.ToUpper(admin.fp()),
				"approvals/" + x + "/" + admin.fp() + "/extra",
				"approvals/" + x + "/" + admin.fp()[:63],
				"approvals/" + strings.Repeat("e", 40),
				"approvals/-" + x[1:] + "/" + admin.fp(),
				"candidates/" + x[:39],
				"candidates/-rf",
				"candidates/" + x + "/x",
				"candidates/--upload-pack=touch",
				"main2",
				"x/" + x,
			} {
				m.setRef(stagedName(m, name), tag)
			}
			return "not a valid localgit ref name"
		}},
		{"tip ahead with no approvals", func(m *node) string {
			x := childOfTip(m, "direct")
			m.setRef(mainRef, x)
			return ""
		}},
		{"direct commit approved by its author only", func(m *node) string {
			x := childOfTip(m, "direct")
			m.setRef(mainRef, x)
			m.forgeApproval(stranger, x)
			return "not in the policy"
		}},
	}
	for _, at := range attacks {
		t.Run(at.name, func(t *testing.T) {
			m := newJoinNode(t, g, stranger)
			m.sync(a)
			want := at.prepare(m)
			rep, err := b.repo.Reconcile(b.in(t).fetch(m, 0))
			b.in(t).dropStaging()
			if err != nil {
				t.Fatalf("reconcile failed: %v", err)
			}
			if b.in(t).tip() != tip || rep.NewTip != tip {
				t.Fatalf("tip moved to %s", short(rep.NewTip))
			}
			if got := b.in(t).refs("refs/localgit/"); !reflect.DeepEqual(got, baseline) {
				t.Fatalf("refs changed:\n got %v\nwant %v", got, baseline)
			}
			if want != "" && !reasonsContain(rep, want) {
				t.Fatalf("report lacks %q:\n%s", want, rep)
			}
			if want != "" && rep.Ignored == 0 {
				t.Fatal("nothing counted as ignored")
			}
		})
	}

	// A staging ref whose object does not exist at all (a fetch would never
	// leave one, but reconcile must not depend on that).
	t.Run("dangling staging ref", func(t *testing.T) {
		b := b.in(t)
		x := strings.Repeat("1", 40)
		path := filepath.Join(b.dir, ".git", "refs", "lg-staging", "7", "approvals", x)
		if err := os.MkdirAll(path, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(path, admin.fp()), []byte(strings.Repeat("2", 40)+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		os.WriteFile(filepath.Join(b.dir, ".git", "refs", "lg-staging", "7", "main"), []byte(x+"\n"), 0o644)
		rep, err := b.repo.Reconcile("refs/lg-staging/7")
		os.RemoveAll(filepath.Join(b.dir, ".git", "refs", "lg-staging", "7"))
		if err != nil {
			t.Fatal(err)
		}
		if rep.NewTip != tip || !reasonsContain(rep, "not in the repository") {
			t.Fatalf("report:\n%s", rep)
		}
		if got := b.refs("refs/localgit/"); !reflect.DeepEqual(got, baseline) {
			t.Fatal("refs changed")
		}
	})

	// Junk that somehow got into refs/localgit/ itself is removed.
	t.Run("junk in local refs", func(t *testing.T) {
		b := b.in(t)
		x := b.commit([]string{tip}, map[string]string{"j": "j\n"}, "junk")
		b.setRef("refs/localgit/candidates/-rf", x)
		b.setRef(candidateRef(x), tip)
		bad := b.writeObject("tag", approvalObject(t, admin, x, strings.Repeat("cd", 20), admin.fp()))
		b.setRef(approvalRef(x, admin.fp()), bad)
		rep := b.reconcile()
		if got := b.refs("refs/localgit/"); !reflect.DeepEqual(got, baseline) {
			t.Fatalf("junk kept:\n%v\n%s", got, rep)
		}
		if rep.Ignored != 3 {
			t.Fatalf("report:\n%s", rep)
		}
	})

	// Report text is safe to print: a hostile commit subject is cleaned.
	t.Run("hostile subject", func(t *testing.T) {
		x := a.commit([]string{tip}, map[string]string{"s": "s\n"}, "evil \x1b]0;pwned\x07 subject")
		cand, err := a.repo.Propose(x, "evil \x1b[2J\x1b]0;pwned\x07 subject\u202e")
		if err != nil {
			t.Fatal(err)
		}
		cands, err := a.repo.Candidates()
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range cands {
			if c.Commit == cand && strings.ContainsAny(c.Subject, "\x1b\x07\u202e") {
				t.Fatalf("subject not cleaned: %q", c.Subject)
			}
		}
	})
}
