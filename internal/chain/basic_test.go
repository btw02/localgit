package chain

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/btw02/localgit/internal/policy"
)

func TestInitSoloAdmin(t *testing.T) {
	admin := newPerson(t, "admin")
	a := newInitNode(t, admin)
	g := a.repo.Genesis()
	if a.tip() != g || a.git("rev-parse", "HEAD") != g {
		t.Fatalf("tip %s, HEAD %s, genesis %s", a.tip(), a.git("rev-parse", "HEAD"), g)
	}
	if got := a.git("config", "--local", "localgit.key"); got != admin.id.KeyPath {
		t.Fatalf("localgit.key = %q", got)
	}
	// The genesis commit adds only the policy file, on top of the old HEAD.
	if files := a.git("diff-tree", "--no-commit-id", "--name-only", "-r", g); files != policy.Path {
		t.Fatalf("genesis changes %q", files)
	}
	p := a.policy()
	if p.Branch != "main" || len(p.Admins.Members) != 1 || p.Admins.Members[0].Name != "admin" || p.Admins.Threshold != 1 {
		t.Fatalf("policy %+v", p)
	}
	a.verify()

	again, err := Open(filepath.Join(a.dir, ".localgit"))
	if err != nil || again.Genesis() != g || again.Dir() != a.repo.Dir() {
		t.Fatalf("Open from a subdirectory: %v", err)
	}

	cand := a.propose(map[string]string{"feature.txt": "one\n"}, "feature one")
	if a.tip() != g {
		t.Fatal("proposing moved the tip")
	}
	rep := a.approve(admin, cand)
	if a.tip() != cand || rep.NewTip != cand || rep.OldTip != g || !reflect.DeepEqual(rep.Advanced, []string{cand}) {
		t.Fatalf("after approve: tip %s report %+v", short(a.tip()), rep)
	}
	if rep.Branch.State != BranchFastForwarded || a.git("rev-parse", "refs/heads/main") != cand {
		t.Fatalf("branch: %+v", rep.Branch)
	}
	if data, err := os.ReadFile(filepath.Join(a.dir, "feature.txt")); err != nil || string(data) != "one\n" {
		t.Fatalf("work tree not fast-forwarded: %q %v", data, err)
	}
	a.verify()
	if !strings.Contains(rep.String(), "fast-forwarded") {
		t.Fatalf("report text:\n%s", rep)
	}

	// Idempotence: nothing new, nothing changes.
	before := a.refs("refs/")
	rep = a.reconcile()
	if rep.OldTip != rep.NewTip || len(rep.Advanced) != 0 || rep.Stored != 0 || rep.Removed != 0 || rep.Ignored != 0 {
		t.Fatalf("second reconcile: %+v", rep)
	}
	if rep.Branch.State != BranchUpToDate {
		t.Fatalf("branch: %+v", rep.Branch)
	}
	if after := a.refs("refs/"); !reflect.DeepEqual(before, after) {
		t.Fatalf("refs changed:\n%v\n%v", before, after)
	}
}

func TestInitRefusals(t *testing.T) {
	admin := newPerson(t, "admin")

	t.Run("staged changes", func(t *testing.T) {
		dir := t.TempDir()
		mustGit(t, dir, "init", "-q", "-b", "main")
		os.WriteFile(filepath.Join(dir, "x"), []byte("x"), 0o644)
		mustGit(t, dir, "add", "x")
		if _, err := Init(dir, admin.id, "admin"); err == nil || !strings.Contains(err.Error(), "staged") {
			t.Fatalf("got %v", err)
		}
		if _, err := os.Stat(filepath.Join(dir, ".localgit")); !os.IsNotExist(err) {
			t.Fatal("policy written despite refusal")
		}
	})
	t.Run("policy exists", func(t *testing.T) {
		dir := t.TempDir()
		mustGit(t, dir, "init", "-q", "-b", "main")
		os.MkdirAll(filepath.Join(dir, ".localgit"), 0o755)
		os.WriteFile(filepath.Join(dir, policy.Path), []byte("{}"), 0o644)
		if _, err := Init(dir, admin.id, "admin"); err == nil || !strings.Contains(err.Error(), "already") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("already initialised", func(t *testing.T) {
		a := newInitNode(t, admin)
		if _, err := Init(a.dir, admin.id, "admin"); err == nil {
			t.Fatal("second init accepted")
		}
	})
	t.Run("detached HEAD", func(t *testing.T) {
		dir := t.TempDir()
		mustGit(t, dir, "init", "-q", "-b", "main")
		mustGit(t, dir, "commit", "-q", "--allow-empty", "-m", "c")
		mustGit(t, dir, "checkout", "-q", "--detach")
		if _, err := Init(dir, admin.id, "admin"); err == nil || !strings.Contains(err.Error(), "branch") {
			t.Fatalf("got %v", err)
		}
	})
	t.Run("bad admin name", func(t *testing.T) {
		dir := t.TempDir()
		mustGit(t, dir, "init", "-q", "-b", "main")
		if _, err := Init(dir, admin.id, " "); err == nil {
			t.Fatal("empty name accepted")
		}
	})
	t.Run("sha256", func(t *testing.T) {
		dir := t.TempDir()
		if _, err := runGit(dir, nil, nil, "init", "-q", "--object-format=sha256", "-b", "main"); err != nil {
			t.Skipf("git without sha256 support: %v", err)
		}
		_, err := Init(dir, admin.id, "admin")
		if err == nil || !strings.Contains(err.Error(), "sha1") {
			t.Fatalf("Init on sha256: %v", err)
		}
		if _, err := Join(dir, strings.Repeat("a", 40), admin.id); err == nil || !strings.Contains(err.Error(), "sha1") {
			t.Fatalf("Join on sha256: %v", err)
		}
	})
	t.Run("not a repo", func(t *testing.T) {
		if _, err := Open(t.TempDir()); err == nil {
			t.Fatal("Open outside a repository")
		}
		dir := t.TempDir()
		mustGit(t, dir, "init", "-q")
		if _, err := Open(dir); err == nil || !strings.Contains(err.Error(), "not a localgit") {
			t.Fatalf("Open on a plain repo: %v", err)
		}
	})
}

// Init commits with plain git commit, so a refusing hook stops it; the
// policy file is then removed again and init can be retried.
func TestInitRunsHooks(t *testing.T) {
	admin := newPerson(t, "admin")
	dir := t.TempDir()
	mustGit(t, dir, "init", "-q", "-b", "main")
	hook := filepath.Join(dir, ".git", "hooks", "pre-commit")
	os.MkdirAll(filepath.Dir(hook), 0o755)
	if err := os.WriteFile(hook, []byte("#!/bin/sh\necho no >&2\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Init(dir, admin.id, "admin"); err == nil {
		t.Fatal("init succeeded although the hook refused")
	}
	if _, err := os.Stat(filepath.Join(dir, policy.Path)); !os.IsNotExist(err) {
		t.Fatal("policy file left behind")
	}
	if staged := mustGit(t, dir, "diff", "--cached", "--name-only"); staged != "" {
		t.Fatalf("left staged: %q", staged)
	}
	os.Remove(hook)
	r, err := Init(dir, admin.id, "admin")
	if err != nil {
		t.Fatal(err)
	}
	// A repository without any commit: the genesis is a root commit.
	if mustGit(t, dir, "rev-list", "--count", r.Genesis()) != "1" {
		t.Fatal("genesis is not a root commit")
	}
	if err := r.Verify(); err != nil {
		t.Fatal(err)
	}
}

func TestJoin(t *testing.T) {
	admin := newPerson(t, "admin")
	a := newInitNode(t, admin)
	dir := t.TempDir()
	mustGit(t, dir, "init", "-q", "-b", "main")
	for _, bad := range []string{"", "abc", strings.Repeat("g", 40), "-" + strings.Repeat("a", 39)} {
		if _, err := Join(dir, bad, admin.id); err == nil {
			t.Fatalf("Join accepted genesis %q", bad)
		}
	}
	r, err := Join(dir, strings.ToUpper(a.repo.Genesis()), admin.id)
	if err != nil || r.Genesis() != a.repo.Genesis() {
		t.Fatalf("join: %v", err)
	}
	if tip, _ := r.Tip(); tip != "" {
		t.Fatal("tip before first reconcile")
	}
	if _, err := r.Reconcile(); err == nil || !strings.Contains(err.Error(), ErrNoGenesis.Error()) {
		t.Fatalf("reconcile without genesis: %v", err)
	}
	if _, err := Join(dir, a.repo.Genesis(), admin.id); err != nil {
		t.Fatalf("joining again with the same genesis: %v", err)
	}
	if _, err := Join(dir, strings.Repeat("b", 40), admin.id); err == nil {
		t.Fatal("joining another genesis accepted")
	}
	if _, err := r.Reconcile("refs/lg-staging/../x"); err == nil {
		t.Fatal("bad staging prefix accepted")
	}
	if _, err := r.Reconcile("refs/localgit"); err == nil {
		t.Fatal("refs/localgit accepted as staging")
	}
}
