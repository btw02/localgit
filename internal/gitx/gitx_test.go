package gitx

import (
	"errors"
	"os"
	"strings"
	"testing"
)

func TestMain(m *testing.M) {
	home, err := os.MkdirTemp("", "gitx-home-")
	if err != nil {
		panic(err)
	}
	for k, v := range map[string]string{
		"HOME": home, "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1",
		"GIT_AUTHOR_NAME": "T", "GIT_AUTHOR_EMAIL": "t@example.com",
		"GIT_COMMITTER_NAME": "T", "GIT_COMMITTER_EMAIL": "t@example.com",
	} {
		os.Setenv(k, v)
	}
	code := m.Run()
	os.RemoveAll(home)
	os.Exit(code)
}

func newRepo(t *testing.T) (*Git, string) {
	t.Helper()
	g := New(t.TempDir())
	if _, err := g.Run("init", "-q", "-b", "main"); err != nil {
		t.Fatal(err)
	}
	if _, err := g.RunUser(nil, "commit", "-q", "--allow-empty", "-m", "first"); err != nil {
		t.Fatal(err)
	}
	head, err := g.Run("rev-parse", "HEAD")
	if err != nil {
		t.Fatal(err)
	}
	return g, head
}

func TestIsOID(t *testing.T) {
	good := strings.Repeat("a1", 20)
	for s, want := range map[string]bool{
		good:                          true,
		strings.ToUpper(good):         false,
		good[:39]:                     false,
		good + "0":                    false,
		"-" + good[1:]:                false,
		strings.Repeat("g", 40):       false,
		strings.Repeat("ab", 32)[:40]: true,
	} {
		if IsOID(s) != want {
			t.Errorf("IsOID(%q) = %v", s, !want)
		}
	}
	if !IsFingerprint(strings.Repeat("0f", 32)) || IsFingerprint(strings.Repeat("0F", 32)) {
		t.Error("IsFingerprint")
	}
}

func TestBatch(t *testing.T) {
	g, head := newRepo(t)
	blob, err := g.RunInput([]byte("hello\n"), "hash-object", "-w", "--stdin")
	if err != nil {
		t.Fatal(err)
	}
	b, err := g.NewBatch()
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	obj, err := b.Get(head, 1<<20)
	if err != nil || obj.Type != "commit" || !strings.HasPrefix(string(obj.Data), "tree ") {
		t.Fatalf("commit: %v %q", err, obj.Data)
	}
	if _, err := b.Get(blob, 3); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("want ErrTooLarge, got %v", err)
	}
	// The stream must stay in sync after a skipped object.
	obj, err = b.Get(blob, 100)
	if err != nil || obj.Type != "blob" || string(obj.Data) != "hello\n" {
		t.Fatalf("blob: %v %q", err, obj.Data)
	}
	if _, err := b.Get(strings.Repeat("1", 40), 100); !errors.Is(err, ErrMissing) {
		t.Fatalf("want ErrMissing, got %v", err)
	}
	for _, bad := range []string{"HEAD", "HEAD:x", "-h", head[:39], strings.ToUpper(head)} {
		if _, err := b.Get(bad, 100); err == nil {
			t.Fatalf("Get(%q) accepted", bad)
		}
	}
	// Rejected input never reaches git, so the batch still works.
	if _, err := b.Get(head, 1<<20); err != nil {
		t.Fatal(err)
	}
}

func TestUpdateRefsAtomic(t *testing.T) {
	g, head := newRepo(t)
	if err := g.UpdateRefs("t", []RefOp{{Ref: "refs/x/a", New: head, Old: ZeroOID}}); err != nil {
		t.Fatal(err)
	}
	// The second op fails its check, so the first must not be applied either.
	err := g.UpdateRefs("t", []RefOp{
		{Ref: "refs/x/b", New: head, Old: ZeroOID},
		{Ref: "refs/x/a", New: head, Old: ZeroOID},
	})
	if err == nil {
		t.Fatal("conflicting create succeeded")
	}
	if out, _ := g.Run("for-each-ref", "--format=%(refname)", "refs/x/"); out != "refs/x/a" {
		t.Fatalf("refs after failed transaction: %q", out)
	}
	if err := g.UpdateRefs("t", []RefOp{{Ref: "refs/x/a", Old: head, Verify: true}, {Ref: "refs/x/a", Old: head}}); err == nil {
		t.Fatal("verify and delete of the same ref in one transaction should fail")
	}
	if err := g.UpdateRefs("t", []RefOp{{Ref: "refs/x/a", Old: head}}); err != nil {
		t.Fatal(err)
	}
	if err := g.UpdateRefs("t", []RefOp{{Ref: "refs/x/a", Old: ZeroOID, Verify: true}}); err != nil {
		t.Fatalf("verify absent: %v", err)
	}
	if err := g.UpdateRefs("t", []RefOp{{Ref: "refs/x/a"}}); err == nil {
		t.Fatal("delete without old value accepted")
	}
}

func TestExitCode(t *testing.T) {
	g, head := newRepo(t)
	_, err := g.Run("merge-base", "--is-ancestor", head, head)
	if err != nil {
		t.Fatal(err)
	}
	_, err = g.Run("rev-parse", "--verify", "-q", "refs/nope")
	if ExitCode(err) != 1 {
		t.Fatalf("exit code %d (%v)", ExitCode(err), err)
	}
}

// A symbolic ref is updated itself, never the ref it points to.
func TestUpdateRefsNoDeref(t *testing.T) {
	g, head := newRepo(t)
	if _, err := g.Run("symbolic-ref", "refs/x/link", "refs/heads/main"); err != nil {
		t.Fatal(err)
	}
	other, err := g.RunUser(nil, "commit-tree", "-p", head, "-m", "o", head+"^{tree}")
	if err != nil {
		t.Fatal(err)
	}
	if err := g.UpdateRefs("t", []RefOp{{Ref: "refs/x/link", New: other, Old: head}}); err != nil {
		t.Fatal(err)
	}
	if main, _ := g.Run("rev-parse", "refs/heads/main"); main != head {
		t.Fatal("update went through the symbolic ref")
	}
	if link, _ := g.Run("rev-parse", "refs/x/link"); link != other {
		t.Fatalf("link at %s", link)
	}
}
