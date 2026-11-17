package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// cli drives the built binary in an isolated environment (own HOME, own git
// config, no ssh agent).
type cli struct {
	t   *testing.T
	bin string
	env []string
}

func newCLI(t *testing.T) *cli {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "localgit")
	build := exec.Command("go", "build", "-o", bin, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	home := t.TempDir()
	gitconfig := filepath.Join(home, "gitconfig")
	if err := os.WriteFile(gitconfig, []byte("[init]\n\tdefaultBranch = main\n[user]\n\tname = Test\n\temail = test@example.com\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var env []string
	for _, kv := range os.Environ() {
		if k, _, _ := strings.Cut(kv, "="); !strings.HasPrefix(k, "GIT_") && k != "SSH_AUTH_SOCK" && k != "HOME" && k != "XDG_CONFIG_HOME" {
			env = append(env, kv)
		}
	}
	env = append(env, "HOME="+home, "XDG_CONFIG_HOME="+filepath.Join(home, ".config"),
		"GIT_CONFIG_GLOBAL="+gitconfig, "GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0", "SSH_AUTH_SOCK=")
	return &cli{t: t, bin: bin, env: env}
}

func (c *cli) cmd(dir, name string, args ...string) *exec.Cmd {
	cmd := exec.Command(name, args...)
	cmd.Dir = dir
	cmd.Env = c.env
	return cmd
}

// run runs localgit and returns stdout and stderr; the exit code must be want.
func (c *cli) run(dir string, want int, args ...string) (stdout, stderr string) {
	c.t.Helper()
	cmd := c.cmd(dir, c.bin, args...)
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err := cmd.Run()
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	} else if err != nil {
		c.t.Fatal(err)
	}
	if code != want {
		c.t.Fatalf("localgit %s: exit %d, want %d\nstdout:\n%s\nstderr:\n%s", strings.Join(args, " "), code, want, out.String(), errb.String())
	}
	return out.String(), errb.String()
}

func (c *cli) git(dir string, args ...string) string {
	c.t.Helper()
	out, err := c.cmd(dir, "git", args...).CombinedOutput()
	if err != nil {
		c.t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

func (c *cli) key(name string) string {
	c.t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		c.t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		c.t.Fatal(err)
	}
	path := filepath.Join(c.t.TempDir(), name)
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		c.t.Fatal(err)
	}
	return path
}

// pubLine returns the public key line that `localgit key` prints.
func (c *cli) pubLine(dir, keyPath string) string {
	c.t.Helper()
	out, _ := c.run(dir, 0, "key", "--key", keyPath)
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "ssh-ed25519 ") {
			return l
		}
	}
	c.t.Fatalf("no public key line in:\n%s", out)
	return ""
}

func mustContain(t *testing.T, what, text string, subs ...string) {
	t.Helper()
	for _, s := range subs {
		if !strings.Contains(text, s) {
			t.Fatalf("%s lacks %q:\n%s", what, s, text)
		}
	}
}

func write(t *testing.T, dir, file, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, file), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestCLI(t *testing.T) {
	c := newCLI(t)
	work := t.TempDir()
	keyA, keyB, keyE := c.key("alice"), c.key("bob"), c.key("eve")

	// key works anywhere and fails with one line when the key is missing.
	out, _ := c.run(work, 0, "key", "--key", keyA)
	mustContain(t, "key output", out, "fingerprint: ", "ssh-ed25519 ")
	_, errText := c.run(work, 1, "key", "--key", filepath.Join(work, "missing"))
	if !strings.HasPrefix(errText, "localgit: ") || strings.Count(strings.TrimSpace(errText), "\n") != 0 {
		t.Fatalf("error is not one line: %q", errText)
	}
	_, errText = c.run(work, 1, "frobnicate")
	mustContain(t, "unknown command error", errText, "unknown command")
	out, _ = c.run(work, 0, "help")
	mustContain(t, "help", out, "clone", "serve", "approve")
	pubA, pubB, pubD := c.pubLine(work, keyA), c.pubLine(work, keyB), c.pubLine(work, c.key("dave"))

	// init
	alice := filepath.Join(work, "alice")
	if err := os.Mkdir(alice, 0o755); err != nil {
		t.Fatal(err)
	}
	c.git(alice, "init", "-q")
	write(t, alice, "README", "hello\n")
	c.git(alice, "add", "README")
	c.git(alice, "commit", "-q", "-m", "initial")
	out, _ = c.run(alice, 0, "init", "--name", "alice", "--key", keyA)
	m := regexp.MustCompile(`repository id: ([0-9a-f]{40})`).FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("no repository id in:\n%s", out)
	}
	genesis := m[1]
	c.run(alice, 1, "init", "--name", "alice", "--key", keyA)

	// policy edits: thresholds follow the group size; invalid edits are refused.
	out, _ = c.run(alice, 0, "policy", "add", "--group", "maintainers", "--name", "bob", "--key", pubB)
	mustContain(t, "policy add", out, "threshold set to 1", "Nothing is committed")
	out, _ = c.run(alice, 0, "policy", "add", "--group", "maintainers", "--name", "carol", "--key", pubA)
	mustContain(t, "policy add", out, "threshold set to 2")
	out, _ = c.run(alice, 0, "policy", "remove", "--group", "maintainers", "--name", "carol")
	mustContain(t, "policy remove", out, "threshold set to 1")
	c.run(alice, 1, "policy", "add", "--group", "readers", "--name", "dave", "--key", pubD, "--threshold", "1")
	c.run(alice, 0, "policy", "add", "--group", "readers", "--name", "dave", "--key", pubD)
	c.run(alice, 1, "policy", "remove", "--group", "admins", "--name", "alice")
	c.run(alice, 1, "policy", "add", "--group", "readers", "--name", "x", "--key", "not a key")
	c.run(alice, 1, "policy", "remove", "--group", "readers", "--name", "nobody")
	c.run(alice, 1, "policy", "add", "--group", "maintainers", "--name", "bob2", "--key", pubB)
	out, _ = c.run(alice, 0, "policy", "check")
	mustContain(t, "policy check", out, "is valid", "+ maintainers: bob", "+ readers: dave")
	out, _ = c.run(alice, 0, "policy", "show")
	mustContain(t, "policy show", out, "admins: 1 of 1", "alice", "differs")

	// propose, list, diff, approve, status, verify
	c.git(alice, "switch", "-q", "-c", "team")
	c.git(alice, "add", ".localgit/policy.json")
	c.git(alice, "commit", "-q", "-m", "add bob")
	c.run(alice, 1, "propose", "no-such-rev")
	out, _ = c.run(alice, 0, "propose")
	m = regexp.MustCompile(`proposed ([0-9a-f]{40})`).FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("no candidate id in:\n%s", out)
	}
	cand := m[1]
	mustContain(t, "propose", out, "add bob", "needs 1 more admin approval")
	out, _ = c.run(alice, 0, "list")
	mustContain(t, "list", out, cand[:12], "add bob", "nobody yet")
	out, _ = c.run(alice, 0, "diff", cand[:8])
	mustContain(t, "diff", out, "+++ b/.localgit/policy.json", "bob")
	c.run(alice, 1, "diff", "0000")
	c.run(alice, 1, "approve", cand[:8], "--key", keyB)
	out, _ = c.run(alice, 0, "approve", cand[:8], "--key", keyA)
	mustContain(t, "approve", out, "approved "+cand[:12], "main: ")
	out, _ = c.run(alice, 0, "list")
	mustContain(t, "list after approval", out, "no open candidates")
	c.git(alice, "switch", "-q", "main")
	out, _ = c.run(alice, 0, "status", "--key", keyA)
	mustContain(t, "status", out, "repository id: "+genesis, "tip: "+cand[:12], "up to date", "open candidates: 0", "alice, admin")
	out, _ = c.run(alice, 0, "verify")
	mustContain(t, "verify", out, "ok:")
	out, _ = c.run(alice, 0, "invite", "--key", keyA, "--peer", "10.0.0.1:7420")
	mustContain(t, "invite", out, "localgit clone "+genesis+" DIR --peer-key '"+pubA+"'", "--peer 10.0.0.1:7420", "must be in the policy")

	// serve on a random port; wait for the listening line.
	serve := c.cmd(alice, c.bin, "serve", "--listen", "127.0.0.1:0", "--no-mdns", "--key", keyA)
	pipe, err := serve.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var serveErr bytes.Buffer
	serve.Stderr = &serveErr
	if err := serve.Start(); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var served strings.Builder
	addrCh := make(chan string, 1)
	go func() {
		re := regexp.MustCompile(`listening on (127\.0\.0\.1:\d+),`)
		sc := bufio.NewScanner(pipe)
		for sc.Scan() {
			mu.Lock()
			served.WriteString(sc.Text() + "\n")
			mu.Unlock()
			if m := re.FindStringSubmatch(sc.Text()); m != nil {
				select {
				case addrCh <- m[1]:
				default:
				}
			}
		}
	}()
	exited := make(chan error, 1)
	go func() { exited <- serve.Wait() }()
	var addr string
	select {
	case addr = <-addrCh:
	case err := <-exited:
		t.Fatalf("serve exited early: %v\n%s", err, serveErr.String())
	case <-time.After(30 * time.Second):
		serve.Process.Kill()
		t.Fatal("serve did not report its address")
	}
	defer serve.Process.Kill()

	// clone as bob; failures leave the directory and say how to go on.
	bob := filepath.Join(work, "bob")
	out, _ = c.run(work, 0, "clone", genesis, bob, "--peer-key", pubA, "--peer", addr, "--key", keyB)
	mustContain(t, "clone", out, "fetched from "+addr, "chain verified")
	if data, err := os.ReadFile(filepath.Join(bob, ".localgit", "policy.json")); err != nil || !strings.Contains(string(data), "bob") {
		t.Fatalf("bob's work tree has no policy: %v", err)
	}
	out, _ = c.run(bob, 0, "status", "--key", keyB)
	mustContain(t, "bob status", out, "tip: "+cand[:12], "bob, maintainer")
	c.run(bob, 0, "verify")

	bad := filepath.Join(work, "bad")
	out, errText = c.run(work, 1, "clone", genesis, bad, "--peer-key", pubB, "--peer", addr, "--key", keyB)
	mustContain(t, "clone with the wrong host key", out+errText, "failed", "no data yet", "localgit sync --peer-key")
	if _, err := os.Stat(bad); err != nil {
		t.Fatalf("failed clone removed its directory: %v", err)
	}
	eve := filepath.Join(work, "eve")
	out, errText = c.run(work, 1, "clone", genesis, eve, "--peer-key", pubA, "--peer", addr, "--key", keyE)
	mustContain(t, "stranger clone", out+errText, "failed", "no peer provided the repository")
	c.run(work, 1, "clone", genesis, eve, "--peer-key", pubA, "--peer", addr, "--key", keyE)
	c.run(work, 1, "clone", genesis, filepath.Join(work, "nokey"), "--peer", addr, "--key", keyB)

	// alice advances; bob syncs once and follows.
	c.git(alice, "switch", "-q", "-c", "feat")
	write(t, alice, "feat.txt", "feature\n")
	c.git(alice, "add", "feat.txt")
	c.git(alice, "commit", "-q", "-m", "add feat")
	out, _ = c.run(alice, 0, "propose", "-m", "the feature")
	m = regexp.MustCompile(`proposed ([0-9a-f]{40})`).FindStringSubmatch(out)
	feat := m[1]
	c.run(alice, 0, "approve", feat, "--key", keyA)
	c.run(bob, 1, "approve", feat[:10], "--key", keyB)
	out, _ = c.run(bob, 0, "sync", "--peer", addr, "--no-discover", "--key", keyB)
	mustContain(t, "bob sync", out, "fetched from "+addr, "main: "+cand[:12]+" -> "+feat[:12], "branch main: fast-forwarded")
	if got := c.git(bob, "rev-parse", "refs/localgit/main"); got != feat {
		t.Fatalf("bob's tip %s, want %s", got, feat)
	}
	if data, err := os.ReadFile(filepath.Join(bob, "feat.txt")); err != nil || string(data) != "feature\n" {
		t.Fatalf("bob's work tree lacks the change: %v", err)
	}
	out, _ = c.run(bob, 0, "sync", "--peer", addr, "--no-discover", "--key", keyB)
	mustContain(t, "idle sync", out, "main: unchanged")
	_, errText = c.run(bob, 1, "sync", "--peer", "127.0.0.1:1", "--no-discover", "--key", keyB)
	mustContain(t, "sync to a dead peer", errText, "no peer could be reached")

	// SIGINT stops serve cleanly.
	if err := serve.Process.Signal(syscall.SIGINT); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-exited:
		if err != nil {
			t.Fatalf("serve exit: %v\n%s", err, serveErr.String())
		}
	case <-time.After(20 * time.Second):
		t.Fatal("serve did not stop on SIGINT")
	}
	mu.Lock()
	log := served.String()
	mu.Unlock()
	mustContain(t, "serve output", log, "listening on "+addr)
}
