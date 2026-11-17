package transport

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestMain(m *testing.M) {
	// Keep the developer's git config and hooks out of every git run,
	// including the ones started by Fetch and by the server.
	for k, v := range map[string]string{
		"GIT_CONFIG_GLOBAL":   "/dev/null",
		"GIT_CONFIG_NOSYSTEM": "1",
		"GIT_AUTHOR_NAME":     "Test",
		"GIT_AUTHOR_EMAIL":    "test@example.com",
		"GIT_COMMITTER_NAME":  "Test",
		"GIT_COMMITTER_EMAIL": "test@example.com",
	} {
		os.Setenv(k, v)
	}
	os.Exit(m.Run())
}

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	out, err := gitErr(dir, nil, args...)
	if err != nil {
		t.Fatalf("git %v: %v", args, err)
	}
	return out
}

func gitErr(dir string, env []string, args ...string) (string, error) {
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), env...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return stdout.String(), fmt.Errorf("%w: %s", err, stderr.String())
	}
	return strings.TrimSpace(stdout.String()), nil
}

type key struct {
	signer ssh.Signer
	path   string
}

func newKey(t *testing.T) key {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "id key") // space: exercises quoting
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	return key{signer, path}
}

type serverRepo struct {
	dir                     string
	main, candidate, secret string
	headOnly                string
}

// newServerRepo creates a repository with localgit refs plus a private branch,
// a tag and a HEAD commit that must never leave the machine.
func newServerRepo(t *testing.T) serverRepo {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "server repo")
	git(t, "", "init", "-q", "-b", "master", dir)
	commit := func(file, content string) string {
		os.WriteFile(filepath.Join(dir, file), []byte(content), 0o644)
		git(t, dir, "add", file)
		git(t, dir, "commit", "-q", "-m", file)
		return git(t, dir, "rev-parse", "HEAD")
	}
	r := serverRepo{dir: dir}
	r.main = commit("a", "shared\n")
	git(t, dir, "update-ref", "refs/localgit/main", r.main)
	r.candidate = commit("b", "proposal\n")
	git(t, dir, "update-ref", "refs/localgit/candidates/"+r.candidate, r.candidate)
	git(t, dir, "reset", "-q", "--hard", r.main)
	git(t, dir, "switch", "-q", "-c", "secret-work")
	r.secret = commit("secret", "top secret\n")
	git(t, dir, "tag", "-a", "-m", "v1", "v1", r.secret)
	git(t, dir, "switch", "-q", "master")
	r.headOnly = commit("headonly", "head only\n")
	return r
}

func startServer(t *testing.T, repo string, host ssh.Signer, allow func(ssh.PublicKey) bool) *Server {
	t.Helper()
	s, err := Listen("127.0.0.1:0", host, repo, allow)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- s.Serve(context.Background()) }()
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("Serve: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Errorf("Serve did not return after Close")
		}
	})
	return s
}

func allowOnly(keys ...ssh.PublicKey) func(ssh.PublicKey) bool {
	return func(k ssh.PublicKey) bool {
		for _, a := range keys {
			if bytes.Equal(a.Marshal(), k.Marshal()) {
				return true
			}
		}
		return false
	}
}

func newClientRepo(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "client repo")
	git(t, "", "init", "-q", dir)
	return dir
}

// sshEnv returns the environment Fetch would use, for driving ls-remote and
// push through the same ssh command.
func sshEnv(t *testing.T, k key, hostKeys ...ssh.PublicKey) []string {
	t.Helper()
	kh, err := writeKnownHosts(hostKeys)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(kh) })
	return []string{"GIT_SSH_COMMAND=" + sshCommand(k.path, kh), "GIT_SSH_VARIANT=ssh"}
}

func url(s *Server) string { return "ssh://localgit@" + s.Addr().String() + "/repo" }

func refs(t *testing.T, dir, prefix string) map[string]string {
	t.Helper()
	out := git(t, dir, "for-each-ref", "--format=%(refname) %(objectname)", prefix)
	m := map[string]string{}
	for _, l := range strings.Split(out, "\n") {
		if name, oid, ok := strings.Cut(l, " "); ok {
			m[name] = oid
		}
	}
	return m
}

func hasObject(dir, oid string) bool {
	_, err := gitErr(dir, nil, "cat-file", "-e", oid)
	return err == nil
}

func TestFetchHappyPath(t *testing.T) {
	r := newServerRepo(t)
	host, client := newKey(t), newKey(t)
	s := startServer(t, r.dir, host.signer, allowOnly(client.signer.PublicKey()))

	cli := newClientRepo(t)
	other := newKey(t).signer.PublicKey()
	err := Fetch(context.Background(), cli, s.Addr().String(), client.path,
		[]ssh.PublicKey{other, host.signer.PublicKey()}, "+refs/localgit/*:refs/lg-staging/0/*")
	if err != nil {
		t.Fatal(err)
	}
	got := refs(t, cli, "refs/")
	want := map[string]string{
		"refs/lg-staging/0/main":                      r.main,
		"refs/lg-staging/0/candidates/" + r.candidate: r.candidate,
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("refs = %v, want %v", got, want)
	}
	for _, oid := range []string{r.secret, r.headOnly} {
		if hasObject(cli, oid) {
			t.Errorf("client has hidden commit %s", oid)
		}
	}
}

func TestHiddenRefs(t *testing.T) {
	r := newServerRepo(t)
	// Repo-level config trying to widen what is served must lose to the
	// command line.
	git(t, r.dir, "config", "uploadpack.allowAnySHA1InWant", "true")
	git(t, r.dir, "config", "uploadpack.allowReachableSHA1InWant", "true")
	git(t, r.dir, "config", "--add", "uploadpack.hideRefs", "!refs/heads")
	git(t, r.dir, "config", "--add", "transfer.hideRefs", "!refs/tags")
	git(t, r.dir, "update-ref", "refs/localgitx/main", r.secret) // prefix look-alike

	host, client := newKey(t), newKey(t)
	s := startServer(t, r.dir, host.signer, allowOnly(client.signer.PublicKey()))
	env := sshEnv(t, client, host.signer.PublicKey())

	for _, v := range []string{"0", "1", "2"} {
		t.Run("protocol"+v, func(t *testing.T) {
			pv := "protocol.version=" + v
			out, err := gitErr("", env, "-c", pv, "ls-remote", url(s))
			if err != nil {
				t.Fatal(err)
			}
			for _, l := range strings.Split(out, "\n") {
				f := strings.Fields(l)
				if len(f) != 2 || !strings.HasPrefix(f[1], "refs/localgit/") {
					t.Errorf("ls-remote advertised %q", l)
				}
			}
			if !strings.Contains(out, "refs/localgit/main") {
				t.Errorf("ls-remote missing refs/localgit/main:\n%s", out)
			}

			cli := newClientRepo(t)
			for _, spec := range []string{"refs/heads/secret-work", "refs/tags/v1", "HEAD", r.secret, r.headOnly, "refs/localgitx/main"} {
				if _, err := gitErr(cli, env, "-c", pv, "fetch", url(s), spec+":refs/stolen"); err == nil {
					t.Errorf("fetching %s succeeded", spec)
				}
			}
			if _, err := gitErr(cli, env, "-c", pv, "fetch", url(s), "+refs/*:refs/all/*"); err != nil {
				t.Fatal(err)
			}
			for _, oid := range []string{r.secret, r.headOnly} {
				if hasObject(cli, oid) {
					t.Errorf("client has hidden commit %s", oid)
				}
			}
			if !hasObject(cli, r.candidate) {
				t.Errorf("full fetch missed the candidate")
			}
		})
	}
}

// TestRawWantRefused bypasses git's client-side checks: a hand-written client
// asks for a hidden commit by id, also asking for protocol v2.
func TestRawWantRefused(t *testing.T) {
	r := newServerRepo(t)
	git(t, r.dir, "config", "uploadpack.allowAnySHA1InWant", "true")
	host, client := newKey(t), newKey(t)
	s := startServer(t, r.dir, host.signer, allowOnly(client.signer.PublicKey()))

	for _, proto := range []string{"version=2", ""} {
		t.Run("GIT_PROTOCOL="+proto, func(t *testing.T) {
			sess := dialSession(t, s, client)
			if proto != "" {
				if err := sess.Setenv("GIT_PROTOCOL", proto); err == nil {
					t.Errorf("env request accepted")
				}
			}
			stdin, _ := sess.StdinPipe()
			stdout, _ := sess.StdoutPipe()
			if err := sess.Start("git-upload-pack '/repo'"); err != nil {
				t.Fatal(err)
			}
			br := bufio.NewReader(stdout)
			var adv []string
			for {
				l, ok := readPkt(t, br)
				if !ok {
					break
				}
				adv = append(adv, l)
			}
			if len(adv) == 0 || strings.HasPrefix(adv[0], "version 2") {
				t.Fatalf("unexpected advertisement %q", adv)
			}
			for _, l := range adv {
				if !strings.Contains(l, " refs/localgit/") {
					t.Errorf("advertised %q", l)
				}
			}
			// v0 want for a hidden commit, then the v2 form in case the
			// server were speaking v2.
			io.WriteString(stdin, pkt("want "+r.secret+" ofs-delta\n")+"0000"+pkt("done\n"))
			io.WriteString(stdin, pkt("command=fetch\n")+"0001"+pkt("want "+r.secret+"\n")+pkt("done\n")+"0000")
			stdin.Close()
			rest, _ := io.ReadAll(br)
			if bytes.Contains(rest, []byte("PACK")) {
				t.Fatalf("server sent a pack for a hidden commit")
			}
			if !bytes.Contains(rest, []byte("not our ref")) {
				t.Errorf("expected 'not our ref', got %q", rest)
			}
			sess.Wait()
		})
	}
}

func pkt(s string) string { return fmt.Sprintf("%04x%s", len(s)+4, s) }

func readPkt(t *testing.T, r *bufio.Reader) (string, bool) {
	t.Helper()
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		t.Fatalf("read pkt: %v", err)
	}
	var n int
	fmt.Sscanf(string(hdr[:]), "%04x", &n)
	if n == 0 {
		return "", false
	}
	buf := make([]byte, n-4)
	if _, err := io.ReadFull(r, buf); err != nil {
		t.Fatalf("read pkt: %v", err)
	}
	return string(buf), true
}

func dialSSH(s *Server, k key) (*ssh.Client, error) {
	return ssh.Dial("tcp", s.Addr().String(), &ssh.ClientConfig{
		User:            "localgit",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(k.signer)},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	})
}

func dialSession(t *testing.T, s *Server, k key) *ssh.Session {
	t.Helper()
	c, err := dialSSH(s, k)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	sess, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	return sess
}

func TestClientRejected(t *testing.T) {
	r := newServerRepo(t)
	host, client, stranger := newKey(t), newKey(t), newKey(t)
	s := startServer(t, r.dir, host.signer, allowOnly(client.signer.PublicKey()))

	cli := newClientRepo(t)
	err := Fetch(context.Background(), cli, s.Addr().String(), stranger.path,
		[]ssh.PublicKey{host.signer.PublicKey()}, "+refs/localgit/*:refs/lg-staging/0/*")
	if err == nil {
		t.Fatal("fetch with a rejected key succeeded")
	}
	t.Logf("expected error: %v", err)
	if len(refs(t, cli, "refs/")) != 0 {
		t.Fatal("refs fetched with a rejected key")
	}
	if _, err := dialSSH(s, stranger); err == nil {
		t.Fatal("ssh handshake with a rejected key succeeded")
	}
	if s.spawned.Load() != 0 {
		t.Fatal("upload-pack spawned for a rejected key")
	}
}

func TestWrongHostKeyRefused(t *testing.T) {
	r := newServerRepo(t)
	host, impostor, client := newKey(t), newKey(t), newKey(t)
	s := startServer(t, r.dir, impostor.signer, allowOnly(client.signer.PublicKey()))

	cli := newClientRepo(t)
	err := Fetch(context.Background(), cli, s.Addr().String(), client.path,
		[]ssh.PublicKey{host.signer.PublicKey()}, "+refs/localgit/*:refs/lg-staging/0/*")
	if err == nil {
		t.Fatal("fetch from a server with an unknown host key succeeded")
	}
	t.Logf("expected error: %v", err)
	if len(refs(t, cli, "refs/")) != 0 {
		t.Fatal("refs fetched from an impostor")
	}
}

func TestPushRefused(t *testing.T) {
	r := newServerRepo(t)
	host, client := newKey(t), newKey(t)
	s := startServer(t, r.dir, host.signer, allowOnly(client.signer.PublicKey()))
	before := refs(t, r.dir, "")

	cli := newClientRepo(t)
	os.WriteFile(filepath.Join(cli, "evil"), []byte("evil\n"), 0o644)
	git(t, cli, "add", "evil")
	git(t, cli, "commit", "-q", "-m", "evil")
	env := sshEnv(t, client, host.signer.PublicKey())
	for _, dst := range []string{"refs/heads/pushed", "refs/localgit/main"} {
		if _, err := gitErr(cli, env, "push", "-f", url(s), "HEAD:"+dst); err == nil {
			t.Errorf("push to %s succeeded", dst)
		}
	}
	if after := refs(t, r.dir, ""); fmt.Sprint(after) != fmt.Sprint(before) {
		t.Fatalf("server refs changed:\nbefore %v\nafter  %v", before, after)
	}
}

func TestOtherRequestsRefused(t *testing.T) {
	r := newServerRepo(t)
	host, client := newKey(t), newKey(t)
	s := startServer(t, r.dir, host.signer, allowOnly(client.signer.PublicKey()))

	for _, cmd := range []string{"id", "git-receive-pack '/repo'", "git upload-pack", "sh -c 'git-upload-pack /repo'", "git-upload-archive '/repo'"} {
		sess := dialSession(t, s, client)
		if err := sess.Start(cmd); err == nil {
			t.Errorf("exec %q accepted", cmd)
		}
	}
	sess := dialSession(t, s, client)
	if err := sess.Shell(); err == nil {
		t.Error("shell accepted")
	}
	sess = dialSession(t, s, client)
	if err := sess.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); err == nil {
		t.Error("pty-req accepted")
	}
	sess = dialSession(t, s, client)
	if err := sess.RequestSubsystem("sftp"); err == nil {
		t.Error("subsystem accepted")
	}

	c, err := dialSSH(s, client)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Dial("tcp", "127.0.0.1:22"); err == nil {
		t.Error("direct-tcpip accepted")
	}
	if ln, err := c.Listen("tcp", "127.0.0.1:0"); err == nil {
		ln.Close()
		t.Error("tcpip-forward accepted")
	}
	if ok, _, _ := c.SendRequest("keepalive@openssh.com", true, nil); ok {
		t.Error("global request accepted")
	}
	if n := s.spawned.Load(); n != 0 {
		t.Fatalf("%d processes spawned", n)
	}
}

func TestServerSurvivesBadClients(t *testing.T) {
	r := newServerRepo(t)
	host, client := newKey(t), newKey(t)
	s := startServer(t, r.dir, host.signer, allowOnly(client.signer.PublicKey()))
	addr := s.Addr().String()

	// Garbage instead of an SSH banner.
	c1, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	c1.Write(bytes.Repeat([]byte("garbage\x00\xff"), 1000))
	c1.Close()
	// A valid banner, then disconnect mid key exchange.
	c2, _ := net.Dial("tcp", addr)
	c2.Write([]byte("SSH-2.0-test\r\n\x00\x00\x01\x00"))
	c2.Close()
	// A client that stalls in the handshake and stays connected.
	stalled, _ := net.Dial("tcp", addr)
	defer stalled.Close()
	// A client that authenticates, starts upload-pack and vanishes.
	sess := dialSession(t, s, client)
	if err := sess.Start("git-upload-pack '/repo'"); err != nil {
		t.Fatal(err)
	}
	sess.Close()

	cli := newClientRepo(t)
	if err := Fetch(context.Background(), cli, addr, client.path,
		[]ssh.PublicKey{host.signer.PublicKey()}, "+refs/localgit/*:refs/lg-staging/0/*"); err != nil {
		t.Fatal(err)
	}
	if got := refs(t, cli, "refs/lg-staging/")["refs/lg-staging/0/main"]; got != r.main {
		t.Fatalf("main = %q, want %q", got, r.main)
	}
}

func TestCloseAndCancel(t *testing.T) {
	r := newServerRepo(t)
	host := newKey(t)

	// Close while idle, with a stalled half-open connection.
	s, err := Listen("127.0.0.1:0", host.signer, r.dir, func(ssh.PublicKey) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- s.Serve(context.Background()) }()
	stalled, err := net.Dial("tcp", s.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer stalled.Close()
	time.Sleep(100 * time.Millisecond)
	start := time.Now()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return after Close")
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Fatalf("Close took %v", d)
	}

	// Cancelling the context stops Serve too.
	s, err = Listen("127.0.0.1:0", host.signer, r.dir, func(ssh.PublicKey) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() { done <- s.Serve(ctx) }()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve did not return after cancel")
	}
}

func TestFetchContextCancel(t *testing.T) {
	// A listener that never speaks SSH: ssh would wait for the banner.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	client := newKey(t)
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	start := time.Now()
	err = Fetch(ctx, newClientRepo(t), ln.Addr().String(), client.path,
		[]ssh.PublicKey{client.signer.PublicKey()}, "+refs/localgit/*:refs/lg-staging/0/*")
	if err == nil {
		t.Fatal("fetch succeeded")
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("fetch took %v after cancel", d)
	}
}

func TestNoGoroutineLeak(t *testing.T) {
	r := newServerRepo(t)
	host, client := newKey(t), newKey(t)
	base := runtime.NumGoroutine()

	s, err := Listen("127.0.0.1:0", host.signer, r.dir, allowOnly(client.signer.PublicKey()))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- s.Serve(context.Background()) }()
	if err := Fetch(context.Background(), newClientRepo(t), s.Addr().String(), client.path,
		[]ssh.PublicKey{host.signer.PublicKey()}, "+refs/localgit/*:refs/lg-staging/0/*"); err != nil {
		t.Fatal(err)
	}
	stalled, _ := net.Dial("tcp", s.Addr().String())
	defer stalled.Close()
	c, err := dialSSH(s, client)
	if err != nil {
		t.Fatal(err)
	}
	sess, _ := c.NewSession()
	sess.Start("git-upload-pack '/repo'") // left running, then the server closes
	s.Close()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	c.Close()

	deadline := time.Now().Add(5 * time.Second)
	for runtime.NumGoroutine() > base {
		if time.Now().After(deadline) {
			buf := make([]byte, 1<<16)
			t.Fatalf("goroutines: %d > %d\n%s", runtime.NumGoroutine(), base, buf[:runtime.Stack(buf, true)])
		}
		time.Sleep(20 * time.Millisecond)
	}
}
