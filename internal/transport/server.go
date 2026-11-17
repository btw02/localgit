// Package transport serves a repository read-only over an embedded SSH server
// and fetches from peers with the system git and ssh clients.
package transport

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	handshakeTimeout = 15 * time.Second
	// idleTimeout bounds how long an authenticated connection may sit without
	// starting upload-pack.
	idleTimeout = 30 * time.Second
	maxConns    = 16
	// uploadPackTimeout is git upload-pack's own inactivity timeout, in seconds.
	uploadPackTimeout = "60"
)

// uploadPackArgs exposes only refs/localgit/*. hideRefs entries are matched in
// order and the last match wins, and command-line -c values come after every
// config file, so these entries override anything the repository or user
// config says. HEAD is not under refs/ and needs its own entry.
//
// The server always speaks protocol v0: git's v2 upload-pack serves any object
// it has by id, whatever the allow*SHA1InWant settings say, which would leak
// every hidden commit to a client that knows or guesses its id. Leaving
// GIT_PROTOCOL out of the child's environment keeps it on v0, where the
// allow*SHA1InWant=false settings are enforced.
var uploadPackArgs = []string{
	"-c", "uploadpack.hideRefs=refs",
	"-c", "uploadpack.hideRefs=HEAD",
	"-c", "uploadpack.hideRefs=!refs/localgit",
	"-c", "uploadpack.allowTipSHA1InWant=false",
	"-c", "uploadpack.allowReachableSHA1InWant=false",
	"-c", "uploadpack.allowAnySHA1InWant=false",
	"-c", "uploadpack.allowRefInWant=false",
	"upload-pack", "--strict", "--timeout=" + uploadPackTimeout,
}

// serverEnvKeys are the only variables passed to the upload-pack child. They
// locate git and the user's own config files; nothing from the client and no
// GIT_DIR, GIT_NAMESPACE, GIT_CONFIG_PARAMETERS or GIT_PROTOCOL gets through.
var serverEnvKeys = []string{
	"PATH", "HOME", "XDG_CONFIG_HOME", "TMPDIR",
	"GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM", "GIT_CONFIG_NOSYSTEM",
}

// Server is an SSH server that only runs git upload-pack on one repository.
type Server struct {
	ln      net.Listener
	cfg     *ssh.ServerConfig
	gitDir  string
	env     []string
	sem     chan struct{}
	spawned atomic.Int64 // upload-pack processes started; read by tests

	mu     sync.Mutex
	closed bool
	conns  map[net.Conn]struct{}
	wg     sync.WaitGroup
}

// Listen opens a TCP listener on addr. allow is called on every connection
// with the client's public key and decides whether it may fetch.
func Listen(addr string, hostKey ssh.Signer, repoDir string, allow func(ssh.PublicKey) bool) (*Server, error) {
	if hostKey == nil || allow == nil {
		return nil, errors.New("transport: host key and allow func are required")
	}
	gitDir, err := resolveGitDir(repoDir)
	if err != nil {
		return nil, err
	}
	cfg := &ssh.ServerConfig{
		ServerVersion: "SSH-2.0-localgit",
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if allow(key) {
				return &ssh.Permissions{}, nil
			}
			return nil, errors.New("key not allowed")
		},
	}
	cfg.AddHostKey(hostKey)

	var env []string
	for _, k := range serverEnvKeys {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("transport: listen on %s: %w", addr, err)
	}
	return &Server{
		ln:     ln,
		cfg:    cfg,
		gitDir: gitDir,
		env:    env,
		sem:    make(chan struct{}, maxConns),
		conns:  make(map[net.Conn]struct{}),
	}, nil
}

// resolveGitDir returns the absolute git directory of repoDir (a work tree or
// a bare repository), so upload-pack can run with --strict.
func resolveGitDir(repoDir string) (string, error) {
	abs, err := filepath.Abs(repoDir)
	if err != nil {
		return "", fmt.Errorf("transport: repo dir %q: %w", repoDir, err)
	}
	cmd := exec.Command("git", "rev-parse", "--absolute-git-dir")
	cmd.Dir = abs
	cmd.Env = scrubGitEnv(os.Environ())
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("transport: %s is not a git repository: %w", abs, err)
	}
	return strings.TrimSpace(string(out)), nil
}

// Addr returns the listening address.
func (s *Server) Addr() net.Addr { return s.ln.Addr() }

// Serve accepts connections until ctx is cancelled or Close is called, then
// returns nil once every connection has finished.
func (s *Server) Serve(ctx context.Context) error {
	stop := context.AfterFunc(ctx, func() { s.Close() })
	defer stop()
	for {
		nc, err := s.ln.Accept()
		if err != nil {
			if s.isClosed() {
				s.wg.Wait()
				return nil
			}
			// Typically EMFILE; back off instead of spinning.
			time.Sleep(50 * time.Millisecond)
			continue
		}
		select {
		case s.sem <- struct{}{}:
		default:
			nc.Close()
			continue
		}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			nc.Close()
			<-s.sem
			continue
		}
		s.conns[nc] = struct{}{}
		s.wg.Add(1)
		s.mu.Unlock()
		go func() {
			defer s.wg.Done()
			defer func() { <-s.sem }()
			defer s.forget(nc)
			s.handleConn(nc)
		}()
	}
}

// Close stops the listener, drops every connection (killing their git
// processes) and waits for the handlers to finish.
func (s *Server) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	err := s.ln.Close()
	for c := range s.conns {
		c.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
	if errors.Is(err, net.ErrClosed) {
		err = nil
	}
	return err
}

func (s *Server) isClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

func (s *Server) forget(nc net.Conn) {
	s.mu.Lock()
	delete(s.conns, nc)
	s.mu.Unlock()
	nc.Close()
}

func (s *Server) handleConn(nc net.Conn) {
	nc.SetDeadline(time.Now().Add(handshakeTimeout))
	sconn, chans, reqs, err := ssh.NewServerConn(nc, s.cfg)
	if err != nil {
		return
	}
	nc.SetDeadline(time.Time{})
	defer sconn.Close()
	idle := time.AfterFunc(idleTimeout, func() { sconn.Close() })
	defer idle.Stop()

	// Global requests (tcpip-forward and the like) are all refused.
	go ssh.DiscardRequests(reqs)

	ctx, cancel := context.WithCancel(context.Background())
	var sessions sync.WaitGroup
	started := false
	for nch := range chans {
		if nch.ChannelType() != "session" {
			nch.Reject(ssh.UnknownChannelType, "only session channels are supported")
			continue
		}
		if started {
			nch.Reject(ssh.Prohibited, "one session per connection")
			continue
		}
		started = true
		ch, creqs, err := nch.Accept()
		if err != nil {
			break
		}
		sessions.Add(1)
		go func() {
			defer sessions.Done()
			s.handleSession(ctx, ch, creqs, idle)
			// The connection is single-use; dropping it ends the chans loop.
			sconn.Close()
		}()
	}
	// The connection is gone: kill any git still running for it.
	cancel()
	sessions.Wait()
}

func (s *Server) handleSession(ctx context.Context, ch ssh.Channel, reqs <-chan *ssh.Request, idle *time.Timer) {
	defer ch.Close()
	done := make(chan struct{})
	started := false
	for req := range reqs {
		if req.Type != "exec" || started || !isUploadPack(req.Payload) {
			// env, pty-req, shell, subsystem, x11-req, auth-agent-req, other exec...
			req.Reply(false, nil)
			continue
		}
		started = true
		idle.Stop()
		req.Reply(true, nil)
		go func() {
			defer close(done)
			status := s.runUploadPack(ctx, ch)
			ch.CloseWrite()
			ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{status}))
			ch.Close()
		}()
	}
	if started {
		<-done
	}
}

// isUploadPack accepts `git-upload-pack <path>` and `git upload-pack <path>`.
// The path is ignored: the server only ever serves its own repository.
func isUploadPack(payload []byte) bool {
	var p struct{ Command string }
	if err := ssh.Unmarshal(payload, &p); err != nil {
		return false
	}
	for _, prefix := range []string{"git-upload-pack ", "git upload-pack "} {
		if arg, ok := strings.CutPrefix(p.Command, prefix); ok {
			return strings.TrimSpace(arg) != ""
		}
	}
	return false
}

func (s *Server) runUploadPack(ctx context.Context, ch ssh.Channel) uint32 {
	args := append(append([]string{}, uploadPackArgs...), s.gitDir)
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = s.gitDir
	cmd.Env = s.env
	cmd.Stdout = ch
	cmd.Stderr = ch.Stderr()
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 2 * time.Second
	// Not cmd.Stdin = ch: Wait would then block on the stdin copy, which only
	// ends when the client closes the channel, and the client waits for us.
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return 255
	}
	if err := cmd.Start(); err != nil {
		fmt.Fprintln(ch.Stderr(), "localgit: cannot start git upload-pack")
		return 255
	}
	s.spawned.Add(1)
	go func() {
		// Client EOF (half-close) becomes EOF on git's stdin.
		io.Copy(stdin, ch)
		stdin.Close()
	}()
	err = cmd.Wait()
	if err == nil {
		return 0
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) && ee.ExitCode() >= 0 {
		return uint32(ee.ExitCode())
	}
	return 255
}
