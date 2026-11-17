package transport

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"
)

// sshOptions make the system ssh client ignore every config file, use only
// the given identity, never prompt, and accept only the host keys written to
// the temporary known_hosts file.
var sshOptions = []string{
	"-F", "/dev/null",
	"-o", "IdentitiesOnly=yes",
	"-o", "BatchMode=yes",
	"-o", "PreferredAuthentications=publickey",
	"-o", "StrictHostKeyChecking=yes",
	"-o", "GlobalKnownHostsFile=/dev/null",
	"-o", "CheckHostIP=no",
	"-o", "UpdateHostKeys=no",
	"-o", "ConnectTimeout=10",
	"-o", "ServerAliveInterval=15",
	"-o", "ServerAliveCountMax=4",
	"-o", "ForwardAgent=no",
	"-o", "ForwardX11=no",
	"-o", "ClearAllForwardings=yes",
	"-o", "ControlMaster=no",
	"-o", "ControlPath=none",
	"-o", "RequestTTY=no",
	"-o", "LogLevel=ERROR",
}

// Fetch runs `git fetch` in repoDir from the localgit server at hostPort,
// authenticating with the private key at keyPath (or the ssh-agent key that
// matches keyPath.pub). Only hostKeys are accepted as the server's host key.
func Fetch(ctx context.Context, repoDir, hostPort, keyPath string, hostKeys []ssh.PublicKey, refspecs ...string) error {
	if len(hostKeys) == 0 {
		return errors.New("transport: no acceptable host keys given")
	}
	if len(refspecs) == 0 {
		return errors.New("transport: no refspecs given")
	}
	host, port, err := net.SplitHostPort(hostPort)
	if err != nil {
		return fmt.Errorf("transport: peer address %q: %w", hostPort, err)
	}
	absKey, err := filepath.Abs(keyPath)
	if err != nil {
		return fmt.Errorf("transport: key path %q: %w", keyPath, err)
	}

	knownHosts, err := writeKnownHosts(hostKeys)
	if err != nil {
		return err
	}
	defer os.Remove(knownHosts)

	url := "ssh://localgit@" + net.JoinHostPort(host, port) + "/repo"
	args := []string{
		"-c", "fetch.fsckObjects=true",
		"fetch", "--no-tags", "--no-write-fetch-head", "--no-recurse-submodules",
		"--", url,
	}
	args = append(args, refspecs...)

	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Dir = repoDir
	cmd.Env = append(scrubGitEnv(os.Environ()),
		"GIT_SSH_COMMAND="+sshCommand(absKey, knownHosts),
		"GIT_SSH_VARIANT=ssh",
		"GIT_TERMINAL_PROMPT=0",
	)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	// SIGTERM first; WaitDelay then kills git and stops waiting for its ssh
	// child, which may still hold the stderr pipe.
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = time.Second
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("transport: git fetch from %s: %w: %s", hostPort, err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

// sshCommand builds GIT_SSH_COMMAND. git runs it through the shell and appends
// `-p <port> <user>@<host> <command>`.
func sshCommand(keyPath, knownHosts string) string {
	sshBin := "ssh"
	if p, err := exec.LookPath("ssh"); err == nil {
		sshBin = p
	}
	parts := []string{shellQuote(sshBin)}
	for _, o := range sshOptions {
		parts = append(parts, shellQuote(o))
	}
	parts = append(parts,
		"-i", shellQuote(keyPath),
		"-o", shellQuote("UserKnownHostsFile="+knownHosts),
	)
	return strings.Join(parts, " ")
}

// writeKnownHosts writes a temporary known_hosts file in which every key
// matches any host name and port (host pattern "*").
func writeKnownHosts(keys []ssh.PublicKey) (string, error) {
	f, err := os.CreateTemp("", "localgit-known_hosts-*")
	if err != nil {
		return "", fmt.Errorf("transport: create known_hosts: %w", err)
	}
	var buf bytes.Buffer
	for _, k := range keys {
		buf.WriteString("* ")
		buf.Write(ssh.MarshalAuthorizedKey(k)) // ends with a newline
	}
	_, werr := f.Write(buf.Bytes())
	cerr := f.Close()
	if err := errors.Join(werr, cerr); err != nil {
		os.Remove(f.Name())
		return "", fmt.Errorf("transport: write known_hosts: %w", err)
	}
	return f.Name(), nil
}

// shellQuote quotes s for a POSIX shell.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// scrubGitEnv drops variables that would make git act on a different
// repository than the one in cmd.Dir (set, for example, when localgit runs
// from a git hook) or that would replace our ssh command.
func scrubGitEnv(env []string) []string {
	drop := map[string]bool{
		"GIT_DIR": true, "GIT_WORK_TREE": true, "GIT_COMMON_DIR": true,
		"GIT_INDEX_FILE": true, "GIT_OBJECT_DIRECTORY": true,
		"GIT_ALTERNATE_OBJECT_DIRECTORIES": true, "GIT_NAMESPACE": true,
		"GIT_PREFIX": true, "GIT_SSH": true, "GIT_SSH_COMMAND": true, "GIT_SSH_VARIANT": true,
	}
	out := env[:0:0]
	for _, kv := range env {
		k, _, _ := strings.Cut(kv, "=")
		if !drop[k] {
			out = append(out, kv)
		}
	}
	return out
}
