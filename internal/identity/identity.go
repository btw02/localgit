// Package identity loads the user's SSH key and signs and verifies localgit
// approval tags (SSHSIG, namespace "git", compatible with stock git).
package identity

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// Identity is the node's one SSH key: it signs approvals, authenticates as a
// client and is the embedded server's host key.
type Identity struct {
	Signer  ssh.Signer
	KeyPath string // private key file, for `ssh -i`
}

// Fingerprint returns the lowercase hex sha256 of the wire-format public key.
func Fingerprint(pub ssh.PublicKey) string {
	sum := sha256.Sum256(pub.Marshal())
	return hex.EncodeToString(sum[:])
}

// ParseAuthorizedKey parses a single authorized_keys style line. A trailing
// comment is accepted and ignored; key options and extra lines are rejected.
func ParseAuthorizedKey(s string) (ssh.PublicKey, error) {
	s = strings.TrimSpace(s)
	if s == "" || strings.ContainsAny(s, "\r\n") {
		return nil, errors.New("public key must be a single non-empty line")
	}
	pub, _, options, rest, err := ssh.ParseAuthorizedKey([]byte(s))
	if err != nil {
		return nil, fmt.Errorf("parse public key: %w", err)
	}
	if len(options) > 0 || len(bytes.TrimSpace(rest)) > 0 {
		return nil, errors.New("public key must not carry options or extra data")
	}
	return pub, nil
}

// MarshalAuthorizedKey returns "<type> <base64>" without comment or newline.
func MarshalAuthorizedKey(pub ssh.PublicKey) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
}

// Fingerprint returns the identity's public key fingerprint.
func (id *Identity) Fingerprint() string { return Fingerprint(id.Signer.PublicKey()) }

// AuthorizedKey returns the identity's public key as "<type> <base64>".
func (id *Identity) AuthorizedKey() string { return MarshalAuthorizedKey(id.Signer.PublicKey()) }

// Load reads the private key at keyPath (a leading "~/" is expanded). If the
// key is unencrypted it is used directly. If it is passphrase protected, the
// matching key must already be loaded in the ssh-agent at $SSH_AUTH_SOCK;
// there is never a passphrase prompt.
func Load(keyPath string) (*Identity, error) {
	path, err := expandHome(keyPath)
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read private key: %w", err)
	}
	signer, err := ssh.ParsePrivateKey(data)
	if err == nil {
		return &Identity{Signer: signer, KeyPath: path}, nil
	}
	var missing *ssh.PassphraseMissingError
	if !errors.As(err, &missing) {
		return nil, fmt.Errorf("parse private key %s: %w", path, err)
	}
	signer, err = fromAgent(path, missing.PublicKey)
	if err != nil {
		return nil, err
	}
	return &Identity{Signer: signer, KeyPath: path}, nil
}

func expandHome(p string) (string, error) {
	if p == "~" || strings.HasPrefix(p, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("expand %q: %w", p, err)
		}
		return filepath.Join(home, strings.TrimPrefix(p, "~")), nil
	}
	return p, nil
}

// fromAgent finds the signer for the passphrase-protected key at path in the
// running ssh-agent. embedded is the public key carried by the parse error,
// if the key format provides one.
func fromAgent(path string, embedded ssh.PublicKey) (ssh.Signer, error) {
	hint := fmt.Sprintf("run: ssh-add %s", path)
	want := embedded
	if want == nil {
		pubData, err := os.ReadFile(path + ".pub")
		if err != nil {
			return nil, fmt.Errorf("%s is passphrase-protected and %s.pub is not readable (%v); %s", path, path, err, hint)
		}
		want, err = ParseAuthorizedKey(string(pubData))
		if err != nil {
			return nil, fmt.Errorf("%s.pub: %w", path, err)
		}
	}
	sock := os.Getenv("SSH_AUTH_SOCK")
	if sock == "" {
		return nil, fmt.Errorf("%s is passphrase-protected and SSH_AUTH_SOCK is not set; start ssh-agent, then %s", path, hint)
	}
	conn, err := net.Dial("unix", sock)
	if err != nil {
		return nil, fmt.Errorf("%s is passphrase-protected and the ssh-agent is unreachable: %w", path, err)
	}
	// The connection must stay open for as long as the signer is used, which
	// is the life of the process, so it is not closed on success.
	signers, err := agent.NewClient(conn).Signers()
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("list ssh-agent keys: %w", err)
	}
	for _, s := range signers {
		if bytes.Equal(s.PublicKey().Marshal(), want.Marshal()) {
			return s, nil
		}
	}
	conn.Close()
	return nil, fmt.Errorf("%s is passphrase-protected and its key is not in the ssh-agent; %s", path, hint)
}
