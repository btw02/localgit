package identity

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

func newPrivateKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv
}

func newSigner(t *testing.T) ssh.Signer {
	t.Helper()
	s, err := ssh.NewSignerFromKey(newPrivateKey(t))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// writeKey writes an OpenSSH private key (and optionally its .pub) to dir.
func writeKey(t *testing.T, dir string, priv ed25519.PrivateKey, passphrase string, withPub bool) string {
	t.Helper()
	var block *pem.Block
	var err error
	if passphrase == "" {
		block, err = ssh.MarshalPrivateKey(priv, "test")
	} else {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(priv, "test", []byte(passphrase))
	}
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "id_ed25519")
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	if withPub {
		pub, err := ssh.NewPublicKey(priv.Public())
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path+".pub", ssh.MarshalAuthorizedKey(pub), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return path
}

func TestFingerprintAndAuthorizedKey(t *testing.T) {
	s := newSigner(t)
	fp := Fingerprint(s.PublicKey())
	if len(fp) != 64 || fp != strings.ToLower(fp) {
		t.Fatalf("fingerprint %q is not 64 lowercase hex chars", fp)
	}
	id := &Identity{Signer: s}
	if id.Fingerprint() != fp {
		t.Error("Identity.Fingerprint differs from Fingerprint")
	}
	line := id.AuthorizedKey()
	if strings.Count(line, " ") != 1 || strings.Contains(line, "\n") {
		t.Errorf("AuthorizedKey has comment or newline: %q", line)
	}
	if !strings.HasPrefix(line, "ssh-ed25519 ") || strings.HasSuffix(line, "\n") {
		t.Errorf("AuthorizedKey = %q", line)
	}
	pub, err := ParseAuthorizedKey(line + " me@host\n")
	if err != nil {
		t.Fatal(err)
	}
	if Fingerprint(pub) != fp || MarshalAuthorizedKey(pub) != line {
		t.Error("round trip changed the key")
	}
}

func TestParseAuthorizedKeyRejects(t *testing.T) {
	good := (&Identity{Signer: newSigner(t)}).AuthorizedKey()
	for name, in := range map[string]string{
		"empty":     "",
		"garbage":   "hello world",
		"options":   "no-pty " + good,
		"two lines": good + "\n" + good,
		"comment":   "# " + good,
	} {
		if _, err := ParseAuthorizedKey(in); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestLoadUnencrypted(t *testing.T) {
	priv := newPrivateKey(t)
	path := writeKey(t, t.TempDir(), priv, "", false)
	id, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := ssh.NewPublicKey(priv.Public())
	if id.Fingerprint() != Fingerprint(want) {
		t.Error("loaded the wrong key")
	}
	if id.KeyPath != path {
		t.Errorf("KeyPath = %q", id.KeyPath)
	}
}

func TestLoadExpandsHome(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	writeKey(t, home, newPrivateKey(t), "", false)
	id, err := Load("~/id_ed25519")
	if err != nil {
		t.Fatal(err)
	}
	if id.KeyPath != filepath.Join(home, "id_ed25519") {
		t.Errorf("KeyPath = %q", id.KeyPath)
	}
}

func TestLoadErrors(t *testing.T) {
	dir := t.TempDir()
	if _, err := Load(filepath.Join(dir, "missing")); err == nil {
		t.Error("missing file accepted")
	}
	bad := filepath.Join(dir, "bad")
	if err := os.WriteFile(bad, []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(bad); err == nil {
		t.Error("garbage file accepted")
	}
}

// startAgent runs an in-process ssh-agent on a unix socket and points
// SSH_AUTH_SOCK at it.
func startAgent(t *testing.T, keys ...ed25519.PrivateKey) {
	t.Helper()
	dir, err := os.MkdirTemp("", "lgagent")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	sock := filepath.Join(dir, "a.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Skipf("cannot listen on a unix socket: %v", err)
	}
	t.Cleanup(func() { l.Close() })
	keyring := agent.NewKeyring()
	for _, k := range keys {
		if err := keyring.Add(agent.AddedKey{PrivateKey: k}); err != nil {
			t.Fatal(err)
		}
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				agent.ServeAgent(keyring, c)
			}()
		}
	}()
	t.Setenv("SSH_AUTH_SOCK", sock)
}

func TestLoadPassphraseKeyFromAgent(t *testing.T) {
	priv := newPrivateKey(t)
	other := newPrivateKey(t)
	path := writeKey(t, t.TempDir(), priv, "correct horse", true)
	startAgent(t, other, priv)

	id, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := ssh.NewPublicKey(priv.Public())
	if id.Fingerprint() != Fingerprint(want) {
		t.Fatal("agent returned the wrong key")
	}
	// The agent-backed signer must really sign.
	payload := ApprovalPayload(strings.Repeat("a", 40), strings.Repeat("b", 40), "T <t@example.com> 1 +0000", id.Fingerprint())
	obj, err := SignTag(id.Signer, payload)
	if err != nil {
		t.Fatal(err)
	}
	if _, pub, err := VerifyTag(obj); err != nil || Fingerprint(pub) != id.Fingerprint() {
		t.Fatalf("verify agent signature: %v", err)
	}
}

func TestLoadPassphraseKeyAgentWithoutPubFile(t *testing.T) {
	priv := newPrivateKey(t)
	path := writeKey(t, t.TempDir(), priv, "pw", false)
	startAgent(t, priv)
	if _, err := Load(path); err != nil {
		t.Fatalf("the public key carried by the parse error should be enough: %v", err)
	}
}

func TestLoadPassphraseKeyNotInAgent(t *testing.T) {
	path := writeKey(t, t.TempDir(), newPrivateKey(t), "pw", true)
	startAgent(t, newPrivateKey(t))
	_, err := Load(path)
	if err == nil || !strings.Contains(err.Error(), "ssh-add") {
		t.Fatalf("want an error telling the user to ssh-add, got %v", err)
	}
}

func TestLoadPassphraseKeyNoAgent(t *testing.T) {
	path := writeKey(t, t.TempDir(), newPrivateKey(t), "pw", true)
	t.Setenv("SSH_AUTH_SOCK", "")
	_, err := Load(path)
	if err == nil || !strings.Contains(err.Error(), "ssh-add") {
		t.Fatalf("want an error telling the user to ssh-add, got %v", err)
	}
}
