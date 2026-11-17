package identity

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hiddeco/sshsig"
	"golang.org/x/crypto/ssh"
)

const (
	testGenesis = "0123456789abcdef0123456789abcdef01234567"
	testTagger  = "Tester <tester@example.com> 1700000000 +0100"
)

func requireBin(t *testing.T, names ...string) {
	t.Helper()
	for _, n := range names {
		if _, err := exec.LookPath(n); err != nil {
			t.Skipf("%s not installed", n)
		}
	}
}

// gitCmd runs git in dir with an isolated configuration and returns stdout.
func gitCmd(t *testing.T, dir string, stdin []byte, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"HOME="+dir,
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_TERMINAL_PROMPT=0",
		"SSH_AUTH_SOCK=",
	)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return strings.TrimSpace(out.String()), fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, errb.String())
	}
	return strings.TrimSpace(out.String()), nil
}

func mustGit(t *testing.T, dir string, stdin []byte, args ...string) string {
	t.Helper()
	out, err := gitCmd(t, dir, stdin, args...)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// newRepo creates a repo with one commit and returns its dir and the commit oid.
func newRepo(t *testing.T) (dir, commit string) {
	t.Helper()
	requireBin(t, "git")
	dir = t.TempDir()
	mustGit(t, dir, nil, "init", "-q")
	mustGit(t, dir, nil, "-c", "user.name=T", "-c", "user.email=t@example.com",
		"commit", "-q", "--allow-empty", "-m", "c")
	return dir, mustGit(t, dir, nil, "rev-parse", "HEAD")
}

func allowedSigners(t *testing.T, pub ssh.PublicKey) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "allowed_signers")
	line := "tester@example.com " + MarshalAuthorizedKey(pub) + "\n"
	if err := os.WriteFile(p, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func verifyWithGit(dir, allowed, oid string) error {
	cmd := exec.Command("git", "-c", "gpg.format=ssh", "-c", "gpg.ssh.allowedSignersFile="+allowed, "verify-tag", oid)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "HOME="+dir, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %s", err, out)
	}
	return nil
}

func signedApproval(t *testing.T, s ssh.Signer, commit string) (payload, obj []byte) {
	t.Helper()
	payload = ApprovalPayload(commit, testGenesis, testTagger, Fingerprint(s.PublicKey()))
	obj, err := SignTag(s, payload)
	if err != nil {
		t.Fatal(err)
	}
	return payload, obj
}

func TestApprovalPayloadLayout(t *testing.T) {
	commit := "1111111111112222222222223333333333334444"
	fp := strings.Repeat("ab", 32)
	got := string(ApprovalPayload(commit, testGenesis, testTagger, fp))
	want := "object " + commit + "\n" +
		"type commit\n" +
		"tag localgit-approval-111111111111-abababababab\n" +
		"tagger " + testTagger + "\n" +
		"\n" +
		"localgit approval\n" +
		"repo: " + testGenesis + "\n" +
		"commit: " + commit + "\n"
	if got != want {
		t.Fatalf("payload:\n%s\nwant:\n%s", got, want)
	}
	object, typ, repo, c, err := ParseApprovalPayload([]byte(got))
	if err != nil {
		t.Fatal(err)
	}
	if object != commit || typ != "commit" || repo != testGenesis || c != commit {
		t.Errorf("parsed %q %q %q %q", object, typ, repo, c)
	}
}

func TestParseApprovalPayloadRejects(t *testing.T) {
	good := string(ApprovalPayload(strings.Repeat("a", 40), testGenesis, testTagger, strings.Repeat("c", 64)))
	for name, in := range map[string]string{
		"no body":        "object x\ntype commit\n",
		"missing repo":   strings.Replace(good, "repo: ", "repx: ", 1),
		"missing commit": strings.Replace(good, "\ncommit: ", "\ncommix: ", 1),
		"missing object": strings.Replace(good, "object ", "objecx ", 1),
		"second repo":    good + "repo: other\n",
		"second commit":  good + "commit: other\n",
		"second object":  strings.Replace(good, "type commit\n", "type commit\nobject other\n", 1),
		"second type":    strings.Replace(good, "type commit\n", "type commit\ntype tag\n", 1),
		"empty":          "",
	} {
		if _, _, _, _, err := ParseApprovalPayload([]byte(in)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A header-looking line in the body must not satisfy the header check.
	if _, _, _, _, err := ParseApprovalPayload([]byte("tag x\n\nobject a\ntype commit\nrepo: r\ncommit: c\n")); err == nil {
		t.Error("object/type in the body accepted")
	}
}

func TestSignTagRequiresTrailingNewline(t *testing.T) {
	s := newSigner(t)
	for _, p := range [][]byte{nil, []byte("x"), []byte("x\ny")} {
		if _, err := SignTag(s, p); err == nil {
			t.Errorf("payload %q accepted", p)
		}
	}
}

func TestSignVerifyRoundTrip(t *testing.T) {
	s := newSigner(t)
	payload, obj := signedApproval(t, s, strings.Repeat("a", 40))
	if !bytes.HasPrefix(obj, payload) || !bytes.HasSuffix(obj, []byte("-----END SSH SIGNATURE-----\n")) {
		t.Fatalf("unexpected layout:\n%s", obj)
	}
	got, pub, err := VerifyTag(obj)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Error("payload changed")
	}
	if Fingerprint(pub) != Fingerprint(s.PublicKey()) {
		t.Error("wrong signer returned")
	}
	// Trailing whitespace after the END line is tolerated.
	if _, _, err := VerifyTag(append(append([]byte{}, obj...), "\n \n"...)); err != nil {
		t.Errorf("trailing whitespace: %v", err)
	}
}

func TestStockGitVerifiesOurTag(t *testing.T) {
	requireBin(t, "git", "ssh-keygen")
	dir, commit := newRepo(t)
	s := newSigner(t)
	_, obj := signedApproval(t, s, commit)

	oid := mustGit(t, dir, obj, "hash-object", "-t", "tag", "-w", "--stdin")
	if err := verifyWithGit(dir, allowedSigners(t, s.PublicKey()), oid); err != nil {
		t.Fatalf("stock git rejected our tag: %v", err)
	}

	// Control: git rejects the same tag for a different allowed signer.
	if err := verifyWithGit(dir, allowedSigners(t, newSigner(t).PublicKey()), oid); err == nil {
		t.Error("git accepted a tag from a key that is not allowed")
	}
}

func TestWeVerifyStockGitTag(t *testing.T) {
	requireBin(t, "git", "ssh-keygen")
	dir, commit := newRepo(t)
	priv := newPrivateKey(t)
	keyPath := writeKey(t, t.TempDir(), priv, "", false)
	want, _ := ssh.NewPublicKey(priv.Public())

	mustGit(t, dir, nil, "-c", "gpg.format=ssh", "-c", "user.signingkey="+keyPath,
		"-c", "user.name=Tester", "-c", "user.email=tester@example.com",
		"tag", "-s", "-m", "stock tag\n", "stock-tag", commit)
	obj := mustGit(t, dir, nil, "cat-file", "tag", "stock-tag") + "\n"

	payload, pub, err := VerifyTag([]byte(obj))
	if err != nil {
		t.Fatalf("VerifyTag rejected a stock git tag: %v", err)
	}
	if Fingerprint(pub) != Fingerprint(want) {
		t.Error("wrong key returned")
	}
	if !bytes.HasPrefix(payload, []byte("object "+commit+"\ntype commit\n")) {
		t.Errorf("unexpected payload:\n%s", payload)
	}
}

func TestVerifyTagTamper(t *testing.T) {
	commit := strings.Repeat("a", 40)
	s := newSigner(t)
	payload, obj := signedApproval(t, s, commit)

	// Flip every payload byte in turn (one bit each): all must fail.
	for i := range payload {
		bad := append([]byte{}, obj...)
		bad[i] ^= 0x01
		if _, _, err := VerifyTag(bad); err == nil {
			t.Fatalf("flipping payload byte %d (%q) still verified", i, payload[i])
		}
	}

	// A different commit in the payload with the old signature.
	other := bytes.Replace(obj, []byte(commit), []byte(strings.Repeat("b", 40)), -1)
	if _, _, err := VerifyTag(other); err == nil {
		t.Error("payload for another commit verified")
	}

	// Appended or removed payload bytes.
	if _, _, err := VerifyTag(append([]byte("x"), obj...)); err == nil {
		t.Error("prefixed payload verified")
	}
	cut := bytes.Replace(obj, []byte("localgit approval\n"), nil, 1)
	if _, _, err := VerifyTag(cut); err == nil {
		t.Error("shortened payload verified")
	}

	// Signature made by another key over a different payload, grafted on.
	s2 := newSigner(t)
	_, obj2 := signedApproval(t, s2, strings.Repeat("c", 40))
	sigStart := bytes.Index(obj, []byte("-----BEGIN SSH SIGNATURE-----"))
	sig2Start := bytes.Index(obj2, []byte("-----BEGIN SSH SIGNATURE-----"))
	graft := append(append([]byte{}, obj[:sigStart]...), obj2[sig2Start:]...)
	if _, _, err := VerifyTag(graft); err == nil {
		t.Error("foreign signature over a different payload verified")
	}

	// Swapping the embedded public key for one that did not sign.
	sig, err := sshsig.Unarmor(obj[sigStart:])
	if err != nil {
		t.Fatal(err)
	}
	sig.PublicKey = s2.PublicKey()
	swapped := append(append([]byte{}, obj[:sigStart]...), sshsig.Armor(sig)...)
	if _, _, err := VerifyTag(swapped); err == nil {
		t.Error("signature with a swapped public key verified")
	}
}

func TestVerifyTagWrongNamespace(t *testing.T) {
	s := newSigner(t)
	payload := ApprovalPayload(strings.Repeat("a", 40), testGenesis, testTagger, Fingerprint(s.PublicKey()))
	for _, ns := range []string{"file", "git2", "localgit", ""} {
		sig, err := sshsig.Sign(bytes.NewReader(payload), s, sshsig.HashSHA512, ns)
		if err != nil {
			continue // the library refuses to produce it: nothing to verify
		}
		obj := append(append([]byte{}, payload...), sshsig.Armor(sig)...)
		if _, _, err := VerifyTag(obj); err == nil {
			t.Errorf("namespace %q accepted", ns)
		}
	}
}

func TestVerifyTagStructure(t *testing.T) {
	s := newSigner(t)
	_, obj := signedApproval(t, s, strings.Repeat("a", 40))
	begin := bytes.Index(obj, []byte("-----BEGIN SSH SIGNATURE-----"))
	payload, block := obj[:begin], obj[begin:]

	cases := map[string][]byte{
		"no signature":         payload,
		"empty":                nil,
		"signature only":       block,
		"duplicate signature":  append(append([]byte{}, obj...), block...),
		"data after END":       append(append([]byte{}, obj...), "trailer\n"...),
		"data after END, same": append(append([]byte{}, obj...), 'x'),
		"unterminated block":   bytes.TrimSuffix(obj, []byte("-----END SSH SIGNATURE-----\n")),
		"indented BEGIN":       bytes.Replace(obj, []byte("-----BEGIN SSH"), []byte(" -----BEGIN SSH"), 1),
		"corrupt base64":       bytes.Replace(obj, []byte("\n"), []byte("\n!"), -1),
	}
	for name, in := range cases {
		if _, _, err := VerifyTag(in); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// A signature that is valid for a payload must not verify when a second,
// valid signature block is smuggled in front of or behind it.
func TestVerifyTagSecondSignatureBlock(t *testing.T) {
	s, s2 := newSigner(t), newSigner(t)
	_, obj := signedApproval(t, s, strings.Repeat("a", 40))
	_, obj2 := signedApproval(t, s2, strings.Repeat("a", 40))
	block2 := obj2[bytes.Index(obj2, []byte("-----BEGIN SSH SIGNATURE-----")):]
	if _, _, err := VerifyTag(append(append([]byte{}, obj...), block2...)); err == nil {
		t.Error("two signature blocks accepted")
	}
}

func TestOtherKeyTypes(t *testing.T) {
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for name, k := range map[string]any{"ecdsa": ec, "rsa": rk} {
		s, err := ssh.NewSignerFromKey(k)
		if err != nil {
			t.Fatal(err)
		}
		_, obj := signedApproval(t, s, strings.Repeat("e", 40))
		if _, pub, err := VerifyTag(obj); err != nil || Fingerprint(pub) != Fingerprint(s.PublicKey()) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
