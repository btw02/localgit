package identity

import (
	"bytes"
	"errors"
	"fmt"
	"strings"

	"github.com/hiddeco/sshsig"
	"golang.org/x/crypto/ssh"
)

const (
	sigNamespace = "git"
	sigBegin     = "-----BEGIN SSH SIGNATURE-----"
	sigEnd       = "-----END SSH SIGNATURE-----"
)

// ApprovalPayload builds the unsigned approval tag object (everything before
// the signature). taggerIdent is already formatted, e.g.
// "Name <mail> 1700000000 +0100".
func ApprovalPayload(commit, genesis, taggerIdent, fingerprint string) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "object %s\n", commit)
	b.WriteString("type commit\n")
	fmt.Fprintf(&b, "tag localgit-approval-%s-%s\n", short(commit), short(fingerprint))
	fmt.Fprintf(&b, "tagger %s\n", taggerIdent)
	b.WriteString("\nlocalgit approval\n")
	fmt.Fprintf(&b, "repo: %s\n", genesis)
	fmt.Fprintf(&b, "commit: %s\n", commit)
	return []byte(b.String())
}

func short(s string) string {
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

// ParseApprovalPayload reads the "object" and "type" headers and the "repo:"
// and "commit:" body lines of an approval payload. Each must appear exactly
// once. The caller compares the values against what it expects.
func ParseApprovalPayload(payload []byte) (object, typ, repo, commit string, err error) {
	head, body, ok := strings.Cut(string(payload), "\n\n")
	if !ok {
		return "", "", "", "", errors.New("approval payload has no message body")
	}
	var nObject, nType, nRepo, nCommit int
	for _, line := range strings.Split(head, "\n") {
		if v, ok := strings.CutPrefix(line, "object "); ok {
			object = v
			nObject++
		} else if v, ok := strings.CutPrefix(line, "type "); ok {
			typ = v
			nType++
		}
	}
	for _, line := range strings.Split(body, "\n") {
		if v, ok := strings.CutPrefix(line, "repo: "); ok {
			repo = v
			nRepo++
		} else if v, ok := strings.CutPrefix(line, "commit: "); ok {
			commit = v
			nCommit++
		}
	}
	if nObject != 1 || nType != 1 || nRepo != 1 || nCommit != 1 {
		return "", "", "", "", errors.New("approval payload must have exactly one object, type, repo and commit line")
	}
	return object, typ, repo, commit, nil
}

// SignTag signs payload exactly as given (SSHSIG, namespace "git", sha512) and
// returns payload followed by the armored signature, the layout of a git
// signed tag. payload must end with a newline.
func SignTag(signer ssh.Signer, payload []byte) ([]byte, error) {
	if len(payload) == 0 || payload[len(payload)-1] != '\n' {
		return nil, errors.New("tag payload must end with a newline")
	}
	sig, err := sshsig.Sign(bytes.NewReader(payload), signer, sshsig.HashSHA512, sigNamespace)
	if err != nil {
		return nil, fmt.Errorf("sign tag: %w", err)
	}
	out := make([]byte, 0, len(payload)+1024)
	out = append(out, payload...)
	out = append(out, sshsig.Armor(sig)...)
	return out, nil
}

// VerifyTag splits a tag object into payload and signature, verifies the
// SSHSIG (namespace "git") against the public key embedded in it and returns
// the payload and that key. The caller must still decide whether the key is
// trusted and whether the payload says what it expects.
func VerifyTag(tagObject []byte) (payload []byte, signer ssh.PublicKey, err error) {
	begin, end, err := findSignature(tagObject)
	if err != nil {
		return nil, nil, err
	}
	sig, err := sshsig.Unarmor(tagObject[begin:end])
	if err != nil {
		return nil, nil, fmt.Errorf("parse signature: %w", err)
	}
	if sig.Namespace != sigNamespace {
		return nil, nil, fmt.Errorf("signature namespace is %q, want %q", sig.Namespace, sigNamespace)
	}
	if sig.HashAlgorithm != sshsig.HashSHA512 && sig.HashAlgorithm != sshsig.HashSHA256 {
		return nil, nil, fmt.Errorf("unsupported signature hash %q", sig.HashAlgorithm)
	}
	payload = tagObject[:begin]
	if err := sshsig.Verify(bytes.NewReader(payload), sig, sig.PublicKey, sig.HashAlgorithm, sigNamespace); err != nil {
		return nil, nil, fmt.Errorf("verify signature: %w", err)
	}
	return payload, sig.PublicKey, nil
}

// findSignature returns the byte range [begin, end) of the single armored
// signature block, which must be the last thing in the object.
func findSignature(obj []byte) (begin, end int, err error) {
	begin = -1
	end = -1
	pos := 0
	for pos < len(obj) {
		next := bytes.IndexByte(obj[pos:], '\n')
		lineEnd, nextPos := len(obj), len(obj)
		if next >= 0 {
			lineEnd, nextPos = pos+next, pos+next+1
		}
		line := string(obj[pos:lineEnd])
		switch {
		case line == sigBegin:
			if begin >= 0 {
				return 0, 0, errors.New("tag has more than one signature block")
			}
			begin = pos
		case line == sigEnd && begin >= 0 && end < 0:
			end = nextPos
		}
		pos = nextPos
	}
	if begin < 0 {
		return 0, 0, errors.New("tag has no SSH signature")
	}
	if begin == 0 {
		return 0, 0, errors.New("tag has no payload before the signature")
	}
	if end < 0 {
		return 0, 0, errors.New("tag signature block is not terminated")
	}
	if len(bytes.TrimSpace(obj[end:])) != 0 {
		return 0, 0, errors.New("tag has data after the signature")
	}
	return begin, end, nil
}
