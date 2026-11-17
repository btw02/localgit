// Package policy parses, validates and applies .localgit/policy.json. It is
// pure: no git and no file I/O.
package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/btw02/localgit/internal/identity"
	"golang.org/x/crypto/ssh"
)

// Path is where the policy lives in the tree of the protected branch.
const Path = ".localgit/policy.json"

type Member struct {
	Name string `json:"name"`
	Key  string `json:"key"`
}

type Group struct {
	Threshold int      `json:"threshold"`
	Members   []Member `json:"members"`
}

type Policy struct {
	Version     int      `json:"version"`
	Branch      string   `json:"branch"`
	Admins      Group    `json:"admins"`
	Maintainers Group    `json:"maintainers"`
	Readers     []Member `json:"readers"`
}

// Class is how strongly a set of approvals authorises a step. Higher wins.
type Class int

const (
	ClassNone Class = iota
	ClassMaintainers
	ClassAdmins
)

// Parse decodes data strictly (unknown fields and trailing data are errors),
// validates it and normalises every key to "<type> <base64>".
func Parse(data []byte) (*Policy, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var p Policy
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("parse policy: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("parse policy: unexpected data after the JSON document")
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	if err := p.normalise(); err != nil {
		return nil, err
	}
	return &p, nil
}

// Validate checks every rule of the policy format.
func (p *Policy) Validate() error {
	if p.Version != 1 {
		return fmt.Errorf("invalid policy: version is %d, want 1", p.Version)
	}
	if err := validBranch(p.Branch); err != nil {
		return fmt.Errorf("invalid policy: branch %q: %w", p.Branch, err)
	}
	if len(p.Admins.Members) == 0 {
		return errors.New("invalid policy: admins must have at least one member")
	}
	if err := validateGroup("admins", p.Admins); err != nil {
		return err
	}
	if len(p.Maintainers.Members) == 0 && p.Maintainers.Threshold != 0 {
		return errors.New("invalid policy: maintainers is empty, so its threshold must be 0")
	}
	if err := validateGroup("maintainers", p.Maintainers); err != nil {
		return err
	}
	_, err := fingerprintsOf("readers", p.Readers)
	return err
}

func validateGroup(name string, g Group) error {
	if _, err := fingerprintsOf(name, g.Members); err != nil {
		return err
	}
	n := len(g.Members)
	if n == 0 {
		return nil
	}
	if g.Threshold < 1 {
		return fmt.Errorf("invalid policy: %s threshold must be at least 1", name)
	}
	if g.Threshold > n {
		return fmt.Errorf("invalid policy: %s threshold %d exceeds its %d members", name, g.Threshold, n)
	}
	if g.Threshold*2 <= n {
		return fmt.Errorf("invalid policy: %s threshold %d is not a strict majority of %d members", name, g.Threshold, n)
	}
	return nil
}

// fingerprintsOf checks names and keys of one list and returns the
// fingerprints in order. Duplicate keys are an error.
func fingerprintsOf(list string, members []Member) ([]string, error) {
	seen := make(map[string]string, len(members))
	out := make([]string, 0, len(members))
	for i, m := range members {
		if strings.TrimSpace(m.Name) == "" {
			return nil, fmt.Errorf("invalid policy: %s member %d has an empty name", list, i)
		}
		pub, err := identity.ParseAuthorizedKey(m.Key)
		if err != nil {
			return nil, fmt.Errorf("invalid policy: %s member %q: %w", list, m.Name, err)
		}
		fp := identity.Fingerprint(pub)
		if prev, dup := seen[fp]; dup {
			return nil, fmt.Errorf("invalid policy: %s members %q and %q have the same key", list, prev, m.Name)
		}
		seen[fp] = m.Name
		out = append(out, fp)
	}
	return out, nil
}

// validBranch applies the rules of git check-ref-format to a branch name.
func validBranch(b string) error {
	switch {
	case b == "":
		return errors.New("must not be empty")
	case b == "@" || strings.HasPrefix(b, "-"):
		return errors.New("not a valid branch name")
	case strings.HasPrefix(b, "/") || strings.HasSuffix(b, "/") || strings.Contains(b, "//"):
		return errors.New("bad slash placement")
	case strings.HasSuffix(b, ".") || strings.Contains(b, "..") || strings.Contains(b, "@{"):
		return errors.New("contains a forbidden sequence")
	}
	for _, r := range b {
		if r < 0x20 || r == 0x7f || strings.ContainsRune(" ~^:?*[\\", r) {
			return fmt.Errorf("contains forbidden character %q", r)
		}
	}
	for _, c := range strings.Split(b, "/") {
		if strings.HasPrefix(c, ".") || strings.HasSuffix(c, ".lock") {
			return fmt.Errorf("component %q is not allowed", c)
		}
	}
	return nil
}

// normalise rewrites every key as "<type> <base64>", dropping comments.
func (p *Policy) normalise() error {
	for _, list := range []*[]Member{&p.Admins.Members, &p.Maintainers.Members, &p.Readers} {
		for i, m := range *list {
			pub, err := identity.ParseAuthorizedKey(m.Key)
			if err != nil {
				return fmt.Errorf("policy member %q: %w", m.Name, err)
			}
			(*list)[i].Key = identity.MarshalAuthorizedKey(pub)
		}
	}
	return nil
}

// Marshal returns the canonical encoding: 2-space indent, trailing newline,
// normalised keys, empty lists as []. Equal policies give identical bytes.
func (p *Policy) Marshal() ([]byte, error) {
	c := *p
	c.Admins.Members = append([]Member{}, p.Admins.Members...)
	c.Maintainers.Members = append([]Member{}, p.Maintainers.Members...)
	c.Readers = append([]Member{}, p.Readers...)
	if err := c.normalise(); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(&c); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// fingerprintSet returns the fingerprints of the members. Members whose key
// does not parse are skipped (Validate rejects them).
func fingerprintSet(members []Member) map[string]bool {
	set := make(map[string]bool, len(members))
	for _, m := range members {
		if pub, err := identity.ParseAuthorizedKey(m.Key); err == nil {
			set[identity.Fingerprint(pub)] = true
		}
	}
	return set
}

// meets reports whether at least g.Threshold distinct members are in fps.
func meets(g Group, fps map[string]bool) bool {
	if g.Threshold < 1 {
		return false
	}
	n := 0
	for fp := range fingerprintSet(g.Members) {
		if fps[fp] {
			n++
		}
	}
	return n >= g.Threshold
}

// Authorise classifies a set of approving fingerprints. Duplicates count
// once. A policy change needs the admin group; maintainers cannot authorise
// it.
func (p *Policy) Authorise(fingerprints []string, policyChanged bool) Class {
	fps := make(map[string]bool, len(fingerprints))
	for _, fp := range fingerprints {
		fps[fp] = true
	}
	if meets(p.Admins, fps) {
		return ClassAdmins
	}
	if !policyChanged && len(p.Maintainers.Members) > 0 && meets(p.Maintainers, fps) {
		return ClassMaintainers
	}
	return ClassNone
}

// CanFetch reports whether the key may read: any admin, maintainer or reader.
func (p *Policy) CanFetch(fingerprint string) bool {
	return p.NameOf(fingerprint) != ""
}

// all returns every member in the order admins, maintainers, readers.
func (p *Policy) all() []Member {
	out := make([]Member, 0, len(p.Admins.Members)+len(p.Maintainers.Members)+len(p.Readers))
	out = append(out, p.Admins.Members...)
	out = append(out, p.Maintainers.Members...)
	return append(out, p.Readers...)
}

// Keys returns every distinct key in the file, in order of first appearance.
func (p *Policy) Keys() []ssh.PublicKey {
	var keys []ssh.PublicKey
	seen := map[string]bool{}
	for _, m := range p.all() {
		pub, err := identity.ParseAuthorizedKey(m.Key)
		if err != nil {
			continue
		}
		if fp := identity.Fingerprint(pub); !seen[fp] {
			seen[fp] = true
			keys = append(keys, pub)
		}
	}
	return keys
}

// NameOf returns the name of the first member with this fingerprint, or "".
func (p *Policy) NameOf(fingerprint string) string {
	for _, m := range p.all() {
		if pub, err := identity.ParseAuthorizedKey(m.Key); err == nil && identity.Fingerprint(pub) == fingerprint {
			return m.Name
		}
	}
	return ""
}
