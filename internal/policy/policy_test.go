package policy

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/btw02/localgit/internal/identity"
	"golang.org/x/crypto/ssh"
)

type testKey struct {
	line string // authorized_keys line without comment
	fp   string
}

func newKey(t *testing.T) testKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sp, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return testKey{identity.MarshalAuthorizedKey(sp), identity.Fingerprint(sp)}
}

func members(prefix string, keys ...testKey) []Member {
	var ms []Member
	for i, k := range keys {
		ms = append(ms, Member{Name: fmt.Sprintf("%s%d", prefix, i), Key: k.line})
	}
	return ms
}

func newKeys(t *testing.T, n int) []testKey {
	var ks []testKey
	for range n {
		ks = append(ks, newKey(t))
	}
	return ks
}

func base(admins []testKey) *Policy {
	return &Policy{Version: 1, Branch: "main", Admins: Group{Threshold: 1, Members: members("a", admins...)}}
}

func TestValidateThresholds(t *testing.T) {
	cases := []struct {
		members, threshold int
		ok                 bool
	}{
		{1, 1, true},
		{2, 1, false},
		{2, 2, true},
		{3, 1, false},
		{3, 2, true},
		{3, 3, true},
		{4, 2, false},
		{4, 3, true},
		{5, 3, true},
		{5, 2, false},
		{1, 0, false},
		{1, 2, false},
		{3, 4, false},
		{3, -1, false},
	}
	for _, c := range cases {
		for _, group := range []string{"admins", "maintainers"} {
			p := base(newKeys(t, 1))
			g := Group{Threshold: c.threshold, Members: members("m", newKeys(t, c.members)...)}
			if group == "admins" {
				p.Admins = g
			} else {
				p.Maintainers = g
			}
			err := p.Validate()
			if (err == nil) != c.ok {
				t.Errorf("%s %d-of-%d: err=%v, want ok=%v", group, c.threshold, c.members, err, c.ok)
			}
		}
	}
}

func TestValidateRules(t *testing.T) {
	ks := newKeys(t, 4)
	tests := []struct {
		name   string
		mutate func(p *Policy)
		ok     bool
	}{
		{"baseline", func(p *Policy) {}, true},
		{"empty maintainers threshold 0", func(p *Policy) { p.Maintainers = Group{} }, true},
		{"empty maintainers threshold 1", func(p *Policy) { p.Maintainers = Group{Threshold: 1} }, false},
		{"zero admins", func(p *Policy) { p.Admins = Group{Threshold: 0} }, false},
		{"zero admins threshold 1", func(p *Policy) { p.Admins = Group{Threshold: 1} }, false},
		{"version 0", func(p *Policy) { p.Version = 0 }, false},
		{"version 2", func(p *Policy) { p.Version = 2 }, false},
		{"empty branch", func(p *Policy) { p.Branch = "" }, false},
		{"branch with space", func(p *Policy) { p.Branch = "my branch" }, false},
		{"branch with ..", func(p *Policy) { p.Branch = "a..b" }, false},
		{"branch ending .lock", func(p *Policy) { p.Branch = "x.lock" }, false},
		{"branch leading dash", func(p *Policy) { p.Branch = "-x" }, false},
		{"branch with slash", func(p *Policy) { p.Branch = "release/1.0" }, true},
		{"branch trailing slash", func(p *Policy) { p.Branch = "release/" }, false},
		{"duplicate admin key", func(p *Policy) {
			p.Admins.Members = append(p.Admins.Members, Member{Name: "dup", Key: p.Admins.Members[0].Key + " some comment"})
			p.Admins.Threshold = 2
		}, false},
		{"duplicate reader key", func(p *Policy) {
			p.Readers = members("r", ks[1], ks[1])
		}, false},
		{"duplicate maintainer key", func(p *Policy) {
			p.Maintainers = Group{Threshold: 2, Members: members("m", ks[1], ks[1])}
		}, false},
		{"same key in admins and maintainers", func(p *Policy) {
			p.Maintainers = Group{Threshold: 1, Members: members("m", ks[0])}
		}, true},
		{"same key in admins and readers", func(p *Policy) { p.Readers = members("r", ks[0]) }, true},
		{"empty name", func(p *Policy) { p.Admins.Members[0].Name = "" }, false},
		{"blank name", func(p *Policy) { p.Admins.Members[0].Name = "  " }, false},
		{"bad key", func(p *Policy) { p.Admins.Members[0].Key = "ssh-ed25519 notbase64!!" }, false},
		{"empty key", func(p *Policy) { p.Readers = []Member{{Name: "x"}} }, false},
		{"key with options", func(p *Policy) { p.Readers = []Member{{Name: "x", Key: "no-pty " + ks[1].line}} }, false},
		{"key with comment", func(p *Policy) { p.Readers = []Member{{Name: "x", Key: ks[1].line + " x@host"}} }, true},
		{"two lines", func(p *Policy) { p.Readers = []Member{{Name: "x", Key: ks[1].line + "\n" + ks[2].line}} }, false},
		{"reader bad key", func(p *Policy) { p.Readers = []Member{{Name: "x", Key: "garbage"}} }, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := base(ks[:1])
			tc.mutate(p)
			err := p.Validate()
			if (err == nil) != tc.ok {
				t.Fatalf("err=%v, want ok=%v", err, tc.ok)
			}
		})
	}
}

func TestParseStrict(t *testing.T) {
	ks := newKeys(t, 2)
	good := func() map[string]any {
		return map[string]any{
			"version": 1, "branch": "main",
			"admins":      map[string]any{"threshold": 1, "members": []any{map[string]any{"name": "a", "key": ks[0].line}}},
			"maintainers": map[string]any{"threshold": 0, "members": []any{}},
			"readers":     []any{map[string]any{"name": "r", "key": ks[1].line + " comment"}},
		}
	}
	enc := func(v any) []byte {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}

	p, err := Parse(enc(good()))
	if err != nil {
		t.Fatal(err)
	}
	if p.Readers[0].Key != ks[1].line {
		t.Errorf("key not normalised: %q", p.Readers[0].Key)
	}

	bad := map[string][]byte{
		"unknown top field": enc(func() any { m := good(); m["extra"] = 1; return m }()),
		"unknown member field": enc(func() any {
			m := good()
			m["readers"] = []any{map[string]any{"name": "r", "key": ks[1].line, "role": "x"}}
			return m
		}()),
		"unknown group field": enc(func() any {
			m := good()
			m["admins"].(map[string]any)["quorum"] = 1
			return m
		}()),
		"trailing garbage": append(enc(good()), []byte(" x")...),
		"second document":  append(enc(good()), enc(good())...),
		"not json":         []byte("nope"),
		"empty":            nil,
		"wrong type":       []byte(`{"version":"1"}`),
		"missing version":  []byte(`{"branch":"main"}`),
		"null document":    []byte(`null`),
		"invalid after ok": enc(func() any { m := good(); m["version"] = 3; return m }()),
	}
	for name, data := range bad {
		if _, err := Parse(data); err == nil {
			t.Errorf("%s: Parse succeeded", name)
		}
	}

	// Trailing whitespace is fine.
	if _, err := Parse(append(enc(good()), '\n', ' ')); err != nil {
		t.Errorf("trailing whitespace: %v", err)
	}
}

func TestMarshalRoundTripStable(t *testing.T) {
	ks := newKeys(t, 5)
	p := base(ks[:2])
	p.Admins.Threshold = 2
	p.Admins.Members[0].Key += " carol@laptop"
	p.Maintainers = Group{Threshold: 2, Members: members("m", ks[2], ks[3], ks[0])}
	p.Readers = members("r", ks[4])

	b1, err := p.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasSuffix(b1, []byte("}\n")) || bytes.HasSuffix(b1, []byte("\n\n")) {
		t.Errorf("want exactly one trailing newline: %q", b1[len(b1)-3:])
	}
	if !bytes.Contains(b1, []byte("\n  \"version\": 1,")) {
		t.Errorf("not 2-space indented:\n%s", b1)
	}
	if bytes.Contains(b1, []byte("carol@laptop")) {
		t.Error("comment not stripped")
	}
	q, err := Parse(b1)
	if err != nil {
		t.Fatalf("Parse(Marshal(p)): %v", err)
	}
	b2, err := q.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b1, b2) {
		t.Errorf("not byte-stable:\n%s\n---\n%s", b1, b2)
	}
	if p.Admins.Members[0].Key == q.Admins.Members[0].Key {
		t.Error("Marshal must not mutate its receiver's keys")
	}
}

func TestMarshalEmptyListsAreArrays(t *testing.T) {
	p := base(newKeys(t, 1))
	b, err := p.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "null") {
		t.Errorf("null in output:\n%s", b)
	}
	if _, err := Parse(b); err != nil {
		t.Fatal(err)
	}
}

func TestAuthorise(t *testing.T) {
	a := newKeys(t, 3)
	m := newKeys(t, 3)
	stranger := newKey(t)
	p := base(a)
	p.Admins.Threshold = 2
	p.Maintainers = Group{Threshold: 2, Members: members("m", m...)}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name    string
		fps     []string
		changed bool
		want    Class
	}{
		{"nothing", nil, false, ClassNone},
		{"one admin", []string{a[0].fp}, false, ClassNone},
		{"two admins", []string{a[0].fp, a[1].fp}, false, ClassAdmins},
		{"two admins, policy changed", []string{a[0].fp, a[1].fp}, true, ClassAdmins},
		{"duplicate admin does not count twice", []string{a[0].fp, a[0].fp, a[0].fp}, false, ClassNone},
		{"duplicate maintainer does not count twice", []string{m[0].fp, m[0].fp}, false, ClassNone},
		{"two maintainers", []string{m[0].fp, m[1].fp}, false, ClassMaintainers},
		{"two maintainers, policy changed", []string{m[0].fp, m[1].fp}, true, ClassNone},
		{"strangers do not count", []string{stranger.fp, stranger.fp, m[0].fp}, false, ClassNone},
		{"admin plus maintainer is not enough for either", []string{a[0].fp, m[0].fp}, false, ClassNone},
		{"admins beat maintainers", []string{a[0].fp, a[1].fp, m[0].fp, m[1].fp}, false, ClassAdmins},
	}
	for _, c := range cases {
		if got := p.Authorise(c.fps, c.changed); got != c.want {
			t.Errorf("%s: got %d, want %d", c.name, got, c.want)
		}
	}

	// Same key in both groups counts for each group independently.
	both := base(a[:1])
	both.Maintainers = Group{Threshold: 1, Members: members("m", a[0])}
	if got := both.Authorise([]string{a[0].fp}, false); got != ClassAdmins {
		t.Errorf("shared key: got %d, want admins", got)
	}

	// Empty maintainers authorise nothing.
	none := base(a[:1])
	none.Admins.Threshold = 1
	if got := none.Authorise([]string{m[0].fp}, false); got != ClassNone {
		t.Errorf("empty maintainers: got %d", got)
	}
}

func TestClassOrder(t *testing.T) {
	if !(ClassAdmins > ClassMaintainers && ClassMaintainers > ClassNone) {
		t.Fatal("class constants are not ordered")
	}
}

func TestLookups(t *testing.T) {
	a, m, r, s := newKey(t), newKey(t), newKey(t), newKey(t)
	p := base([]testKey{a})
	p.Maintainers = Group{Threshold: 1, Members: members("m", m, a)}
	p.Readers = members("r", r, m)
	p.Maintainers.Threshold = 2

	for _, k := range []testKey{a, m, r} {
		if !p.CanFetch(k.fp) {
			t.Errorf("CanFetch(%s) = false", k.fp)
		}
	}
	if p.CanFetch(s.fp) || p.CanFetch("") {
		t.Error("stranger can fetch")
	}
	if got := p.NameOf(a.fp); got != "a0" {
		t.Errorf("NameOf(admin) = %q", got)
	}
	if got := p.NameOf(r.fp); got != "r0" {
		t.Errorf("NameOf(reader) = %q", got)
	}
	if got := p.NameOf(s.fp); got != "" {
		t.Errorf("NameOf(stranger) = %q", got)
	}
	keys := p.Keys()
	if len(keys) != 3 {
		t.Fatalf("Keys() has %d entries, want 3 distinct", len(keys))
	}
	for i, k := range []testKey{a, m, r} {
		if identity.Fingerprint(keys[i]) != k.fp {
			t.Errorf("Keys()[%d] out of order", i)
		}
	}
}
