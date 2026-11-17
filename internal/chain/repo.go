// Package chain decides what the protected branch is: it verifies signed
// approvals against the in-repo policy, moves refs/localgit/main through
// valid steps only, and keeps exactly the refs that justify it.
package chain

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/btw02/localgit/internal/gitx"
	"github.com/btw02/localgit/internal/identity"
	"github.com/btw02/localgit/internal/policy"
)

const (
	cfgGenesis = "localgit.genesis"
	cfgKey     = "localgit.key"
)

// ErrNoGenesis is returned by Reconcile on a joined repository that does not
// have the genesis commit yet (nothing has been fetched from a peer).
var ErrNoGenesis = errors.New("the genesis commit is not in this repository yet")

// Repo is a localgit repository. Its methods are safe for concurrent use;
// separate processes are kept consistent by compare-and-swap ref updates.
type Repo struct {
	dir     string
	git     *gitx.Git
	genesis string

	mu    sync.Mutex
	chain *chainIndex // last chain computed, reused while the tip is unchanged
}

// Open opens the localgit repository whose work tree contains dir.
func Open(dir string) (*Repo, error) {
	r, err := openGit(dir)
	if err != nil {
		return nil, err
	}
	g, err := r.configGenesis()
	if err != nil {
		return nil, err
	}
	if g == "" {
		return nil, fmt.Errorf("%s is not a localgit repository (no %s); run init or join first", r.dir, cfgGenesis)
	}
	r.genesis = g
	return r, nil
}

func openGit(dir string) (*Repo, error) {
	top, err := gitx.New(dir).Run("rev-parse", "--show-toplevel")
	if err != nil {
		return nil, fmt.Errorf("%s is not inside a git work tree: %w", dir, err)
	}
	g := gitx.New(top)
	format, err := g.Run("rev-parse", "--show-object-format")
	if err != nil {
		return nil, fmt.Errorf("read object format: %w", err)
	}
	if format != "sha1" {
		return nil, fmt.Errorf("%s uses %s object ids; localgit supports only sha1 repositories", top, format)
	}
	return &Repo{dir: top, git: g}, nil
}

func (r *Repo) configGenesis() (string, error) {
	g, err := r.git.Run("config", "--local", "--get", cfgGenesis)
	if gitx.ExitCode(err) == 1 {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("read %s: %w", cfgGenesis, err)
	}
	if !gitx.IsOID(g) {
		return "", fmt.Errorf("%s is %q, not a sha1 commit id", cfgGenesis, g)
	}
	return g, nil
}

// Init turns the repository containing dir into a localgit repository with
// one admin (adminName with id's key). It commits .localgit/policy.json alone
// with an ordinary git commit, so the user's hooks run; that commit is the
// genesis.
func Init(dir string, id *identity.Identity, adminName string) (*Repo, error) {
	if id == nil || id.Signer == nil {
		return nil, errors.New("init: no identity")
	}
	r, err := openGit(dir)
	if err != nil {
		return nil, err
	}
	if g, err := r.configGenesis(); err != nil {
		return nil, err
	} else if g != "" {
		return nil, fmt.Errorf("init: %s is already a localgit repository (genesis %s)", r.dir, g)
	}
	head, err := r.git.Run("symbolic-ref", "-q", "HEAD")
	branch, ok := strings.CutPrefix(head, "refs/heads/")
	if err != nil || !ok {
		return nil, errors.New("init: HEAD is not on a branch; check out the branch to protect first")
	}
	pol := &policy.Policy{
		Version:     1,
		Branch:      branch,
		Admins:      policy.Group{Threshold: 1, Members: []policy.Member{{Name: adminName, Key: id.AuthorizedKey()}}},
		Maintainers: policy.Group{Members: []policy.Member{}},
		Readers:     []policy.Member{},
	}
	data, err := pol.Marshal()
	if err == nil {
		_, err = policy.Parse(data)
	}
	if err != nil {
		return nil, fmt.Errorf("init: %w", err)
	}
	if err := r.refuseExistingPolicy(); err != nil {
		return nil, err
	}
	staged, err := r.git.Run("diff", "--cached", "--name-only", "-z")
	if err != nil {
		return nil, fmt.Errorf("init: check the index: %w", err)
	}
	if staged != "" {
		return nil, errors.New("init: other changes are staged; commit or unstage them first")
	}
	before, err := r.git.Run("rev-parse", "-q", "--verify", "HEAD")
	if err != nil && gitx.ExitCode(err) != 1 {
		return nil, fmt.Errorf("init: read HEAD: %w", err)
	}

	path := filepath.Join(r.dir, filepath.FromSlash(policy.Path))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, fmt.Errorf("init: %w", err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		return nil, fmt.Errorf("init: %w", err)
	}
	if _, err := r.git.RunUser(nil, "add", "--force", "--", policy.Path); err != nil {
		r.undoInit(path)
		return nil, fmt.Errorf("init: %w", err)
	}
	if _, err := r.git.RunUser(nil, "commit", "-q", "-m", "localgit: add policy"); err != nil {
		r.undoInit(path)
		return nil, fmt.Errorf("init: commit the policy file: %w", err)
	}
	genesis, err := r.git.Run("rev-parse", "--verify", "HEAD")
	if err != nil {
		return nil, fmt.Errorf("init: read the new commit: %w", err)
	}
	if err := r.checkGenesis(genesis, before, data); err != nil {
		return nil, fmt.Errorf("init: %w", err)
	}
	if err := r.git.UpdateRefs("localgit init", []gitx.RefOp{{Ref: mainRef, New: genesis, Old: gitx.ZeroOID}}); err != nil {
		return nil, fmt.Errorf("init: %w", err)
	}
	if err := r.setConfig(genesis, id); err != nil {
		return nil, fmt.Errorf("init: %w", err)
	}
	r.genesis = genesis
	return r, nil
}

func (r *Repo) refuseExistingPolicy() error {
	exists := fmt.Errorf("init: %s already exists; this repository already has a policy", policy.Path)
	if _, err := os.Lstat(filepath.Join(r.dir, filepath.FromSlash(policy.Path))); err == nil {
		return exists
	}
	out, err := r.git.Run("ls-files", "-z", "--", policy.Path)
	if err != nil {
		return fmt.Errorf("init: %w", err)
	}
	if out != "" {
		return exists
	}
	if _, err := r.git.Run("cat-file", "-e", "HEAD:"+policy.Path); err == nil {
		return exists
	}
	return nil
}

// undoInit removes the policy file again after a failed commit (for example
// a hook refused it), so that init can simply be run again.
func (r *Repo) undoInit(path string) {
	r.git.Run("rm", "--cached", "-q", "--ignore-unmatch", "--", policy.Path)
	os.Remove(path)
	os.Remove(filepath.Dir(path))
}

// checkGenesis makes sure the commit git just made is a child of the old HEAD
// and carries exactly the policy we wrote (a clean filter could change it).
func (r *Repo) checkGenesis(genesis, before string, data []byte) error {
	r.genesis = genesis
	v, err := r.newView()
	if err != nil {
		return err
	}
	defer v.close()
	c, err := v.commit(genesis)
	if err != nil {
		return err
	}
	if c.firstParent() != before {
		return fmt.Errorf("HEAD moved unexpectedly while committing (now %s)", genesis)
	}
	res := v.policyAt(genesis)
	if res.err != nil {
		return fmt.Errorf("the committed policy is not valid: %w", res.err)
	}
	if got, err := res.pol.Marshal(); err != nil || !bytes.Equal(got, data) {
		return errors.New("the committed policy differs from the one written (check git attributes/filters)")
	}
	return nil
}

func (r *Repo) setConfig(genesis string, id *identity.Identity) error {
	if id.KeyPath != "" {
		if _, err := r.git.Run("config", "--local", cfgKey, id.KeyPath); err != nil {
			return err
		}
	}
	// The genesis is written last: it is what marks the repository as set up.
	_, err := r.git.Run("config", "--local", cfgGenesis, genesis)
	return err
}

// Join prepares a repository to follow the chain that starts at genesis (the
// repository id, obtained out of band). It has no tip until the first
// Reconcile over data fetched from a peer.
func Join(dir, genesis string, id *identity.Identity) (*Repo, error) {
	if id == nil || id.Signer == nil {
		return nil, errors.New("join: no identity")
	}
	genesis = strings.ToLower(strings.TrimSpace(genesis))
	if !gitx.IsOID(genesis) {
		return nil, fmt.Errorf("join: %q is not a full sha1 commit id", genesis)
	}
	r, err := openGit(dir)
	if err != nil {
		return nil, err
	}
	switch g, err := r.configGenesis(); {
	case err != nil:
		return nil, err
	case g == genesis:
		r.genesis = g
		return r, nil
	case g != "":
		return nil, fmt.Errorf("join: %s already follows genesis %s", r.dir, g)
	}
	if tip, err := r.Tip(); err != nil {
		return nil, err
	} else if tip != "" {
		return nil, fmt.Errorf("join: %s already exists", mainRef)
	}
	if err := r.setConfig(genesis, id); err != nil {
		return nil, fmt.Errorf("join: %w", err)
	}
	r.genesis = genesis
	return r, nil
}

// Dir returns the top-level directory of the work tree.
func (r *Repo) Dir() string { return r.dir }

// Genesis returns the genesis commit id, which is the repository id.
func (r *Repo) Genesis() string { return r.genesis }

// Tip returns refs/localgit/main, or "" before the first Reconcile after Join.
func (r *Repo) Tip() (string, error) {
	out, err := r.git.Run("for-each-ref", "--format=%(objectname) %(refname)", mainRef)
	if err != nil {
		return "", fmt.Errorf("read %s: %w", mainRef, err)
	}
	for _, line := range strings.Split(out, "\n") {
		if oid, name, _ := strings.Cut(line, " "); name == mainRef && gitx.IsOID(oid) {
			return oid, nil
		}
	}
	return "", nil
}

// Policy returns the policy at the tip.
func (r *Repo) Policy() (*policy.Policy, error) {
	tip, err := r.Tip()
	if err != nil {
		return nil, err
	}
	if tip == "" {
		return nil, errors.New("no tip yet; reconcile with a peer first")
	}
	return r.PolicyAt(tip)
}

// PolicyAt returns the policy file of a commit (any revision git accepts).
func (r *Repo) PolicyAt(rev string) (*policy.Policy, error) {
	oid, err := r.resolveCommit(rev)
	if err != nil {
		return nil, err
	}
	v, err := r.newView()
	if err != nil {
		return nil, err
	}
	defer v.close()
	res := v.policyAt(oid)
	if res.err != nil {
		return nil, fmt.Errorf("policy at %s: %w", short(oid), res.err)
	}
	return res.pol, nil
}

// resolveCommit turns a user-given revision into a commit id.
func (r *Repo) resolveCommit(rev string) (string, error) {
	if rev == "" || strings.HasPrefix(rev, "-") || strings.ContainsAny(rev, "\x00\n") {
		return "", fmt.Errorf("invalid revision %q", rev)
	}
	out, err := r.git.Run("rev-parse", "-q", "--verify", rev+"^{commit}")
	if err != nil || !gitx.IsOID(out) {
		return "", fmt.Errorf("%q is not a commit in this repository", rev)
	}
	return out, nil
}

// isAncestor reports whether a is an ancestor of (or equal to) b.
func (r *Repo) isAncestor(a, b string) (bool, error) {
	_, err := r.git.Run("merge-base", "--is-ancestor", a, b)
	if err == nil {
		return true, nil
	}
	if gitx.ExitCode(err) == 1 {
		return false, nil
	}
	return false, err
}

// chainIndex is the chain from genesis to its tip, in order.
type chainIndex struct {
	list []string
	pos  map[string]int
}

func newChain(list []string) *chainIndex {
	c := &chainIndex{list: list, pos: make(map[string]int, len(list))}
	for i, o := range list {
		c.pos[o] = i
	}
	return c
}

func (c *chainIndex) tip() string { return c.list[len(c.list)-1] }

func (c *chainIndex) has(oid string) bool { _, ok := c.pos[oid]; return ok }

func (c *chainIndex) clone() *chainIndex {
	return newChain(append(make([]string, 0, len(c.list)+8), c.list...))
}

func (c *chainIndex) push(oid string) {
	c.pos[oid] = len(c.list)
	c.list = append(c.list, oid)
}

func (c *chainIndex) truncate(n int) {
	for _, o := range c.list[n:] {
		delete(c.pos, o)
	}
	c.list = c.list[:n]
}

// loadChain returns a private copy of the chain ending at tip. The previous
// result is reused when the tip has not moved, and extended when the tip has
// only moved forward, so a long chain is not walked on every reconcile.
func (r *Repo) loadChain(v *view, tip string) (*chainIndex, error) {
	if c := r.chain; c != nil {
		if c.tip() == tip {
			return c.clone(), nil
		}
		if more, err := r.firstParentPath(v, c.tip(), tip); err == nil {
			out := c.clone()
			for _, o := range more {
				out.push(o)
			}
			return out, nil
		}
	}
	if tip == r.genesis {
		return newChain([]string{tip}), nil
	}
	more, err := r.firstParentPath(v, r.genesis, tip)
	if err != nil {
		return nil, fmt.Errorf("%s (%s) does not descend from genesis along first parents; run verify: %w", mainRef, short(tip), err)
	}
	return newChain(append([]string{r.genesis}, more...)), nil
}

// firstParentPath returns the commits after from up to and including to, if
// to reaches from by following first parents.
func (r *Repo) firstParentPath(v *view, from, to string) ([]string, error) {
	out, err := r.git.Run("rev-list", "--first-parent", "--reverse", from+".."+to)
	if err != nil {
		return nil, err
	}
	if out == "" {
		return nil, errors.New("no commits in between")
	}
	list := strings.Split(out, "\n")
	for _, o := range list {
		if !gitx.IsOID(o) {
			return nil, fmt.Errorf("unexpected rev-list output %q", o)
		}
	}
	if list[len(list)-1] != to {
		return nil, errors.New("rev-list did not end at the tip")
	}
	c, err := v.commit(list[0])
	if err != nil {
		return nil, err
	}
	if c.firstParent() != from {
		return nil, fmt.Errorf("%s is not on a first-parent path from %s", short(to), short(from))
	}
	return list, nil
}
