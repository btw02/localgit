package chain

import (
	"bytes"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/btw02/localgit/internal/gitx"
	"github.com/btw02/localgit/internal/policy"
)

// Size limits for objects read from the repository. Objects may come from an
// untrusted peer, so nothing is read into memory without a bound.
const (
	maxCommitSize = 16 << 20
	maxTreeSize   = 64 << 20
	maxPolicySize = 1 << 20
	maxTagSize    = 1 << 20
)

// view reads and caches objects for one operation. Errors caused by the
// content of objects are returned to the caller as ordinary errors; an I/O
// failure of cat-file is also kept in fatal so that no decision is ever
// applied on the basis of a partly failed read.
type view struct {
	r        *Repo
	cat      *gitx.Batch
	fatal    error
	commits  map[string]commitResult
	policies map[string]policyResult // by commit
	blobs    map[string]policyResult // by policy blob
	checked  map[string]error        // approval checks by tag+commit+fingerprint
	members  map[*policy.Policy]map[string]bool
}

type commitInfo struct {
	tree    string
	parents []string
	subject string
}

type commitResult struct {
	c   *commitInfo
	err error
}

type policyResult struct {
	pol  *policy.Policy
	blob string
	err  error
}

func (r *Repo) newView() (*view, error) {
	cat, err := r.git.NewBatch()
	if err != nil {
		return nil, err
	}
	return &view{
		r: r, cat: cat,
		commits:  map[string]commitResult{},
		policies: map[string]policyResult{},
		blobs:    map[string]policyResult{},
		checked:  map[string]error{},
		members:  map[*policy.Policy]map[string]bool{},
	}, nil
}

func (v *view) close() { v.cat.Close() }

// get reads an object of the wanted type. A missing, oversized or mistyped
// object is an input error; anything else is fatal.
func (v *view) get(oid, typ string, max int64) ([]byte, error) {
	obj, err := v.cat.Get(oid, max)
	if err != nil {
		if errors.Is(err, gitx.ErrMissing) {
			return nil, fmt.Errorf("%s %s is not in the repository", typ, short(oid))
		}
		if errors.Is(err, gitx.ErrTooLarge) {
			return nil, err
		}
		if v.fatal == nil {
			v.fatal = err
		}
		return nil, err
	}
	if obj.Type != typ {
		return nil, fmt.Errorf("%s is a %s, not a %s", short(oid), obj.Type, typ)
	}
	return obj.Data, nil
}

func (v *view) commit(oid string) (*commitInfo, error) {
	if res, ok := v.commits[oid]; ok {
		return res.c, res.err
	}
	data, err := v.get(oid, "commit", maxCommitSize)
	var c *commitInfo
	if err == nil {
		c, err = parseCommit(data)
		if err != nil {
			err = fmt.Errorf("commit %s: %w", short(oid), err)
		}
	}
	v.commits[oid] = commitResult{c, err}
	return c, err
}

// parseCommit reads the tree and parent headers the way git does: "tree" is
// the first line and the parents follow it directly.
func parseCommit(data []byte) (*commitInfo, error) {
	head, msg, _ := bytes.Cut(data, []byte("\n\n"))
	lines := strings.Split(string(head), "\n")
	tree, ok := strings.CutPrefix(lines[0], "tree ")
	if !ok || !gitx.IsOID(tree) {
		return nil, errors.New("malformed tree header")
	}
	c := &commitInfo{tree: tree}
	for _, l := range lines[1:] {
		p, ok := strings.CutPrefix(l, "parent ")
		if !ok {
			break
		}
		if !gitx.IsOID(p) {
			return nil, errors.New("malformed parent header")
		}
		c.parents = append(c.parents, p)
	}
	subject, _, _ := bytes.Cut(msg, []byte("\n"))
	c.subject = string(subject)
	return c, nil
}

func (c *commitInfo) firstParent() string {
	if len(c.parents) == 0 {
		return ""
	}
	return c.parents[0]
}

// treeEntry finds the single entry called name in a raw tree object.
func treeEntry(data []byte, name string) (mode uint64, oid string, err error) {
	found := false
	for len(data) > 0 {
		sp := bytes.IndexByte(data, ' ')
		nul := bytes.IndexByte(data, 0)
		if sp < 0 || nul < sp || len(data) < nul+21 {
			return 0, "", errors.New("malformed tree")
		}
		if string(data[sp+1:nul]) == name {
			if found {
				return 0, "", fmt.Errorf("tree has more than one entry %q", name)
			}
			found = true
			mode, err = strconv.ParseUint(string(data[:sp]), 8, 32)
			if err != nil {
				return 0, "", errors.New("malformed tree entry mode")
			}
			oid = fmt.Sprintf("%x", data[nul+1:nul+21])
		}
		data = data[nul+21:]
	}
	if !found {
		return 0, "", errMissingEntry
	}
	return mode, oid, nil
}

var errMissingEntry = errors.New("no such entry")

// policyAt returns the policy file of a commit. The file must be a regular
// file at .localgit/policy.json and must parse as a valid policy.
func (v *view) policyAt(commit string) policyResult {
	if res, ok := v.policies[commit]; ok {
		return res
	}
	res := v.readPolicy(commit)
	v.policies[commit] = res
	return res
}

func (v *view) readPolicy(commit string) policyResult {
	c, err := v.commit(commit)
	if err != nil {
		return policyResult{err: err}
	}
	dir, file, _ := strings.Cut(policy.Path, "/")
	root, err := v.get(c.tree, "tree", maxTreeSize)
	if err != nil {
		return policyResult{err: err}
	}
	mode, sub, err := treeEntry(root, dir)
	if errors.Is(err, errMissingEntry) {
		return policyResult{err: fmt.Errorf("%s is missing", policy.Path)}
	}
	if err != nil {
		return policyResult{err: err}
	}
	if mode != 0o40000 {
		return policyResult{err: fmt.Errorf("%s is not a directory", dir)}
	}
	subTree, err := v.get(sub, "tree", maxTreeSize)
	if err != nil {
		return policyResult{err: err}
	}
	mode, blob, err := treeEntry(subTree, file)
	if errors.Is(err, errMissingEntry) {
		return policyResult{err: fmt.Errorf("%s is missing", policy.Path)}
	}
	if err != nil {
		return policyResult{err: err}
	}
	if mode&0o170000 != 0o100000 {
		return policyResult{err: fmt.Errorf("%s is not a regular file", policy.Path)}
	}
	if res, ok := v.blobs[blob]; ok {
		return res
	}
	res := policyResult{blob: blob}
	data, err := v.get(blob, "blob", maxPolicySize)
	if err == nil {
		res.pol, err = policy.Parse(data)
	}
	res.err = err
	v.blobs[blob] = res
	return res
}
