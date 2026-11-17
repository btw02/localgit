// Package gitx runs the system git binary for one repository.
//
// Two environments are used. Run and RunInput are for plumbing whose output
// is parsed: C locale, no pager, no prompts, no replace objects. RunUser keeps
// the user's own locale and configuration for commands that create commits or
// touch the work tree, so identity, signing settings and hooks apply as usual.
// Both drop variables that would point git at another repository.
package gitx

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

// ZeroOID is the sha1 null object id; as an expected old value it means
// "the ref must not exist".
const ZeroOID = "0000000000000000000000000000000000000000"

// IsOID reports whether s is a full sha1 object id in lowercase hex.
func IsOID(s string) bool { return isLowerHex(s, 40) }

// IsFingerprint reports whether s is a 64-char lowercase hex key fingerprint.
func IsFingerprint(s string) bool { return isLowerHex(s, 64) }

func isLowerHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// Git runs git with its working directory set to one repository.
type Git struct {
	dir string
}

// New returns a runner for the repository at dir.
func New(dir string) *Git { return &Git{dir: dir} }

// Dir returns the directory git runs in.
func (g *Git) Dir() string { return g.dir }

// Error is a git command that exited with a non-zero status.
type Error struct {
	Args     []string
	ExitCode int
	Stderr   string
}

func (e *Error) Error() string {
	msg := strings.TrimSpace(e.Stderr)
	if msg == "" {
		msg = "exit status " + strconv.Itoa(e.ExitCode)
	}
	return fmt.Sprintf("git %s: %s", strings.Join(e.Args, " "), msg)
}

// ExitCode returns the exit status carried by a git *Error, or -1.
func ExitCode(err error) int {
	var ge *Error
	if errors.As(err, &ge) {
		return ge.ExitCode
	}
	return -1
}

// Run runs a parsing-safe git command and returns stdout without the final
// newline.
func (g *Git) Run(args ...string) (string, error) {
	return g.run(stableEnv(), nil, args)
}

// RunInput is Run with stdin.
func (g *Git) RunInput(stdin []byte, args ...string) (string, error) {
	return g.run(stableEnv(), stdin, args)
}

// RunUser runs git with the user's own locale and configuration (identity,
// signing, hooks). stdin may be nil.
func (g *Git) RunUser(stdin []byte, args ...string) (string, error) {
	return g.run(userEnv(), stdin, args)
}

func (g *Git) run(env []string, stdin []byte, args []string) (string, error) {
	cmd := exec.Command("git", args...)
	cmd.Dir = g.dir
	cmd.Env = env
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return strings.TrimSuffix(stdout.String(), "\n"), &Error{Args: args, ExitCode: ee.ExitCode(), Stderr: stderr.String()}
		}
		return "", fmt.Errorf("run git %s: %w", strings.Join(args, " "), err)
	}
	return strings.TrimSuffix(stdout.String(), "\n"), nil
}

// RefOp is one step of an atomic ref transaction.
//   - New set: update the ref to New. Old "" skips the check, ZeroOID means
//     the ref must not exist yet, anything else must be the current value.
//   - New empty and Verify false: delete the ref, which must be at Old.
//   - Verify: only check that the ref is at Old (ZeroOID: absent).
type RefOp struct {
	Ref, New, Old string
	Verify        bool
}

// UpdateRefs applies ops in one `git update-ref --stdin` transaction: either
// every op is applied or none is.
func (g *Git) UpdateRefs(msg string, ops []RefOp) error {
	if len(ops) == 0 {
		return nil
	}
	var b bytes.Buffer
	for _, op := range ops {
		if op.Ref == "" || strings.ContainsRune(op.Ref, 0) {
			return fmt.Errorf("update refs: bad ref name %q", op.Ref)
		}
		switch {
		case op.Verify:
			fmt.Fprintf(&b, "verify %s\x00%s\x00", op.Ref, op.Old)
		case op.New != "":
			fmt.Fprintf(&b, "update %s\x00%s\x00%s\x00", op.Ref, op.New, op.Old)
		default:
			if op.Old == "" {
				return fmt.Errorf("update refs: delete of %s needs the expected old value", op.Ref)
			}
			fmt.Fprintf(&b, "delete %s\x00%s\x00", op.Ref, op.Old)
		}
	}
	_, err := g.RunInput(b.Bytes(), "update-ref", "--no-deref", "-m", msg, "-z", "--stdin")
	return err
}

// repoLocationVars would make git act on another repository than its working
// directory (they are set, for example, while a git hook runs), or, for the
// graft and shallow files, change the parents git reports.
var repoLocationVars = map[string]bool{
	"GIT_DIR": true, "GIT_WORK_TREE": true, "GIT_COMMON_DIR": true,
	"GIT_INDEX_FILE": true, "GIT_OBJECT_DIRECTORY": true,
	"GIT_ALTERNATE_OBJECT_DIRECTORIES": true, "GIT_NAMESPACE": true,
	"GIT_PREFIX": true, "GIT_GRAFT_FILE": true, "GIT_SHALLOW_FILE": true,
}

func filteredEnv(drop func(key string) bool) []string {
	env := os.Environ()
	out := make([]string, 0, len(env)+8)
	for _, kv := range env {
		k, _, _ := strings.Cut(kv, "=")
		if !repoLocationVars[k] && !drop(k) {
			out = append(out, kv)
		}
	}
	return out
}

func userEnv() []string {
	env := filteredEnv(func(k string) bool {
		return k == "GIT_NO_REPLACE_OBJECTS" || k == "GIT_TERMINAL_PROMPT" || k == "GIT_NO_LAZY_FETCH"
	})
	return append(env, "GIT_NO_REPLACE_OBJECTS=1", "GIT_TERMINAL_PROMPT=0", "GIT_NO_LAZY_FETCH=1")
}

func stableEnv() []string {
	env := filteredEnv(func(k string) bool {
		switch k {
		case "LANG", "LANGUAGE", "GIT_PAGER", "PAGER", "GIT_NO_REPLACE_OBJECTS",
			"GIT_TERMINAL_PROMPT", "GIT_OPTIONAL_LOCKS", "GIT_NO_LAZY_FETCH":
			return true
		}
		return strings.HasPrefix(k, "LC_")
	})
	return append(env,
		"LC_ALL=C", "GIT_PAGER=cat", "PAGER=cat",
		"GIT_NO_REPLACE_OBJECTS=1", "GIT_TERMINAL_PROMPT=0", "GIT_OPTIONAL_LOCKS=0", "GIT_NO_LAZY_FETCH=1",
	)
}

// Object is one object read from the object database.
type Object struct {
	Type string // "commit", "tree", "blob" or "tag"
	Data []byte
}

var (
	// ErrMissing: the object is not in the repository.
	ErrMissing = errors.New("object not found")
	// ErrTooLarge: the object exceeds the size the caller accepts.
	ErrTooLarge = errors.New("object too large")
)

// Batch reads objects through one long-running `git cat-file --batch`.
// It is not safe for concurrent use.
type Batch struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	w      *bufio.Writer
	r      *bufio.Reader
	stderr bytes.Buffer
	broken error
}

// NewBatch starts git cat-file --batch.
func (g *Git) NewBatch() (*Batch, error) {
	cmd := exec.Command("git", "cat-file", "--batch")
	cmd.Dir = g.dir
	cmd.Env = stableEnv()
	b := &Batch{cmd: cmd}
	cmd.Stderr = &b.stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("cat-file: %w", err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("cat-file: %w", err)
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start git cat-file: %w", err)
	}
	b.stdin, b.w, b.r = in, bufio.NewWriter(in), bufio.NewReaderSize(out, 64<<10)
	return b, nil
}

// Get returns the object with the given full id. Objects larger than maxSize
// are skipped and reported as ErrTooLarge, so an oversized object from an
// untrusted peer costs time but not memory.
func (b *Batch) Get(oid string, maxSize int64) (Object, error) {
	if b.broken != nil {
		return Object{}, b.broken
	}
	if !IsOID(oid) {
		return Object{}, fmt.Errorf("cat-file: %q is not a full object id", oid)
	}
	obj, err := b.get(oid, maxSize)
	if err != nil && !errors.Is(err, ErrMissing) && !errors.Is(err, ErrTooLarge) {
		b.broken = err
	}
	return obj, err
}

func (b *Batch) get(oid string, maxSize int64) (Object, error) {
	if _, err := b.w.WriteString(oid + "\n"); err != nil {
		return Object{}, b.fail(err)
	}
	if err := b.w.Flush(); err != nil {
		return Object{}, b.fail(err)
	}
	header, err := b.r.ReadString('\n')
	if err != nil {
		return Object{}, b.fail(err)
	}
	f := strings.Fields(header)
	if len(f) == 2 && f[0] == oid && f[1] == "missing" {
		return Object{}, fmt.Errorf("%s: %w", oid, ErrMissing)
	}
	if len(f) != 3 || f[0] != oid {
		return Object{}, fmt.Errorf("cat-file: unexpected reply %q", header)
	}
	size, err := strconv.ParseInt(f[2], 10, 64)
	if err != nil || size < 0 {
		return Object{}, fmt.Errorf("cat-file: bad size in %q", header)
	}
	if size > maxSize {
		if _, err := io.CopyN(io.Discard, b.r, size+1); err != nil {
			return Object{}, b.fail(err)
		}
		return Object{}, fmt.Errorf("%s is a %s of %d bytes, limit %d: %w", oid, f[1], size, maxSize, ErrTooLarge)
	}
	data := make([]byte, size+1)
	if _, err := io.ReadFull(b.r, data); err != nil {
		return Object{}, b.fail(err)
	}
	if data[size] != '\n' {
		return Object{}, errors.New("cat-file: object not followed by a newline")
	}
	return Object{Type: f[1], Data: data[:size]}, nil
}

func (b *Batch) fail(err error) error {
	return fmt.Errorf("cat-file: %w: %s", err, strings.TrimSpace(b.stderr.String()))
}

// Close stops the cat-file process. After a protocol error git may be blocked
// writing output nobody reads, so it is killed instead of waited for.
func (b *Batch) Close() error {
	b.stdin.Close()
	if b.broken != nil {
		b.cmd.Process.Kill()
		b.cmd.Wait()
		return nil
	}
	if err := b.cmd.Wait(); err != nil {
		return fmt.Errorf("cat-file: %w: %s", err, strings.TrimSpace(b.stderr.String()))
	}
	return nil
}
