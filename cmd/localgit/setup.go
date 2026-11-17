package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"syscall"
	"time"

	"github.com/btw02/localgit/internal/chain"
	"github.com/btw02/localgit/internal/gitx"
	"github.com/btw02/localgit/internal/identity"
	"github.com/btw02/localgit/internal/node"
	"golang.org/x/crypto/ssh"
)

func cmdKey(args []string) error {
	const usage = "[--key PATH]"
	fs := newFlags("key", usage)
	key := fs.String("key", "", "private key file")
	if _, err := parse(fs, usage, args, 0, 0); err != nil {
		return err
	}
	id, err := loadID(*key)
	if err != nil {
		return err
	}
	fmt.Printf("key file:    %s\n", id.KeyPath)
	fmt.Printf("fingerprint: %s\n", id.Fingerprint())
	fmt.Println("public key (send this line to the admin of the repository):")
	fmt.Println(id.AuthorizedKey())
	return nil
}

func cmdInit(args []string) error {
	const usage = "[--name NAME] [--key PATH]"
	fs := newFlags("init", usage)
	key := fs.String("key", "", "private key file")
	name := fs.String("name", "", "your name in the policy (default: git user.name, else your login)")
	if _, err := parse(fs, usage, args, 0, 0); err != nil {
		return err
	}
	id, err := loadID(*key)
	if err != nil {
		return err
	}
	if *name == "" {
		*name = defaultName()
	}
	repo, err := chain.Init(".", id, *name)
	if err != nil {
		return err
	}
	fmt.Printf("repository id: %s\n", repo.Genesis())
	fmt.Printf("You are the only admin, as %q. Next:\n", *name)
	fmt.Println("  1. Ask each colleague for the output of `localgit key`.")
	fmt.Println("  2. Add them with `localgit policy add`, commit on a branch, `localgit propose`, `localgit approve`.")
	fmt.Println("  3. `localgit invite` prints the command a colleague runs to clone; `localgit serve` shares the repository.")
	return nil
}

func defaultName() string {
	if n, err := gitx.New(".").Run("config", "--get", "user.name"); err == nil && n != "" {
		return n
	}
	if u, err := user.Current(); err == nil && u.Username != "" {
		return u.Username
	}
	return "admin"
}

func cmdInvite(args []string) error {
	const usage = "[--peer HOST:PORT]... [--key PATH]"
	fs := newFlags("invite", usage)
	key := fs.String("key", "", "private key file")
	var peers stringList
	fs.Var(&peers, "peer", "address colleagues can reach this machine at (repeatable)")
	if _, err := parse(fs, usage, args, 0, 0); err != nil {
		return err
	}
	n, err := openNode(*key)
	if err != nil {
		return err
	}
	cmd := fmt.Sprintf("localgit clone %s DIR --peer-key '%s'", n.Repo.Genesis(), n.ID.AuthorizedKey())
	for _, p := range peers {
		cmd += " --peer " + p
	}
	fmt.Println("A colleague clones with this command (replace DIR with a new directory):")
	fmt.Printf("\n  %s\n\n", cmd)
	if len(peers) == 0 {
		fmt.Println("Without --peer the clone looks for peers over mDNS. If your network blocks that,")
		fmt.Println("add `--peer HOST:PORT` with this machine's address and the port `localgit serve` prints.")
	}
	fmt.Println("Their key must be in the policy first (`localgit key` on their side, `localgit policy add` on yours,")
	fmt.Println("then propose and approve it), and `localgit serve` must be running here.")
	return nil
}

func cmdClone(args []string) error {
	const usage = "REPO-ID DIR --peer-key KEY [--peer HOST:PORT]... [--key PATH] [--wait 3s]"
	fs := newFlags("clone", usage)
	key := fs.String("key", "", "private key file")
	wait := fs.Duration("wait", 3*time.Second, "how long to look for peers over mDNS")
	var peers, peerKeys stringList
	fs.Var(&peers, "peer", "peer address host:port (repeatable); without it peers are discovered over mDNS")
	fs.Var(&peerKeys, "peer-key", "public key of a peer you trust, as the admin gave it (repeatable)")
	pos, err := parse(fs, usage, args, 2, 2)
	if err != nil {
		return err
	}
	genesis, dir := pos[0], pos[1]
	hostKeys, err := parseKeys(peerKeys)
	if err != nil {
		return err
	}
	if len(hostKeys) == 0 {
		return errors.New("clone needs --peer-key: the public key of a peer you trust (`localgit invite` prints it)")
	}
	id, err := loadID(*key)
	if err != nil {
		return err
	}
	dir, err = filepath.Abs(dir)
	if err != nil {
		return err
	}
	if err := prepareDir(dir); err != nil {
		return err
	}
	repo, err := chain.Join(dir, genesis, id)
	if err != nil {
		return err
	}
	n := &node.Node{Repo: repo, ID: id}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	targets := staticPeers(peers)
	if len(targets) == 0 {
		fmt.Println("looking for peers over mDNS...")
		if targets, err = n.Discover(ctx, *wait); err != nil {
			return err
		}
	}
	retry := fmt.Sprintf("cd %s && localgit sync --peer-key '%s' --peer HOST:PORT", dir, peerKeys[0])
	fail := func(err error) error {
		return fmt.Errorf("%w\n  %s is set up for repository %s but holds no data yet.\n"+
			"  Check that your key is in the policy, that the peer key is right and that the peer runs `localgit serve`; then run:\n  %s",
			err, dir, repo.Genesis(), retry)
	}
	if len(targets) == 0 {
		return fail(errors.New("no peer found (use --peer HOST:PORT if mDNS is blocked on your network)"))
	}
	rep, results, err := n.Sync(ctx, targets, hostKeys)
	printResults(results)
	if err != nil {
		return fail(err)
	}
	if err := repo.Verify(); err != nil {
		return fmt.Errorf("%w\n  the data fetched does not verify; %s was left as it is", err, dir)
	}
	fmt.Print(rep)
	fmt.Printf("cloned %s into %s; chain verified\n", repo.Genesis(), dir)
	return nil
}

// prepareDir creates dir, or accepts an existing empty one, and runs git init.
func prepareDir(dir string) error {
	entries, err := os.ReadDir(dir)
	switch {
	case err == nil && len(entries) > 0:
		return fmt.Errorf("%s is not empty", dir)
	case err != nil && !os.IsNotExist(err):
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if _, err := gitx.New(dir).RunUser(nil, "init", "-q"); err != nil {
		return err
	}
	return nil
}

func parseKeys(lines []string) ([]ssh.PublicKey, error) {
	var keys []ssh.PublicKey
	for _, l := range lines {
		k, err := identity.ParseAuthorizedKey(l)
		if err != nil {
			return nil, fmt.Errorf("--peer-key: %w", err)
		}
		keys = append(keys, k)
	}
	return keys, nil
}

func staticPeers(addrs []string) []node.PeerTarget {
	var out []node.PeerTarget
	for _, a := range addrs {
		out = append(out, node.PeerTarget{Name: a, Addrs: []string{a}})
	}
	return out
}

func printResults(results []node.PeerResult) {
	for _, r := range results {
		if r.Err != nil {
			fmt.Printf("peer %s: failed: %s\n", printable(r.Peer.Name), r.Err)
			continue
		}
		fmt.Printf("peer %s: fetched from %s\n", printable(r.Peer.Name), r.Addr)
	}
}
