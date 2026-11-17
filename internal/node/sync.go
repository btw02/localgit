// Package node ties the pieces together: it fetches from peers into staging,
// reconciles, serves the repository to the people the policy lets in and
// keeps syncing in the background.
package node

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/btw02/localgit/internal/chain"
	"github.com/btw02/localgit/internal/discovery"
	"github.com/btw02/localgit/internal/gitx"
	"github.com/btw02/localgit/internal/identity"
	"github.com/btw02/localgit/internal/transport"
	"golang.org/x/crypto/ssh"
)

const stagingRoot = "refs/lg-staging"

// Timeouts are variables so that tests can shorten them.
var (
	// probeTimeout bounds the TCP connect to one address; an address that does
	// not answer in time is skipped in favour of the next one.
	probeTimeout = 3 * time.Second
	// fetchTimeout bounds one whole fetch from a peer that did answer.
	fetchTimeout = 5 * time.Minute
)

// ErrNoRepo is returned by Sync before the first successful fetch of a
// joined repository.
var ErrNoRepo = errors.New("no peer provided the repository")

// Node is one laptop: a repository and the key that identifies its owner.
type Node struct {
	Repo *chain.Repo
	ID   *identity.Identity

	syncMu sync.Mutex // one sync at a time, whoever asks
}

// PeerTarget is a peer to fetch from. Addrs are tried in order until one works.
type PeerTarget struct {
	Name  string
	Addrs []string
}

// PeerResult is the outcome of fetching from one peer.
type PeerResult struct {
	Peer PeerTarget
	Addr string // the address that worked; "" on error
	Err  error
}

// Discover returns the peers that advertise this repository over mDNS within
// wait. What it returns is only a hint of where to connect: the SSH host key
// check in Sync is what authenticates a peer.
func (n *Node) Discover(ctx context.Context, wait time.Duration) ([]PeerTarget, error) {
	found, err := discovery.Browse(ctx, n.Repo.Genesis(), n.ID.Fingerprint(), wait)
	if err != nil {
		return nil, err
	}
	out := make([]PeerTarget, 0, len(found))
	for _, p := range found {
		out = append(out, PeerTarget{Name: p.Instance, Addrs: p.Addrs})
	}
	return out, nil
}

// Sync fetches refs/localgit/* from every reachable peer into its own empty
// staging namespace (refs/lg-staging/<n>), reconciles once over all of them
// and deletes the staging refs again. hostKeys are the accepted server keys;
// nil means the keys of the policy at our tip.
//
// A peer that cannot be reached, refuses us or presents another host key is
// reported in the results and does not fail the sync. If no peer could be
// fetched the local state is still reconciled.
func (n *Node) Sync(ctx context.Context, peers []PeerTarget, hostKeys []ssh.PublicKey) (rep *chain.Report, results []PeerResult, err error) {
	n.syncMu.Lock()
	defer n.syncMu.Unlock()

	g := gitx.New(n.Repo.Dir())
	if err := clearStaging(g); err != nil {
		return nil, nil, err
	}
	defer func() {
		if cerr := clearStaging(g); cerr != nil && err == nil {
			err = cerr
		}
	}()

	keys := hostKeys
	if keys == nil && len(peers) > 0 {
		pol, perr := n.Repo.Policy()
		if perr != nil {
			return nil, nil, fmt.Errorf("sync: cannot tell which host keys to trust: %w (give the peer's public key explicitly)", perr)
		}
		keys = pol.Keys()
	}

	var staging []string
	for i, p := range peers {
		prefix := fmt.Sprintf("%s/%d", stagingRoot, i)
		res := n.fetchFrom(ctx, g.Dir(), p, keys, prefix)
		results = append(results, res)
		if res.Err == nil {
			staging = append(staging, prefix)
		}
	}

	rep, err = n.Repo.Reconcile(staging...)
	if errors.Is(err, chain.ErrNoGenesis) {
		return nil, results, fmt.Errorf("%w %s", ErrNoRepo, n.Repo.Genesis())
	}
	return rep, results, err
}

// fetchFrom tries the peer's addresses in order and stops at the first fetch
// that works.
func (n *Node) fetchFrom(ctx context.Context, dir string, p PeerTarget, keys []ssh.PublicKey, prefix string) PeerResult {
	res := PeerResult{Peer: p}
	if len(p.Addrs) == 0 {
		res.Err = errors.New("no address")
		return res
	}
	refspec := fmt.Sprintf("+refs/localgit/*:%s/*", prefix)
	var errs []string
	for _, addr := range p.Addrs {
		if err := probe(ctx, addr); err != nil {
			errs = append(errs, addr+": "+err.Error())
			continue
		}
		fctx, cancel := context.WithTimeout(ctx, fetchTimeout)
		err := transport.Fetch(fctx, dir, addr, n.ID.KeyPath, keys, refspec)
		cancel()
		if err == nil {
			res.Addr = addr
			return res
		}
		errs = append(errs, addr+": "+err.Error())
	}
	res.Err = errors.New(printable(strings.Join(errs, "; ")))
	return res
}

func probe(ctx context.Context, addr string) error {
	d := net.Dialer{Timeout: probeTimeout}
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	return c.Close()
}

// printable flattens text that may come from a peer (git's and ssh's
// messages carry the remote's stderr) into one safe line.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' {
			return ' '
		}
		if !unicode.IsPrint(r) {
			return '?'
		}
		return r
	}, s)
}

// clearStaging deletes everything under refs/lg-staging/. The names come from
// for-each-ref and go to git on stdin, never on a command line.
func clearStaging(g *gitx.Git) error {
	out, err := g.Run("for-each-ref", "--format=%(objectname) %(refname)", stagingRoot)
	if err != nil {
		return fmt.Errorf("list staging refs: %w", err)
	}
	var ops []gitx.RefOp
	for _, line := range strings.Split(out, "\n") {
		oid, name, ok := strings.Cut(line, " ")
		if ok && gitx.IsOID(oid) {
			ops = append(ops, gitx.RefOp{Ref: name, Old: oid})
		}
	}
	if err := g.UpdateRefs("localgit: drop staging", ops); err != nil {
		return fmt.Errorf("delete staging refs: %w", err)
	}
	return nil
}
