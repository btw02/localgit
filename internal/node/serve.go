package node

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/btw02/localgit/internal/chain"
	"github.com/btw02/localgit/internal/discovery"
	"github.com/btw02/localgit/internal/identity"
	"github.com/btw02/localgit/internal/transport"
	"golang.org/x/crypto/ssh"
)

// DefaultPort is the port Serve tries first.
const DefaultPort = 7420

// ServeOptions configure Serve.
type ServeOptions struct {
	// Listen is the address to listen on. Empty means ":7420", and if that
	// port is taken a random one is used instead. An explicit address is never
	// replaced.
	Listen   string
	Interval time.Duration // time between syncs; default 30s
	Wait     time.Duration // how long each mDNS browse listens; default 2s
	NoMDNS   bool          // neither advertise nor browse
	Peers    []string      // static peers, "host:port"
	Out      io.Writer     // event lines go here; default os.Stdout
}

// Listen starts the embedded SSH server. A connection is allowed when its key
// may fetch under the policy at the tip as it is at that moment.
func (n *Node) Listen(addr string) (*transport.Server, error) {
	return transport.Listen(addr, n.ID.Signer, n.Repo.Dir(), func(key ssh.PublicKey) bool {
		pol, err := n.Repo.Policy()
		return err == nil && pol.CanFetch(identity.Fingerprint(key))
	})
}

// Serve runs the SSH server, advertises it over mDNS unless disabled, and
// syncs with discovered and static peers now and then every Interval. It
// prints one line per event and nothing while idle, and returns nil once ctx
// is cancelled and everything has stopped.
func (n *Node) Serve(ctx context.Context, opts ServeOptions) error {
	if opts.Interval <= 0 {
		opts.Interval = 30 * time.Second
	}
	if opts.Wait <= 0 {
		opts.Wait = 2 * time.Second
	}
	out := opts.Out
	if out == nil {
		out = os.Stdout
	}
	say := func(format string, args ...any) {
		fmt.Fprintf(out, "%s %s\n", time.Now().Format("15:04:05"), fmt.Sprintf(format, args...))
	}

	srv, err := n.listen(opts.Listen, say)
	if err != nil {
		return err
	}
	served := make(chan error, 1)
	go func() { served <- srv.Serve(ctx) }()
	defer func() {
		srv.Close()
		<-served
	}()

	say("listening on %s, repository %s", srv.Addr(), n.Repo.Genesis())
	if !opts.NoMDNS {
		port := srv.Addr().(*net.TCPAddr).Port
		stop, err := discovery.Advertise(ctx, n.Repo.Genesis(), n.ID.Fingerprint(), port)
		if err != nil {
			say("not advertising on mDNS: %v", err)
		} else {
			defer stop()
		}
	}

	static := make([]PeerTarget, 0, len(opts.Peers))
	for _, p := range opts.Peers {
		static = append(static, PeerTarget{Name: p, Addrs: []string{p}})
	}
	w := &watcher{say: say, seen: map[string]bool{}, failed: map[string]string{}}
	tick := time.NewTicker(opts.Interval)
	defer tick.Stop()
	for {
		peers := static
		if !opts.NoMDNS {
			found, err := n.Discover(ctx, opts.Wait)
			if err != nil {
				w.problem("discovery", err.Error())
			}
			for _, p := range found {
				if !w.seen[p.Name] {
					w.seen[p.Name] = true
					say("found peer %s at %s", p.Name, strings.Join(p.Addrs, ", "))
				}
			}
			peers = append(append([]PeerTarget{}, static...), found...)
		}
		if ctx.Err() != nil {
			return nil
		}
		rep, results, err := n.Sync(ctx, peers, nil)
		if ctx.Err() != nil {
			return nil
		}
		w.report(rep, results, err)
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
	}
}

// listen opens the listener. Only the default port has a fallback: an
// address the user chose is never replaced.
func (n *Node) listen(addr string, say func(string, ...any)) (*transport.Server, error) {
	if addr != "" {
		return n.Listen(addr)
	}
	srv, err := n.Listen(":" + strconv.Itoa(DefaultPort))
	if err == nil {
		return srv, nil
	}
	srv, err2 := n.Listen(":0")
	if err2 != nil {
		return nil, err
	}
	say("port %d is not available (%v); using a random port", DefaultPort, err)
	return srv, nil
}

// watcher turns the stream of sync results into the few lines worth
// printing: changes, not repetitions.
type watcher struct {
	say     func(string, ...any)
	seen    map[string]bool   // discovered peers already announced
	failed  map[string]string // last problem per peer or topic
	lastRep string            // last printed report that had no tip change
}

func (w *watcher) problem(who, msg string) {
	if w.failed[who] != msg {
		w.failed[who] = msg
		w.say("%s: %s", who, msg)
	}
}

func (w *watcher) report(rep *chain.Report, results []PeerResult, err error) {
	for _, r := range results {
		key := "peer " + r.Peer.Name
		if r.Err != nil {
			w.problem(key, r.Err.Error())
		} else if _, bad := w.failed[key]; bad {
			delete(w.failed, key)
			w.say("%s: reachable again at %s", key, r.Addr)
		}
	}
	if err != nil {
		w.problem("sync", err.Error())
		return
	}
	delete(w.failed, "sync")
	if rep == nil {
		return
	}
	moved := rep.OldTip != rep.NewTip
	if !moved && len(rep.Overrides)+len(rep.Forks)+len(rep.Equivocations) == 0 {
		return
	}
	text := strings.TrimRight(rep.String(), "\n")
	if moved || text != w.lastRep {
		w.lastRep = text
		w.say("%s", text)
	}
}
