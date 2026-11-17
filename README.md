# localgit

Share one protected git branch (`main`) with colleagues on the same network. No server, no account, no cloud.

Every laptop runs a small read-only SSH server for the repository and pulls from the others. `main` only moves forward to a commit that enough of the right people have signed off on, and each laptop checks that itself before it accepts anything.

It is **not** a git hosting service, a replacement for `git push` to a shared remote, or a way to share all your branches. Only `main` and the proposals and approvals around it travel between laptops. Your other branches stay yours.

## How it works

**The policy.** `.localgit/policy.json` lives in the tree of `main`. It lists the people, each with a name and an SSH public key, in three groups: `admins`, `maintainers` and `readers`. Admins and maintainers each have a threshold, the number of approvals needed (it must be a strict majority of the group). Readers can fetch but cannot approve. The first commit that holds a valid policy is the *genesis*; its commit id is the repository id, and you get it from someone you trust.

**Proposals and approvals.** `localgit propose` turns a branch of yours (one that already contains `main`) into a *candidate*. An approval is an SSH-signed git tag on the candidate, made with the approver's key. When the approvals satisfy the policy that applies at the current tip, `main` moves to the candidate. A change to the policy file itself needs the admins; maintainers cannot authorise it. The policy that counts is always the one at the current tip, never the one in the candidate.

**Pull-only sync.** A node never pushes. It fetches the other nodes' `refs/localgit/*` into a scratch area, checks every signature and rule itself, keeps only what is justified, and deletes the scratch area. The server shows nothing but those refs, and only to keys listed in the policy. Your own `main` branch is fast-forwarded when it is behind. It is never reset or rewritten; if you committed on it directly, it is left alone and you are told.

**Admins and maintainers can disagree.** If two valid candidates compete for the same spot, the one seen first stays. The exception is the admin override: if the competing candidate was approved by enough *admins* and the one already on the chain was not, the admin-approved one wins and the other is dropped. The limit: an override does not reach back past a commit that changed the policy file. Two candidates of the same group are never resolved automatically; the loser is shown in the sync report as a fork.

## Install

Needs Go, `git` 2.34 or newer and an OpenSSH client (`ssh`) on the PATH.

```
go build -o localgit ./cmd/localgit
```

Put the binary somewhere on your PATH. Your SSH key is `~/.ssh/id_ed25519` unless you pass `--key PATH` or set `git config localgit.key PATH`. It must be an unencrypted key file, or a passphrase-protected one that is loaded in `ssh-agent`.

## Walkthrough: Alice (admin), Bob and Carol (maintainers)

**1. Alice starts, in an existing git repository on `main`:**

```
localgit init --name alice
localgit serve            # leave it running; it prints the port (7420 by default)
```

**2. Bob and Carol each run `localgit key` and send Alice the last line (`ssh-ed25519 AAAA...`).**

**3. Alice adds them (she is the admin, so her approval is enough for a policy change):**

```
localgit policy add --group maintainers --name bob --key 'ssh-ed25519 AAAA...'
localgit policy add --group maintainers --name carol --key 'ssh-ed25519 AAAA...'
git switch -c add-team
git add .localgit/policy.json && git commit -m "add bob and carol"
localgit propose            # prints the candidate id
localgit approve ID
git switch main
localgit invite --peer ALICE-IP:7420
```

`policy add` sets the threshold to the smallest strict majority of the group (2 of 2 here) and says so. Change it with `--threshold N`. `invite` prints the exact clone command to send to the others.

**4. Bob and Carol run that command** (once Alice's `serve` is running):

```
localgit clone REPO-ID project --peer-key 'ssh-ed25519 AAAA...' --peer ALICE-IP:7420
cd project
localgit serve              # leave it running
```

`--peer-key` is Alice's key, the only server key the first fetch trusts. After that the keys in the policy are trusted.

**5. Daily flow.**

```
git switch -c fix-typo      # work and commit as usual
localgit propose            # candidate id; others see it after their next sync
localgit approve ID         # your own approval
```

A colleague runs `localgit sync` (or waits for their `serve`, which syncs every 30 seconds), then `localgit list`, `localgit diff ID` and `localgit approve ID`. When the approvals are enough, `main` moves on every laptop at its next sync and your `main` branch follows. `localgit status` shows where you stand; `localgit verify` re-checks the whole chain.

## Commands

| Command | What it does |
| --- | --- |
| `key [--key PATH]` | Print your public key and fingerprint. Works outside a repository. |
| `init [--name NAME]` | Make this repository a localgit repository with you as the only admin. |
| `invite [--peer ADDR]...` | Print the clone command for a colleague. |
| `clone ID DIR --peer-key KEY [--peer ADDR]...` | Join a repository. Without `--peer`, peers are looked up over mDNS. |
| `policy show` / `check` | Show the policy at the tip / validate the file in the work tree and list what it changes. |
| `policy add\|remove --group G --name N [--key K] [--threshold N]` | Edit the policy file in the work tree. Nothing is committed. |
| `propose [REV] [-m MSG]` | Propose a commit or branch (default `HEAD`) for `main`. |
| `list` | Open candidates, their approvers and what is missing. |
| `diff ID` | `git diff` between `main` and a candidate. |
| `approve ID` | Sign an approval. Only admins and maintainers can. |
| `sync [--peer ADDR]... [--no-discover] [--peer-key KEY]...` | Fetch from peers once and update `main`. |
| `serve [--listen ADDR] [--interval 30s] [--no-mdns] [--peer ADDR]...` | Serve the repository and sync regularly. Stops on Ctrl-C. |
| `status` / `verify` | Where you stand / check the chain from genesis to the tip. |

If a clone fails, the directory is left in place and the message says what to run next. `sync --peer-key` accepts a peer's key before the first successful fetch.

## Security notes

- A peer is authenticated by its SSH host key, which is the same key as the person's. mDNS announcements are only hints about where to connect and are never trusted.
- Everything fetched is treated as untrusted. Bad signatures, wrong tags, commits that do not descend from the genesis and unauthorised approvals are ignored and counted in the report.
- The server speaks only `git upload-pack`, read-only, for refs under `refs/localgit/`. Other branches and objects are not offered.
- The genesis id is the root of trust. Get it, and the first peer's key, from someone you trust.
- The SSH connection is not private against people on the same network beyond what SSH gives; the repository is only shared with keys in the policy.

## Known limits

- mDNS is often blocked on corporate Wi-Fi. Use `--peer HOST:PORT` there.
- Two different candidates approved by the same group are reported as a fork and not resolved for you.
- A host on the LAN that cannot log in can still occupy the server's connection slots for a while, which can delay legitimate peers.
- A removed member keeps everything they already fetched. Removing a key only stops future fetches and approvals.
- Only sha1 repositories are supported. Only Linux has been tried.
- There is no web panel, and no Bluetooth or file-bundle transport yet.

## Tests

`go test ./...` runs unit tests for every package, an in-process test with four laptops talking over 127.0.0.1 (join, refused stranger, approvals, private commits staying private, a partition resolved by an admin override, a dead peer), and a test that drives the built binary through init, policy edit, propose, approve, serve, clone and sync. It does not cover mDNS between real machines, real Wi-Fi networks, or any system other than Linux.
