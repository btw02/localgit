package chain

import (
	"errors"
	"fmt"
	"strings"

	"github.com/btw02/localgit/internal/gitx"
	"github.com/btw02/localgit/internal/policy"
)

// Verify checks the whole chain from genesis to the tip again, using only
// the local approval refs, and returns an error describing the first step
// that does not hold.
func (r *Repo) Verify() error {
	tip, err := r.Tip()
	if err != nil {
		return err
	}
	if tip == "" {
		return errors.New("verify: no tip yet")
	}
	v, err := r.newView()
	if err != nil {
		return err
	}
	defer v.close()
	if res := v.policyAt(r.genesis); res.err != nil {
		return fmt.Errorf("verify: genesis %s: %w", short(r.genesis), res.err)
	}
	list := []string{r.genesis}
	if tip != r.genesis {
		out, err := r.git.Run("rev-list", "--first-parent", "--reverse", r.genesis+".."+tip)
		if err != nil {
			return fmt.Errorf("verify: %w", err)
		}
		if out == "" {
			return fmt.Errorf("verify: the tip %s does not descend from genesis", short(tip))
		}
		list = append(list, strings.Split(out, "\n")...)
	}
	if list[len(list)-1] != tip {
		return fmt.Errorf("verify: walking first parents from the tip %s did not work out", short(tip))
	}
	refs, err := r.loadRefs(nil)
	if err != nil {
		return err
	}
	for i := 1; i < len(list); i++ {
		p, x := list[i-1], list[i]
		if !gitx.IsOID(x) {
			return fmt.Errorf("verify: unexpected rev-list output %q", x)
		}
		// evalStep reads x's first parent from the raw commit, so the walk
		// itself is checked too, not only the approvals.
		s := v.evalStep(p, x, refs.approvals[x])
		if v.fatal != nil {
			return fmt.Errorf("verify: %w", v.fatal)
		}
		if s.err != nil {
			return fmt.Errorf("verify: step %d of %d (%s): %w", i, len(list)-1, short(x), s.err)
		}
		if s.class == policy.ClassNone {
			return fmt.Errorf("verify: step %d of %d (%s): its approvals do not satisfy the policy at %s (valid signatures from %d key(s))",
				i, len(list)-1, short(x), short(p), len(s.signers))
		}
	}
	return nil
}
