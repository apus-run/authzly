//go:build integration

package cluster_test

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func (c cluster) concurrentPublish(t *testing.T) {
	t.Helper()
	results := make(chan int, 2)
	for _, n := range []node{c.a, c.b} {
		go func() {
			code, _, err := n.request(t.Context(), "PUT", publishPath, document(8, "deny"))
			if err != nil {
				code = 0
			}
			results <- code
		}()
	}
	require.ElementsMatch(t, []int{200, 409}, []int{<-results, <-results})
	c.strict.expect(t, 9, false)
	c.a.converge(t, 9, false, time.Second)
	c.b.converge(t, 9, false, time.Second)
}

// Even revisions allow and odd revisions deny in this fixture. A batch may
// overlap a commit, but must never mix revisions or effects for this tenant.
func (n node) batch(ctx context.Context, body string, previous int64) (int64, error) {
	status, raw, err := n.request(ctx, "POST", "/api/v1/authz/batch-check", body)
	if err != nil {
		return 0, err
	}
	if status != 200 {
		return 0, fmt.Errorf("batch HTTP %d: %s", status, raw)
	}
	var env struct{ Data struct{ Results []decision } }
	if decodeErr := json.Unmarshal(raw, &env); decodeErr != nil {
		return 0, decodeErr
	}
	results := env.Data.Results
	if len(results) != 8 {
		return 0, fmt.Errorf("batch length %d", len(results))
	}
	rev := results[0].Revision
	if rev < previous {
		return 0, fmt.Errorf("revision regressed from %d to %d", previous, rev)
	}
	for i, d := range results {
		if !d.matches(rev, rev%2 == 0) {
			return 0, fmt.Errorf("item %d inconsistent with r%d", i, rev)
		}
	}
	return rev, nil
}

func (c cluster) mixedLoad(t *testing.T) {
	t.Helper()
	const workers = 8
	body := `{"items":[` + strings.Repeat(item+",", 7) + item + "]}"
	var wg sync.WaitGroup
	start := make(chan struct{})
	observed := make(chan int64, workers)
	for i := range workers {
		n := []node{c.a, c.b}[i%2]
		wg.Go(func() {
			<-start
			rev := int64(9)
			var seen int64
			for range 100 {
				next, err := n.batch(t.Context(), body, rev)
				if err != nil {
					t.Error(err)
					return
				}
				if next != rev {
					seen++
				}
				rev = next
			}
			observed <- seen
		})
	}
	close(start)
	defer wg.Wait()
	for base := int64(9); base < 21; base++ {
		time.Sleep(10 * time.Millisecond)
		c.a.publish(t, base, []string{"deny", "allow"}[base%2])
	}
	wg.Wait()
	close(observed)
	var transitions int64
	for n := range observed {
		transitions += n
	}
	require.Positive(t, transitions, "readers did not observe any overlapping updates")
	c.b.converge(t, 21, false, time.Second)
	c.strict.expect(t, 21, false)
	t.Logf("800 batches, 6400 decisions, 12 publications, %d observed revision transitions", transitions)
}

func measure(t *testing.T, name string, nodes ...node) {
	t.Helper()
	const workers = 24
	requests := 1000
	if testing.Short() {
		requests = 100
	}
	var wg sync.WaitGroup
	latencies := make([]time.Duration, workers*requests)
	start := time.Now()
	for i := range workers {
		n := nodes[i%len(nodes)]
		wg.Go(func() {
			for j := range requests {
				begin := time.Now()
				d, err := n.check(t.Context())
				latencies[i*requests+j] = time.Since(begin)
				if err != nil || !d.matches(8, true) {
					t.Errorf("%s worker %d: expected allow r8, got r%d, err=%v", name, i, d.Revision, err)
					return
				}
			}
		})
	}
	wg.Wait()
	elapsed := time.Since(start)
	if t.Failed() {
		t.FailNow()
	}
	slices.Sort(latencies)
	t.Logf("%s workers=%d requests=%d rate=%.0f req/s p50=%s p95=%s p99=%s", name, workers, len(latencies),
		float64(len(latencies))/elapsed.Seconds(), latencies[len(latencies)/2], latencies[len(latencies)*95/100], latencies[len(latencies)*99/100])
}
