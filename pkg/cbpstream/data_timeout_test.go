package cbpstream

import (
	"testing"
	"time"
)

func TestDialAttemptTimeoutTiers(t *testing.T) {
	cases := []struct {
		name     string
		index    int
		measured time.Duration
		cap      time.Duration
		want     time.Duration
	}{
		{name: "first candidate", index: 0, measured: 26 * time.Millisecond, cap: defaultDataDialTimeout, want: dataDialFirstTimeout},
		{name: "later responsive", index: 1, measured: 204 * time.Millisecond, cap: defaultDataDialTimeout, want: dataDialNextTimeout},
		{name: "later unresponsive", index: 2, cap: defaultDataDialTimeout, want: dataDialDeadTimeout},
		{name: "tiny configured cap", index: 0, measured: 26 * time.Millisecond, cap: 300 * time.Millisecond, want: 300 * time.Millisecond},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := dialAttemptTimeout(tc.index, tc.measured, tc.cap); got != tc.want {
				t.Fatalf("want %v, got %v", tc.want, got)
			}
		})
	}
}

func TestDataPlaneBudgetCoversAllTiers(t *testing.T) {
	// Six candidates with the worst-case tiers must not exceed the budget the
	// caller waits for, otherwise login stalls behind a dead address set.
	worst := dataDialFirstTimeout + 4*dataDialNextTimeout + dataDialDeadTimeout
	if worst <= dataPlaneBudget {
		t.Fatalf("tiers %v fit inside budget %v; the budget must be the limiting factor", worst, dataPlaneBudget)
	}
	if dataPlaneBudget > defaultDataDialTimeout*2 {
		t.Fatalf("budget %v is looser than two per-attempt timeouts", dataPlaneBudget)
	}
}
