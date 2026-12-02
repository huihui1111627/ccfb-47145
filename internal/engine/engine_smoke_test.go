package engine

import (
	"testing"

	"pawsim/internal/gen"
	"pawsim/internal/model"
	"pawsim/internal/topology"
)

func smallSpec() gen.Spec {
	spec := gen.Spec{
		Seed: 42, DurationNS: 10 * 60 * 1_000_000_000,
		CorpEgresses: 6, HostsPerCorp: 120,
		HomeUsers: 60, MobileUsers: 60,
		LB: topology.LBSNAT, ServerFamily: model.K310,
	}
	spec.Normalize()
	return spec
}

func TestSmokePawsFailure(t *testing.T) {
	spec := smallSpec()
	w := gen.World(spec)
	plans := Workload(w, spec.Seed, spec.DurationNS)
	en := New("baseline", w, model.K310, spec.ServerParams, spec.Seed)
	res := en.Run(plans, spec.DurationNS)

	var paws int64
	for _, b := range res.Buckets {
		paws += b.PawsDrop
	}
	t.Logf("sessions=%d fail=%d rate=%.4f pawsDrops=%d affectedEgresses=%d",
		res.SessionTotal, res.SessionFail, res.FailureRate, paws, len(res.EgressStats))
	if paws == 0 {
		t.Fatal("基线场景应当复现 PAWS 静默丢弃")
	}
	if len(res.EgressStats) == 0 {
		t.Fatal("应当至少识别出一个受影响出口")
	}
}

func TestSmokeRecycleOffFixes(t *testing.T) {
	spec := smallSpec()
	spec.ServerParams.TCPTWRecycle = 0
	w := gen.World(spec)
	plans := Workload(w, spec.Seed, spec.DurationNS)
	en := New("fixed", w, model.K310, spec.ServerParams, spec.Seed)
	res := en.Run(plans, spec.DurationNS)
	var paws int64
	for _, b := range res.Buckets {
		paws += b.PawsDrop
	}
	if paws != 0 {
		t.Fatalf("关闭 recycle 后不应再有 PAWS 丢弃，got %d", paws)
	}
	if res.SessionFail != 0 {
		t.Fatalf("关闭 recycle 后本场景不应有失败连接，got %d", res.SessionFail)
	}
}

// TestSmokeDeterministic 保证同种子两次运行的 trace 逐字节一致（可复现性验收）。
func TestSmokeDeterministic(t *testing.T) {
	spec := smallSpec()
	run := func() []string {
		w := gen.World(spec)
		plans := Workload(w, spec.Seed, spec.DurationNS)
		en := New("x", w, model.K310, spec.ServerParams, spec.Seed)
		res := en.Run(plans, spec.DurationNS)
		out := make([]string, len(res.Trace))
		for i, ln := range res.Trace {
			out[i] = ln.FlowID + ln.Verdict + ln.Reason
		}
		return out
	}
	a, b := run(), run()
	if len(a) != len(b) {
		t.Fatalf("两次运行 trace 长度不同: %d vs %d", len(a), len(b))
	}
	for i := range a {
		if a[i] != b[i] {
			t.Fatalf("第 %d 条 trace 不确定: %q vs %q", i, a[i], b[i])
		}
	}
}
