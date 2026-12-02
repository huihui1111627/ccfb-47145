package app

import (
	"testing"

	"pawsim/internal/gen"
	"pawsim/internal/model"
	"pawsim/internal/topology"
)

func TestBuildDatasetSlimAndVerified(t *testing.T) {
	spec := gen.Spec{
		Seed: 3, DurationNS: 10 * 60 * 1_000_000_000,
		CorpEgresses: 4, HostsPerCorp: 60,
		HomeUsers: 30, MobileUsers: 30, HomeSet: true, MobileSet: true,
		LB: topology.LBSNAT, ServerFamily: model.K310,
	}
	spec.Normalize()
	ds := BuildDataset(spec, nil)

	// 验收结论必须来自完整 trace：对账零不一致
	if len(ds.Verify.Reconcile.Mismatches) != 0 {
		t.Fatalf("完整 trace 对账应零不一致，got %d", len(ds.Verify.Reconcile.Mismatches))
	}
	if ds.Verify.Reconcile.Checked == 0 {
		t.Fatal("对账检查数不应为 0")
	}
	// 落盘副本的 trace 被采样，必然不超过上限
	if len(ds.Baseline.Trace) > maxTraceSample {
		t.Fatalf("采样后 trace 不应超过上限，got %d", len(ds.Baseline.Trace))
	}
	// 对比场景不应携带 trace（只留聚合曲线）
	for _, r := range ds.Scenarios {
		if len(r.Trace) != 0 {
			t.Fatalf("场景 %s 不应携带 trace", r.Scenario)
		}
	}
	// 5 个场景齐全
	if len(ds.Scenarios) != 5 {
		t.Fatalf("应有 5 个场景，got %d", len(ds.Scenarios))
	}
	// 检测结论存在且朴素做法零发现
	if ds.Verify.Naive.DetectedIssues != 0 {
		t.Fatal("静默丢弃下朴素做法必须零发现")
	}
}
