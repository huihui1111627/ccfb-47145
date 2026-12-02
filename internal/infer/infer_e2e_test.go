package infer_test

import (
	"testing"

	"pawsim/internal/app"
	"pawsim/internal/eval"
	"pawsim/internal/gen"
	"pawsim/internal/infer"
	"pawsim/internal/model"
	"pawsim/internal/scan"
	"pawsim/internal/topology"
)

func smallSpec() gen.Spec {
	s := gen.Spec{
		Seed: 7, DurationNS: 10 * 60 * 1_000_000_000,
		CorpEgresses: 8, HostsPerCorp: 100,
		HomeUsers: 80, MobileUsers: 80, HomeSet: true, MobileSet: true,
		LB: topology.LBSNAT, ServerFamily: model.K310,
	}
	s.Normalize()
	return s
}

func TestEndToEndDiagnosisAndReconcile(t *testing.T) {
	spec := smallSpec()
	w, baseline := app.BuildBaseline(spec)

	// 1) 逐请求对账：独立 oracle 重算每条 trace
	rec := eval.Reconcile(baseline.Trace, spec.ServerFamily, spec.ServerParams, w)
	t.Logf("reconcile checked=%d passed=%d mismatch=%d", rec.Checked, rec.Passed, len(rec.Mismatches))
	if len(rec.Mismatches) != 0 {
		t.Fatalf("trace 与 oracle 对不上: %+v", rec.Mismatches[:3])
	}

	// 2) 只用服务器可见证据反推
	obs := infer.BuildObservation(spec.ServerFamily, spec.ServerParams, baseline.Trace, baseline.CounterLog)
	rep := infer.Diagnose(obs)
	naive := infer.EvaluateNaive(obs)
	if !rep.PawsPossible {
		t.Fatal("应当判定 PAWS 成因前提成立")
	}

	// 3) 受影响出口识别准确率（SNAT-LB 下服务器只能看到 LB 一个键，
	//    真值里所有承载流量的出口都受影响）
	score := eval.ScoreDetection(rep, baseline.EgressStats, baseline.PeerToEgress, naive)
	t.Logf("detection tp=%d fp=%d fn=%d precision=%.3f recall=%.3f f1=%.3f naive=%d extra=%d",
		score.TruePositives, score.FalsePositives, score.FalseNegatives,
		score.Precision, score.Recall, score.F1, score.NaiveFound, score.ExtraFound)
	if score.Recall < 0.9 {
		t.Fatalf("受影响出口召回率过低: %.3f", score.Recall)
	}
	if score.NaiveFound != 0 {
		t.Fatal("朴素做法对无日志的静默丢弃必须零发现")
	}
	if score.ExtraFound == 0 {
		t.Fatal("相比只看报错应当多发现受影响对象")
	}
}

func TestScenariosComparison(t *testing.T) {
	spec := smallSpec()
	ds := app.BuildDataset(spec, nil)
	cmp := eval.Compare(ds.Scenarios)
	if len(cmp) != 5 {
		t.Fatalf("应有 5 个对比场景，got %d", len(cmp))
	}
	base := cmp[0]
	if base.PawsDrops == 0 {
		t.Fatal("基线必须有 PAWS 丢弃")
	}
	for _, row := range cmp[1:] {
		t.Logf("scenario=%s failRate=%.4f paws=%d twPeak=%d estabPeak=%d",
			row.Scenario, row.FailureRate, row.PawsDrops, row.TWPeak, row.EstabPeak)
	}
	// 三种修复做法都应把 PAWS 丢弃降到 0
	for _, key := range []string{"recycle-off", "nat-rewrite-ts", "lb-preserve"} {
		var found *eval.ScenarioComparison
		for i := range cmp {
			if cmp[i].Scenario == key {
				found = &cmp[i]
			}
		}
		if found == nil {
			t.Fatalf("缺少场景 %s", key)
		}
		if found.PawsDrops != 0 {
			t.Fatalf("场景 %s 不应再有 PAWS 丢弃，got %d", key, found.PawsDrops)
		}
	}
}

func TestScannerHitsPawsAndOldPitfalls(t *testing.T) {
	hosts := []scan.HostDump{
		{Host: "legacy-3.10", Family: model.K310, Params: model.DefaultParams(model.K310), BehindSNATLB: true},
		{Host: "modern-5.4", Family: model.K54, Params: model.DefaultParams(model.K54), BehindSNATLB: true},
		{Host: "residual-4.14", Family: model.K414, Params: func() model.KernelParams {
			p := model.DefaultParams(model.K414)
			p.TCPTWRecycle = 1 // 残留无效配置
			return p
		}()},
		{Host: "small-buckets", Family: model.K49, Params: func() model.KernelParams {
			p := model.DefaultParams(model.K49)
			p.TCPMaxTWBacklog = 4096
			p.ConntrackMax = 8192
			p.Somaxconn = 128
			return p
		}()},
	}
	reports := scan.Scan(hosts)
	byHost := map[string]scan.HostReport{}
	for _, r := range reports {
		byHost[r.Host] = r
	}
	hasRule := func(hr scan.HostReport, id string) bool {
		for _, f := range hr.Findings {
			if f.RuleID == id {
				return true
			}
		}
		return false
	}
	if !hasRule(byHost["legacy-3.10"], "PAWS-001") {
		t.Fatal("3.10+SNAT 机器必须命中 PAWS-001 严重规则")
	}
	if hasRule(byHost["modern-5.4"], "PAWS-001") || hasRule(byHost["modern-5.4"], "PAWS-002") {
		t.Fatal("5.4 机器不存在 recycle，不得误报 PAWS 风险")
	}
	if !hasRule(byHost["residual-4.14"], "PAWS-003") {
		t.Fatal("4.14 残留 recycle=1 应命中 PAWS-003 信息项")
	}
	if !hasRule(byHost["small-buckets"], "TW-010") ||
		!hasRule(byHost["small-buckets"], "CT-040") ||
		!hasRule(byHost["small-buckets"], "BACKLOG-020") {
		t.Fatal("小桶/小 conntrack/小 backlog 的老参数坑应全部标出")
	}
}
