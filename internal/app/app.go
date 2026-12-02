// Package app 把各仿真模块组装成 CLI 子命令共享的应用层。
package app

import (
	"encoding/json"
	"os"
	"path/filepath"

	"pawsim/internal/engine"
	"pawsim/internal/eval"
	"pawsim/internal/gen"
	"pawsim/internal/infer"
	"pawsim/internal/model"
	"pawsim/internal/scan"
	"pawsim/internal/scenarios"
	"pawsim/internal/topology"
)

// 落盘采样上限：既保证页面有足够细节，又把数据集控制在几十 MB。
const (
	perEgressSample = 400
	maxTraceSample  = 120_000
)

// VerifyArtifact 是生成阶段用完整 trace 算出的验收结论（落盘后无需重算）。
type VerifyArtifact struct {
	Reconcile  eval.ReconcileReport      `json:"reconcile"`
	Score      eval.DetectionScore       `json:"score"`
	Naive      infer.NaiveBaseline       `json:"naive"`
	Diagnosis  infer.Report              `json:"diagnosis"`
	Comparison []eval.ScenarioComparison `json:"comparison"`
}

// Dataset 是一次完整运行落盘的产物。
// 关键设计：逐请求对账在生成时用内存里的完整 trace 做完，
// 落盘的 trace 是采样副本，因此磁盘体积与主机规模解耦。
type Dataset struct {
	Spec          gen.Spec            `json:"spec"`
	World         *topology.World     `json:"world"`
	Baseline      *engine.Result      `json:"baseline"`  // trace 已采样
	Scenarios     []*engine.Result    `json:"scenarios"` // 仅聚合曲线，trace 清空
	Verify        *VerifyArtifact     `json:"verify"`
	ScanReports   []scan.HostReport   `json:"scan_reports"`
	ServerProfile model.KernelProfile `json:"server_profile"`
}

// BaselineSpec 构造默认的基线规格（老接入服务器画像）。
func BaselineSpec(seed int64) gen.Spec {
	s := gen.Spec{
		Seed:         seed,
		CorpEgresses: 40, HostsPerCorp: 300,
		HomeUsers: 1200, MobileUsers: 1500,
		OldNoTSClients: 80,
		LB:             topology.LBSNAT,
		ServerFamily:   model.K310,
	}
	s.Normalize()
	return s
}

// BuildBaseline 跑一次基线仿真，返回完整（未采样）结果，供内存内分析。
func BuildBaseline(spec gen.Spec) (*topology.World, *engine.Result) {
	w := gen.World(spec)
	plans := engine.Workload(w, spec.Seed, spec.DurationNS)
	en := engine.New("baseline", w, spec.ServerFamily, spec.ServerParams, spec.Seed)
	return w, en.Run(plans, spec.DurationNS)
}

// BuildDataset 跑基线 + 全部修复做法，在内存里完成所有分析后产出精简数据集。
func BuildDataset(spec gen.Spec, hosts []scan.HostDump) *Dataset {
	w, baseline := BuildBaseline(spec)
	fullScenarios := scenarios.RunAll(spec)

	// ---- 内存内用完整 trace 做逐请求对账与检测评估 ----
	rec := eval.Reconcile(baseline.Trace, spec.ServerFamily, spec.ServerParams, w)
	obs := infer.BuildObservation(spec.ServerFamily, spec.ServerParams,
		baseline.Trace, baseline.CounterLog)
	diag := infer.Diagnose(obs)
	naive := infer.EvaluateNaive(obs)
	score := eval.ScoreDetection(diag, baseline.EgressStats, baseline.PeerToEgress, naive)
	comparison := eval.Compare(fullScenarios)

	// ---- 落盘前精简：基线只留采样 trace，对比场景只留聚合曲线 ----
	slimBaseline := slimResult(baseline, true)
	slimScenarios := make([]*engine.Result, 0, len(fullScenarios))
	for _, r := range fullScenarios {
		slimScenarios = append(slimScenarios, slimResult(r, false))
	}

	return &Dataset{
		Spec: spec, World: w,
		Baseline:    slimBaseline,
		Scenarios:   slimScenarios,
		ScanReports: scan.Scan(hosts),
		Verify: &VerifyArtifact{
			Reconcile: rec, Score: score, Naive: naive,
			Diagnosis: diag, Comparison: comparison,
		},
		ServerProfile: model.Profiles[spec.ServerFamily],
	}
}

// slimResult 复制结果并替换/清空 trace，不动内存中的原始完整结果。
func slimResult(r *engine.Result, keepSample bool) *engine.Result {
	cp := *r
	if keepSample {
		cp.Trace = engine.SampleTrace(r.Trace, perEgressSample, maxTraceSample)
	} else {
		cp.Trace = nil
	}
	return &cp
}

// WriteJSON 落盘，目录不存在则创建。
func WriteJSON(path string, v any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// ReadJSON 读盘。
func ReadJSON(path string, v any) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return json.NewDecoder(f).Decode(v)
}
