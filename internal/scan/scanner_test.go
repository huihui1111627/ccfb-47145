package scan

import (
	"testing"

	"pawsim/internal/model"
)

func find(hr HostReport, id string) *Finding {
	for i := range hr.Findings {
		if hr.Findings[i].RuleID == id {
			return &hr.Findings[i]
		}
	}
	return nil
}

func TestRecycleRuleKernelGeneration(t *testing.T) {
	hosts := []HostDump{
		{Host: "rhel6", Family: model.K26, Params: model.DefaultParams(model.K26), BehindSNATLB: true},
		{Host: "rhel7", Family: model.K310, Params: model.DefaultParams(model.K310), BehindSNATLB: true},
		{Host: "k49", Family: model.K49, Params: model.DefaultParams(model.K49), BehindSNATLB: true},
		{Host: "k414-residual", Family: model.K414,
			Params: func() model.KernelParams {
				p := model.DefaultParams(model.K414)
				p.TCPTWRecycle = 1
				return p
			}()},
		{Host: "k54", Family: model.K54, Params: model.DefaultParams(model.K54), BehindSNATLB: true},
	}
	rep := map[string]HostReport{}
	for _, hr := range Scan(hosts) {
		rep[hr.Host] = hr
	}
	for _, h := range []string{"rhel6", "rhel7", "k49"} {
		if f := find(rep[h], "PAWS-001"); f == nil {
			t.Errorf("%s 在 SNAT 后开 recycle 必须命中 PAWS-001 critical", h)
		}
	}
	if f := find(rep["k414-residual"], "PAWS-001"); f != nil {
		t.Error("4.14 已移除 recycle，不得命中 PAWS-001")
	}
	if f := find(rep["k414-residual"], "PAWS-003"); f == nil {
		t.Error("4.14 残留 recycle=1 应命中 PAWS-003 信息项")
	}
	if f := find(rep["k54"], "PAWS-001"); f != nil {
		t.Error("5.4 内核无 recycle，不得误报")
	}
}

func TestRecycleWithoutSNATIsWarning(t *testing.T) {
	hr := Scan([]HostDump{{
		Host: "h", Family: model.K310, Params: model.DefaultParams(model.K310), BehindSNATLB: false,
	}})[0]
	if find(hr, "PAWS-001") != nil {
		t.Error("无 SNAT 部署不该是 critical")
	}
	if find(hr, "PAWS-002") == nil {
		t.Error("无 SNAT 但开 recycle 应为 warn（换出口即踩坑）")
	}
}

func TestOldParamPitfalls(t *testing.T) {
	p := model.DefaultParams(model.K49)
	p.TCPMaxTWBacklog = 8192
	p.ConntrackMax = 16384
	p.Somaxconn = 256
	p.TCPSynBacklog = 256
	p.TCPTWTimeout = 8
	hr := Scan([]HostDump{{Host: "h", Family: model.K49, Params: p}})[0]
	for _, id := range []string{"TW-010", "CT-040", "BACKLOG-020", "FIN-060"} {
		if find(hr, id) == nil {
			t.Errorf("应命中老参数坑规则 %s", id)
		}
	}
}

func TestTimestampDisabled(t *testing.T) {
	p := model.DefaultParams(model.K310)
	p.TCPTimestamp = 0
	hr := Scan([]HostDump{{Host: "h", Family: model.K310, Params: p, BehindSNATLB: true}})[0]
	if find(hr, "TS-050") == nil {
		t.Error("关闭时间戳应命中 TS-050 信息项")
	}
	// 关了时间戳就不该再有 PAWS 风险
	if find(hr, "PAWS-001") != nil {
		t.Error("无时间戳选项时 PAWS 门不成立，不得报 PAWS-001")
	}
}

func TestRiskScoreBounded(t *testing.T) {
	p := model.DefaultParams(model.K310)
	p.TCPMaxTWBacklog = 1024
	p.ConntrackMax = 1024
	p.Somaxconn = 64
	hr := Scan([]HostDump{{Host: "h", Family: model.K310, Params: p, BehindSNATLB: true}})[0]
	if hr.Score < 0 || hr.Score > 100 {
		t.Fatalf("风险分应在 0-100，got %d", hr.Score)
	}
	if hr.Score < 40 {
		t.Fatalf("同时命中 critical+多个 warn，风险分应较高，got %d", hr.Score)
	}
}
