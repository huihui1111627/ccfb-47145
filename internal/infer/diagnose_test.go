package infer

import (
	"strings"
	"testing"

	"pawsim/internal/model"
)

func baseObs() Observation {
	return Observation{
		Family: model.K310, Params: model.DefaultParams(model.K310),
		CounterDelta: map[string]int64{},
		Pcap:         nil,
		ErrorLogHits: 0,
	}
}

func TestPreconditionBlocks(t *testing.T) {
	// 4.14 内核：recycle 不生效
	o := baseObs()
	o.Family = model.K414
	o.Params = model.DefaultParams(model.K414)
	o.Params.TCPTWRecycle = 1
	if r := Diagnose(o); r.PawsPossible {
		t.Fatal("4.14+ 即使残留 recycle=1 也不应判定 PAWS 可能")
	}

	// 3.10 但 recycle 关闭
	o = baseObs()
	o.Params.TCPTWRecycle = 0
	if r := Diagnose(o); r.PawsPossible {
		t.Fatal("recycle=0 时 PAWS 门不存在")
	}

	// 3.10 recycle 开但时间戳关
	o = baseObs()
	o.Params.TCPTimestamp = 0
	if r := Diagnose(o); r.PawsPossible {
		t.Fatal("无时间戳选项时 PAWS 判定不成立")
	}
}

func TestSilentRateConfidence(t *testing.T) {
	o := baseObs()
	o.Pcap = []PcapSummary{
		{PeerID: "high", SYNSeen: 1000, SYNACKSent: 800}, // 静默率 20%
		{PeerID: "mid", SYNSeen: 1000, SYNACKSent: 980},  // 静默率 2%
		{PeerID: "low", SYNSeen: 1000, SYNACKSent: 995},  // 0.5%
		{PeerID: "healthy", SYNSeen: 1000, SYNACKSent: 1000},
	}
	r := Diagnose(o)
	if !r.PawsPossible {
		t.Fatal("前提应成立")
	}
	conf := map[string]string{}
	for _, h := range r.Hypotheses {
		conf[h.PeerID] = h.Confidence
	}
	if conf["high"] != "high" {
		t.Errorf("20%% 静默率应为 high，got %s", conf["high"])
	}
	if conf["mid"] != "medium" {
		t.Errorf("2%% 静默率应为 medium，got %s", conf["mid"])
	}
	if _, ok := conf["low"]; ok {
		t.Error("0.5% 低于阈值不应进入候选")
	}
	if _, ok := conf["healthy"]; ok {
		t.Error("零静默率不应进入候选")
	}
}

func TestNaiveAlwaysZeroOnSilentDrops(t *testing.T) {
	o := baseObs()
	o.ErrorLogHits = 0 // PAWS 丢弃无日志
	n := EvaluateNaive(o)
	if n.DetectedIssues != 0 {
		t.Fatal("无错误日志时朴素做法必须零发现")
	}
	o.ErrorLogHits = 3
	if EvaluateNaive(o).DetectedIssues != 1 {
		t.Fatal("有日志时朴素做法才能发现问题")
	}
}

func TestAlternativeCausesExcluded(t *testing.T) {
	o := baseObs()
	o.CounterDelta[model.CntListenDrops] = 0
	o.CounterDelta[model.CntTCPTimeWaitOflow] = 0
	r := Diagnose(o)
	found := false
	for _, a := range r.AlternativeCauses {
		if strings.Contains(a, "ListenDrops") {
			found = true
		}
	}
	if !found {
		t.Fatal("ListenDrops 无增量时应明确排除半连接队列溢出")
	}
}
