package infer

import (
	"pawsim/internal/engine"
	"pawsim/internal/model"
	"pawsim/internal/tcp"
)

// BuildObservation 从仿真结果构造"服务器侧真实可见"的诊断输入。
// 关键约束：只使用真实机器上存在的信息——/proc 计数器和抓包摘要，
// 绝不读取 Result.EgressStats 这类仿真真值。
func BuildObservation(family model.KernelFamily, params model.KernelParams,
	trace []tcp.TraceLine, counterSamples []engine.CounterSample) Observation {
	// 计数器取首末快照之差
	var delta map[string]int64
	if len(counterSamples) >= 2 {
		delta = model.Delta(counterSamples[0].Server, counterSamples[len(counterSamples)-1].Server)
	} else if len(counterSamples) == 1 {
		delta = counterSamples[0].Server
	} else {
		delta = map[string]int64{}
	}

	// 抓包聚合：按服务器看到的对端键统计 SYN / SYNACK。
	// 仿真里 ACCEPT 即等价于回 SYNACK，DROP 即有去无回。
	type agg struct{ syn, ack int64 }
	m := map[string]*agg{}
	for _, ln := range trace {
		a := m[ln.PeerID]
		if a == nil {
			a = &agg{}
			m[ln.PeerID] = a
		}
		// 抓包按报文计数：每个 SYN 尝试都是一个报文
		a.syn++
		if ln.Verdict == "ACCEPT" {
			a.ack++
		}
	}
	pcaps := make([]PcapSummary, 0, len(m))
	for id, a := range m {
		pcaps = append(pcaps, PcapSummary{
			PeerID: id, SYNSeen: a.syn, SYNACKSent: a.ack,
		})
	}
	return Observation{
		Family: family, Params: params,
		CounterDelta: delta, Pcap: pcaps,
		// PAWS 静默丢弃无任何内核日志；TW 溢出同样静默。
		// 只有 backlog 等少数路径可能产生日志，本仿真保守设 0，
		// 体现"只看报错"的监控对该故障的零发现。
		ErrorLogHits: 0,
	}
}
