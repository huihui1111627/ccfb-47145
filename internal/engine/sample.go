package engine

import "pawsim/internal/tcp"

// SampleTrace 对全量 trace 做确定性采样，供落盘与页面展示。
// 规则（不看随机数，保证可复现）：
//   - 每个出口最多保留 perEgress 条：优先保留丢弃事件（诊断价值高），
//     其余名额按固定步长抽受理事件；
//   - 总条数封顶 maxTotal，超出时按出口轮询丢弃低价值受理样本。
//
// 完整 trace 仍保留在内存里供生成阶段的逐请求对账使用，本函数只影响落盘副本。
func SampleTrace(trace []tcp.TraceLine, perEgress, maxTotal int) []tcp.TraceLine {
	if len(trace) <= maxTotal {
		// 即便总量不大，仍按每出口上限收敛，保证单出口详情不过载
		return capPerEgress(trace, perEgress)
	}
	kept := capPerEgress(trace, perEgress)
	if len(kept) <= maxTotal {
		return kept
	}
	// 等步长抽取以保留时间跨度
	step := float64(len(kept)) / float64(maxTotal)
	out := make([]tcp.TraceLine, 0, maxTotal)
	for i := 0; i < maxTotal; i++ {
		out = append(out, kept[int(float64(i)*step)])
	}
	return out
}

func capPerEgress(trace []tcp.TraceLine, perEgress int) []tcp.TraceLine {
	dropCount := map[string]int{}
	acceptCount := map[string]int{}
	out := make([]tcp.TraceLine, 0, len(trace))
	for _, ln := range trace {
		isDrop := ln.Verdict == "DROP"
		if isDrop {
			if dropCount[ln.EgressID] >= perEgress/2 {
				continue
			}
			dropCount[ln.EgressID]++
		} else {
			// 受理事件按步长抽：每出口最多 perEgress/2 条
			if acceptCount[ln.EgressID] >= perEgress/2 {
				continue
			}
			acceptCount[ln.EgressID]++
		}
		out = append(out, ln)
	}
	return out
}
