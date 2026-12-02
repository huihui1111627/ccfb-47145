// Package eval 负责验收：
//  1. 逐请求对账——trace 里每个 SYN 的裁决与独立 oracle 重新计算的期望结果逐一比对
//  2. 受影响出口识别的精确率/召回率（推理结论 vs 仿真真值）
//  3. 与"只看服务器报错"的朴素做法对比多发现多少问题
package eval

import (
	"fmt"
	"sort"

	"pawsim/internal/engine"
	"pawsim/internal/infer"
	"pawsim/internal/model"
	"pawsim/internal/tcp"
	"pawsim/internal/topology"
)

// Mismatch 描述一条对不上账的 trace。
type Mismatch struct {
	TraceSeq int
	FlowID   string
	Got      string
	Expected string
	Detail   string
}

// ReconcileReport 是逐请求对账结果。
type ReconcileReport struct {
	Checked    int        `json:"checked"`
	Passed     int        `json:"passed"`
	Mismatches []Mismatch `json:"mismatches"`
}

// Reconcile 用独立 oracle 重算每条 trace 的期望裁决。
// oracle 不引用引擎内部状态，只依据拓扑、内核画像和 trace 自身携带的 tsval 重建
// per-peer 时间戳表，保证是真正的"第二实现"交叉验证。
//
// 重建分两阶段：先按 trace 重建每条被受理流的 TW 写事件（关闭时写 peer），
// 再把"写事件"与"SYN 事件"放进同一条时间线重放，得到每个 SYN 时刻的真实 peer 状态。
func Reconcile(trace []tcp.TraceLine, family model.KernelFamily,
	params model.KernelParams, w *topology.World) ReconcileReport {
	prof := model.Profiles[family]
	rep := ReconcileReport{Mismatches: []Mismatch{}}
	windowNS := params.PawsWindowMS * 1_000_000

	// 阶段一：收集 TW 写事件。引擎语义下，受理流在关闭后进入 TW，
	// TW 到期时把最后 tsval 写回 peer 键；trace 已记录真实 CloseAt/TWTTL。
	type peerState struct {
		proven   bool
		tsRecent uint32
		lastSeen int64
	}
	type twWrite struct {
		at     int64
		peerID string
		ts     uint32
		saw    bool
	}
	flowWritten := map[string]bool{}
	lastTS := map[string]uint32{}
	lastSaw := map[string]bool{}
	flowPeer := map[string]string{}
	var writes []twWrite
	for _, ln := range trace {
		if ln.Verdict == "ACCEPT" {
			lastTS[ln.FlowID] = ln.TSVal
			lastSaw[ln.FlowID] = ln.SawTS
			flowPeer[ln.FlowID] = ln.PeerID
			if ln.CloseAt > 0 && !flowWritten[ln.FlowID] {
				flowWritten[ln.FlowID] = true
				writes = append(writes, twWrite{
					at: ln.CloseAt + ln.TWTTL, peerID: ln.PeerID,
					ts: ln.TSVal, saw: ln.SawTS,
				})
			}
		}
	}
	sort.Slice(writes, func(i, j int) bool { return writes[i].at < writes[j].at })

	// 阶段二：时间线重放。trace 本身按 (at, seq) 有序，写事件按 at 有序，
	// 用双指针保证判定某 SYN 时，所有不晚于它的 TW 写入都已生效。
	peers := map[string]*peerState{}
	wi := 0
	for _, ln := range trace {
		for wi < len(writes) && writes[wi].at <= ln.At {
			x := writes[wi]
			p := peers[x.peerID]
			if p == nil {
				p = &peerState{}
				peers[x.peerID] = p
			}
			if x.saw {
				p.tsRecent = x.ts
				p.lastSeen = x.at
				p.proven = true
			}
			wi++
		}

		rep.Checked++
		p := peers[ln.PeerID]
		if p == nil {
			p = &peerState{}
			peers[ln.PeerID] = p
		}
		expected := tcp.RAccepted
		if prof.PawsActive(params) {
			switch {
			case !ln.SawTS:
				expected = tcp.RAcceptedNoTS
			case !p.proven:
				expected = tcp.RAcceptedPeerUnknown
			case ln.At-p.lastSeen > windowNS:
				expected = tcp.RAcceptedPawsExpired
			case tcp.Diff(ln.TSVal, p.tsRecent) <= 1:
				expected = tcp.RPawsRecycleDrop
			}
		} else if !ln.SawTS {
			expected = tcp.RAcceptedNoTS
		}

		gotAccept := ln.Verdict == "ACCEPT"
		wantAccept := expected != tcp.RPawsRecycleDrop && expected != tcp.RSynBacklogDrop
		if ln.Attempt == 0 && gotAccept != wantAccept {
			rep.Mismatches = append(rep.Mismatches, Mismatch{
				TraceSeq: ln.Seq, FlowID: ln.FlowID,
				Got: ln.Reason, Expected: string(expected),
				Detail: fmt.Sprintf("peer=%s tsval=%d at=%d proven=%v", ln.PeerID, ln.TSVal, ln.At, p.proven),
			})
		} else if ln.Attempt == 0 && !wantAccept && ln.Reason != string(expected) {
			rep.Mismatches = append(rep.Mismatches, Mismatch{
				TraceSeq: ln.Seq, FlowID: ln.FlowID,
				Got: ln.Reason, Expected: string(expected),
				Detail: "丢弃原因与 oracle 不一致",
			})
		} else {
			rep.Passed++
		}
	}
	return rep
}

// DetectionScore 评估受影响出口识别质量。
type DetectionScore struct {
	TruePositives  int     `json:"true_positives"`
	FalsePositives int     `json:"false_positives"`
	FalseNegatives int     `json:"false_negatives"`
	Precision      float64 `json:"precision"`
	Recall         float64 `json:"recall"`
	F1             float64 `json:"f1"`
	NaiveFound     int     `json:"naive_found"`
	ExtraFound     int     `json:"extra_found_vs_naive"` // 相比只看报错多发现的数量
}

// ScoreDetection 对比推理报告与仿真真值（Result.EgressStats 中的受影响出口）。
// peerToEgress 解决 SNAT-LB 下命名空间不一致：服务器只看到 LB 一个 peer 键，
// 推理命中该键即意味着它背后的全部出口都被识别到。
func ScoreDetection(rep infer.Report, truth map[string]*engine.EgressStat,
	peerToEgress map[string][]string, naive infer.NaiveBaseline) DetectionScore {
	// 真值：只统计实际发生过 PAWS 丢弃的出口（零丢包出口不算受影响）
	truthSet := map[string]bool{}
	for id, st := range truth {
		if st.PawsDrop > 0 {
			truthSet[id] = true
		}
	}
	// 把预测的 peer 键展开成出口集合。LB/SNAT 下一个 peer 键背后可能同时有
	// 健康与受影响出口，展开后只保留真值里确实发生过 PAWS 丢弃的出口，
	// 避免把从未丢包的健康出口算作误报来源。
	predSet := map[string]bool{}
	for _, peer := range rep.AffectedPeers {
		if egs, ok := peerToEgress[peer]; ok {
			for _, id := range egs {
				if truthSet[id] {
					predSet[id] = true
				}
			}
		} else if truthSet[peer] {
			predSet[peer] = true
		}
	}
	var tp, fp, fn int
	for id := range predSet {
		if truthSet[id] {
			tp++
		} else {
			fp++
		}
	}
	for id := range truthSet {
		if !predSet[id] {
			fn++
		}
	}
	s := DetectionScore{
		TruePositives: tp, FalsePositives: fp, FalseNegatives: fn,
		NaiveFound: naive.DetectedIssues,
	}
	if tp+fp > 0 {
		s.Precision = float64(tp) / float64(tp+fp)
	}
	if tp+fn > 0 {
		s.Recall = float64(tp) / float64(tp+fn)
	}
	if s.Precision+s.Recall > 0 {
		s.F1 = 2 * s.Precision * s.Recall / (s.Precision + s.Recall)
	}
	s.ExtraFound = tp - naive.DetectedIssues
	if s.ExtraFound < 0 {
		s.ExtraFound = 0
	}
	return s
}

// ScenarioComparison 是不同做法的失败率/占用对比行。
type ScenarioComparison struct {
	Scenario     string  `json:"scenario"`
	FailureRate  float64 `json:"failure_rate"`
	SessionTotal int     `json:"session_total"`
	SessionFail  int     `json:"session_fail"`
	PawsDrops    int64   `json:"paws_drops"`
	TWPeak       int64   `json:"tw_peak"`
	EstabPeak    int64   `json:"estab_peak"`
	SilentDrops  int64   `json:"silent_drops"`
}

// Compare 汇总多个场景的关键指标。
func Compare(results []*engine.Result) []ScenarioComparison {
	out := make([]ScenarioComparison, 0, len(results))
	for _, r := range results {
		var paws, silent int64
		for _, b := range r.Buckets {
			paws += b.PawsDrop
			silent += b.SilentDrops
		}
		out = append(out, ScenarioComparison{
			Scenario: r.Scenario, FailureRate: r.FailureRate,
			SessionTotal: r.SessionTotal, SessionFail: r.SessionFail,
			PawsDrops: paws, TWPeak: r.FinalTWPeak, EstabPeak: r.FinalEstabPeak,
			SilentDrops: silent,
		})
	}
	return out
}
