// Package infer 实现"从服务器侧可见证据反推静默丢包"的诊断逻辑。
// 输入刻意只包含真实运维拿得到的东西：/proc/net/netstat/snmp 计数器增量、
// 抓包摘要（哪些源地址有 SYN 无 SYNACK）、内核参数画像。
// PAWS 丢弃在服务器上没有任何报错，因此"只看报错"的朴素做法天然发现率为 0。
package infer

import (
	"sort"

	"pawsim/internal/model"
	"pawsim/internal/tcp"
)

// PcapSummary 是抓包工具聚合后的摘要：按服务器看到的对端键统计。
type PcapSummary struct {
	PeerID         string `json:"peer_id"`
	SYNSeen        int64  `json:"syn_seen"`
	SYNACKSent     int64  `json:"synack_sent"`
	RSTSeen        int64  `json:"rst_seen"`
	DistinctClient int    `json:"distinct_client_hint"` // 抓包侧可观测到的端口/主机多样性
}

// SilentRate = 有去无回的 SYN 占比。
func (p PcapSummary) SilentRate() float64 {
	if p.SYNSeen == 0 {
		return 0
	}
	return float64(p.SYNSeen-p.SYNACKSent) / float64(p.SYNSeen)
}

// Observation 是一次诊断的全部服务器侧输入（不含仿真真值）。
type Observation struct {
	Family       model.KernelFamily
	Params       model.KernelParams
	CounterDelta map[string]int64 // 观测窗口内计数器增量
	Pcap         []PcapSummary
	// ErrorLogHits 是 dmesg/messages 里与连接相关的报错条数。
	// PAWS 静默丢弃不会产生任何一条，这是对比基线的关键。
	ErrorLogHits int `json:"error_log_hits"`
}

// Hypothesis 是对某一个对端键的诊断结论。
type Hypothesis struct {
	PeerID     string  `json:"peer_id"`
	SilentRate float64 `json:"silent_rate"`
	Confidence string  `json:"confidence"` // high / medium / low / none
	Cause      string  `json:"cause"`
	Why        string  `json:"why"`
}

// Report 是整体诊断报告。
type Report struct {
	PawsPossible      bool         `json:"paws_possible"`
	Preconditions     []string     `json:"preconditions"`
	NaiveDetected     bool         `json:"naive_detected"` // 只看报错能否发现
	NaiveReason       string       `json:"naive_reason"`
	Hypotheses        []Hypothesis `json:"hypotheses"`
	AffectedPeers     []string     `json:"affected_peers"`
	AlternativeCauses []string     `json:"alternative_causes_excluded"`
}

// Diagnose 执行反推。
func Diagnose(obs Observation) Report {
	prof := model.Profiles[obs.Family]
	rep := Report{NaiveDetected: obs.ErrorLogHits > 0}
	if !rep.NaiveDetected {
		rep.NaiveReason = "dmesg/messages 零报错：PAWS 静默丢弃本就不产生日志，朴素监控必然漏报"
	}

	// 1) 前提条件：内核世代 + recycle + timestamps
	if !prof.RecycleSupported {
		rep.AlternativeCauses = append(rep.AlternativeCauses,
			"内核 4.12+ 已移除 recycle，tcp_tw_recycle 残留值不生效，排除该成因")
		return rep
	}
	if obs.Params.TCPTWRecycle != 1 {
		rep.AlternativeCauses = append(rep.AlternativeCauses,
			"tcp_tw_recycle=0，per-peer PAWS 门不存在，排除该成因")
		return rep
	}
	rep.Preconditions = append(rep.Preconditions, "内核支持 recycle 且 tcp_tw_recycle=1")
	if obs.Params.TCPTimestamp == 0 {
		rep.AlternativeCauses = append(rep.AlternativeCauses,
			"tcp_timestamps=0：没有时间戳选项就没有 PAWS 判定，排除该成因")
		return rep
	}
	rep.Preconditions = append(rep.Preconditions, "TCP 时间戳选项开启")
	if pawsCnt := obs.CounterDelta["TcpExtPAWSActive"] + obs.CounterDelta["TcpExtPAWSEstab"]; pawsCnt > 0 {
		rep.Preconditions = append(rep.Preconditions,
			"冷门 PAWS 计数器有增量（多数监控不采集，但抓包侧证据可独立成立）")
	}
	rep.PawsPossible = true

	// 2) 抓包侧：按对端键找"有 SYN 无 SYNACK"的高静默率对象
	type cand struct {
		h Hypothesis
		n int64
	}
	var cands []cand
	for _, p := range obs.Pcap {
		rate := p.SilentRate()
		h := Hypothesis{PeerID: p.PeerID, SilentRate: rate}
		switch {
		case rate >= 0.05 && p.SYNSeen >= 20:
			h.Confidence = "high"
			h.Cause = "recycle+时间戳 PAWS 静默丢弃（NAT 后多主机时间戳不一致）"
			h.Why = "同一对端键下 SYN 持续有去无回、无 RST、无错误日志，且服务器满足 recycle 前提"
		case rate >= 0.01 && p.SYNSeen >= 10:
			h.Confidence = "medium"
			h.Cause = "疑似 PAWS 静默丢弃，样本量偏小"
			h.Why = "静默率超过 1%，建议扩大抓包窗口复核"
		case rate > 0:
			h.Confidence = "low"
			h.Cause = "零星静默，可能是窗口过期后的正常重传/短暂拥塞"
			h.Why = "静默率低于 1%，不满足故障模式特征"
		default:
			h.Confidence = "none"
			h.Cause = "无异常"
		}
		if h.Confidence == "high" || h.Confidence == "medium" {
			cands = append(cands, cand{h, p.SYNSeen})
		}
	}
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].h.SilentRate != cands[j].h.SilentRate {
			return cands[i].h.SilentRate > cands[j].h.SilentRate
		}
		return cands[i].n > cands[j].n
	})
	for _, c := range cands {
		rep.Hypotheses = append(rep.Hypotheses, c.h)
		rep.AffectedPeers = append(rep.AffectedPeers, c.h.PeerID)
	}

	// 3) 排除其他成因
	if d := obs.CounterDelta[model.CntListenDrops]; d == 0 {
		rep.AlternativeCauses = append(rep.AlternativeCauses,
			"ListenDrops 无增量：排除 SYN 半连接队列溢出")
	} else {
		rep.AlternativeCauses = append(rep.AlternativeCauses,
			"ListenDrops 有增量：存在队列溢出成分，需与 PAWS 区分（队列丢弃对所有地址均匀发生）")
	}
	if d := obs.CounterDelta[model.CntTCPTimeWaitOflow]; d == 0 {
		rep.AlternativeCauses = append(rep.AlternativeCauses,
			"TCPTimeWaitOflow 无增量：排除 tw 桶打满")
	}
	if d := obs.CounterDelta[model.CntNoRoute]; d == 0 {
		rep.AlternativeCauses = append(rep.AlternativeCauses,
			"NoRoute/反向路径过滤无增量：排除路由与 rp_filter")
	}
	return rep
}

// NaiveBaseline 描述"只看服务器有没有报错"的做法。
type NaiveBaseline struct {
	DetectedIssues int `json:"detected_issues"`
	Note           string
}

func EvaluateNaive(obs Observation) NaiveBaseline {
	n := 0
	if obs.ErrorLogHits > 0 {
		n = 1 // 只有真正打日志的问题才会被发现
	}
	return NaiveBaseline{
		DetectedIssues: n,
		Note:           "PAWS 静默丢弃、tw 桶溢出均无日志；该做法对本次故障的发现数为 0",
	}
}

// PawsOnlyReasons 供验收模块按 trace 真值过滤。
func PawsOnlyReasons() map[string]bool {
	return map[string]bool{string(tcp.RPawsRecycleDrop): true}
}
