// Package scan 扫描一批服务器的 sysctl/参数快照，按规则引擎标出
// recycle+时间戳类问题及其他常见老参数坑。
package scan

import (
	"sort"

	"pawsim/internal/model"
)

// Severity 等级。
type Severity string

const (
	SevCritical Severity = "critical" // 正在踩坑或高概率踩坑
	SevWarn     Severity = "warn"
	SevInfo     Severity = "info"
)

// HostDump 是一台服务器的参数采集结果（模拟 /etc/sysctl.conf + uname + proc）。
type HostDump struct {
	Host   string             `json:"host"`
	Family model.KernelFamily `json:"kernel"`
	Params model.KernelParams `json:"params"`
	// 观测线索：是否存在 NAT/LB 后多用户共享源地址的部署形态
	BehindSNATLB bool `json:"behind_snat_lb"`
	// 历史故障标签（可选，用于规则验证）
	Notes string `json:"notes"`
}

// Finding 是一条命中的规则。
type Finding struct {
	RuleID   string   `json:"rule_id"`
	Severity Severity `json:"severity"`
	Title    string   `json:"title"`
	Detail   string   `json:"detail"`
	Advice   string   `json:"advice"`
}

// HostReport 是一台机器的扫描结果。
type HostReport struct {
	Host     string    `json:"host"`
	Family   string    `json:"kernel"`
	Findings []Finding `json:"findings"`
	Score    int       `json:"risk_score"` // 0-100，critical=40 / warn=15 / info=5
}

type rule struct {
	id     string
	sev    Severity
	title  string
	match  func(h HostDump, p model.KernelProfile) bool
	detail func(h HostDump) string
	advice string
}

// rules 覆盖 recycle 主坑与同类"老优化文章"遗留参数坑。
var rules = []rule{
	{
		id: "PAWS-001", sev: SevCritical,
		title: "tcp_tw_recycle=1 且时间戳开启，NAT 后多主机必然触发静默丢包",
		match: func(h HostDump, p model.KernelProfile) bool {
			return p.RecycleActive(h.Params) && h.Params.TCPTimestamp != 0 && h.BehindSNATLB
		},
		detail: func(h HostDump) string {
			return "服务器按源地址记录对端时间戳，SNAT-LB/NAT 后大量主机共享同一地址且 tsval 起点走速不同，60s 窗口内较小 tsval 的 SYN 被静默丢弃，无任何报错"
		},
		advice: "立即设置 net.ipv4.tcp_tw_recycle=0；这是 4.12 已被内核移除的参数，没有保留价值",
	},
	{
		id: "PAWS-002", sev: SevWarn,
		title: "tcp_tw_recycle=1 且时间戳开启（暂未发现 SNAT 部署，风险随网络改造出现）",
		match: func(h HostDump, p model.KernelProfile) bool {
			return p.RecycleActive(h.Params) && h.Params.TCPTimestamp != 0 && !h.BehindSNATLB
		},
		detail: func(h HostDump) string {
			return "当前未见共享源地址，但一旦引入 NAT/LB 或更换网络出口即触发 PAWS 静默丢包"
		},
		advice: "主动关闭 tcp_tw_recycle，避免换出口时踩坑",
	},
	{
		id: "PAWS-003", sev: SevInfo,
		title: "4.12+ 内核上 tcp_tw_recycle 残留配置（已不生效，建议清理）",
		match: func(h HostDump, p model.KernelProfile) bool {
			return !p.RecycleSupported && h.Params.TCPTWRecycle == 1
		},
		detail: func(h HostDump) string {
			return "内核 4.12 起移除了 recycle，sysctl 里的=1 只是无效兼容项，误导排障"
		},
		advice: "从 sysctl 配置文件删除该行，避免被误判为风险项",
	},
	{
		id: "TW-010", sev: SevWarn,
		title: "tcp_max_tw_buckets 被调得过低，TIME_WAIT 溢出会静默销毁连接",
		match: func(h HostDump, p model.KernelProfile) bool {
			return h.Params.TCPMaxTWBacklog > 0 && h.Params.TCPMaxTWBacklog < 16384
		},
		detail: func(h HostDump) string {
			return "桶满后新 TIME_WAIT 直接销毁并递增 TCPTimeWaitOflow，同样无日志，表现为偶发连接异常"
		},
		advice: "恢复发行版默认值或按内存上调；短连接服务不要靠压小 tw 桶",
	},
	{
		id: "BACKLOG-020", sev: SevWarn,
		title: "somaxconn / tcp_max_syn_backlog 小于现代高并发基线",
		match: func(h HostDump, p model.KernelProfile) bool {
			return h.Params.Somaxconn < 1024 || h.Params.TCPSynBacklog < 1024
		},
		detail: func(h HostDump) string {
			return "突发流量下半连接/全连接队列溢出产生 ListenDrops，客户端表现为建连超时"
		},
		advice: "somaxconn>=4096、tcp_max_syn_backlog>=4096，并同步调大应用 listen() backlog",
	},
	{
		id: "REUSE-030", sev: SevInfo,
		title: "tcp_tw_reuse 与 recycle 被混为一谈的常见误解",
		match: func(h HostDump, p model.KernelProfile) bool {
			return h.Params.TCPTWReuse == 1 && h.Params.TCPTWRecycle == 1
		},
		detail: func(h HostDump) string {
			return "reuse 只帮助本机主动向外建连时复用 TW，不参与入向 PAWS 判定；开着 reuse 不能替代关 recycle"
		},
		advice: "保留 reuse=1/2 无妨，但不要据此认为 recycle 风险已缓解",
	},
	{
		id: "CT-040", sev: SevWarn,
		title: "nf_conntrack_max 偏小，表满会丢包且报错容易被忽略",
		match: func(h HostDump, p model.KernelProfile) bool {
			return h.Params.ConntrackMax > 0 && h.Params.ConntrackMax < 32768
		},
		detail: func(h HostDump) string {
			return "conntrack 表满后新流被 nf_conntrack: table full 丢弃，长连接默认 5 天超时会持续吃表"
		},
		advice: "上调 nf_conntrack_max 并调小 established 超时；无状态转发场景考虑跳过 conntrack",
	},
	{
		id: "TS-050", sev: SevInfo,
		title: "tcp_timestamps=0 关闭时间戳",
		match: func(h HostDump, p model.KernelProfile) bool {
			return h.Params.TCPTimestamp == 0
		},
		detail: func(h HostDump) string {
			return "关时间戳能绕开 PAWS，但同时失去 RTT 测量、RTTM 与防序列号回绕能力，现代内核不推荐"
		},
		advice: "保持 timestamps=1/2，通过关 recycle 而不是关时间戳解决问题",
	},
	{
		id: "FIN-060", sev: SevInfo,
		title: "tcp_fin_timeout 被极端调小",
		match: func(h HostDump, p model.KernelProfile) bool {
			return h.Params.TCPTWTimeout > 0 && h.Params.TCPTWTimeout < 10
		},
		detail: func(h HostDump) string {
			return "过短的 FIN/TW 超时可能让对端重传的 FIN 走到无连接状态，回 RST，偶现断连"
		},
		advice: "不要低于 15s；降低连接占用优先用 reuse/扩容，而非压缩超时",
	},
}

// Scan 执行规则引擎。
func Scan(hosts []HostDump) []HostReport {
	out := make([]HostReport, 0, len(hosts))
	for _, h := range hosts {
		p := model.Profiles[h.Family]
		hr := HostReport{Host: h.Host, Family: string(h.Family)}
		for _, r := range rules {
			if r.match(h, p) {
				f := Finding{
					RuleID: r.id, Severity: r.sev, Title: r.title, Advice: r.advice,
				}
				if r.detail != nil {
					f.Detail = r.detail(h)
				}
				hr.Findings = append(hr.Findings, f)
				switch r.sev {
				case SevCritical:
					hr.Score += 40
				case SevWarn:
					hr.Score += 15
				default:
					hr.Score += 5
				}
			}
		}
		if hr.Score > 100 {
			hr.Score = 100
		}
		sort.SliceStable(hr.Findings, func(i, j int) bool {
			return rank(hr.Findings[i].Severity) < rank(hr.Findings[j].Severity)
		})
		out = append(out, hr)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Score > out[j].Score })
	return out
}

func rank(s Severity) int {
	switch s {
	case SevCritical:
		return 0
	case SevWarn:
		return 1
	default:
		return 2
	}
}
