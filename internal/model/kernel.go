// Package model 定义内核参数、内核版本行为画像与 SNMP 计数器。
package model

// KernelParams 对应一台接入服务器上和连接回收 / 时间戳 / 连接跟踪相关的可调参数。
// 字段名尽量与 Linux sysctl / proc 中的名字保持一致，便于扫描模块直接对账。
type KernelParams struct {
	TCPTimestamp    int   `json:"net.ipv4.tcp_timestamps"` // 0 关闭; 1 开启; 2 随机化每连接偏移(4.10+ 部分厂商回移)
	TCPTWRecycle    int   `json:"net.ipv4.tcp_tw_recycle"` // 0/1; 4.12 起内核移除，旧值被忽略
	TCPTWReuse      int   `json:"net.ipv4.tcp_tw_reuse"`   // 0/1/2; 只影响主动连接方，服务器侧不依赖它做 PAWS
	TCPMaxTWBacklog int   `json:"net.ipv4.tcp_max_tw_buckets"`
	TCPTWTimeout    int64 `json:"net.ipv4.tcp_fin_timeout"` // 秒，简化建模中同时作为 tw 超时的基准
	TCPSynBacklog   int   `json:"net.ipv4.tcp_max_syn_backlog"`
	Somaxconn       int   `json:"net.core.somaxconn"`
	// 以下为 conntrack 相关；未启用 conntrack 的机器留 0。
	ConntrackMax       int   `json:"net.netfilter.nf_conntrack_max"`
	ConntrackTcpTWEout int64 `json:"net.netfilter.nf_conntrack_tcp_timeout_time_wait"`
	ConntrackTcpEstTO  int64 `json:"net.netfilter.nf_conntrack_tcp_timeout_established"`

	// PawsWindowMS 是 PAWS 对端时间戳状态的有效窗口。上游内核硬编码 60s
	// (TCP_PAWS_MSL)，扫描/推演模块允许显式调整以做"调回收时间"场景。
	PawsWindowMS int64 `json:"paws_window_ms"`
}

// KernelFamily 抽象常见内核世代的行为差异。
type KernelFamily string

const (
	K26   KernelFamily = "2.6.32" // RHEL6 时代：recycle+PAWS 完整生效
	K310  KernelFamily = "3.10"   // RHEL7 时代：行为同 2.6，recycle 仍存在
	K49   KernelFamily = "4.9"    // 4.12 之前的最后一个长期分支：recycle 仍存在
	K414  KernelFamily = "4.14"   // 4.12 起 recycle 被移除，写 sysctl 也不生效
	K54   KernelFamily = "5.4"    // 现代 LTS：无 recycle；timestamps=2 每连接随机
	K515  KernelFamily = "5.15"
	KBack KernelFamily = "vendor-backport" // 厂商回移了随机时间戳但保留 recycle 的特殊画像
)

// KernelProfile 描述某个内核世代对相关参数的真实反应。
type KernelProfile struct {
	Family           KernelFamily
	Major, Minor     int
	RecycleSupported bool // 4.12 起为 false
	ReuseLoopback    bool // 4.1(26) 起 reuse=2 仅 loopback 生效，这里只做记录
	RandTSPerConn    bool // timestamps=2 时每连接随机偏移（对入向 PAWS 判定无帮助，仅文档化）
	Note             string
}

// Profiles 按 family 索引的行为画像表。
var Profiles = map[KernelFamily]KernelProfile{
	K26:  {K26, 2, 6, true, false, false, "RHEL6 时代内核，recycle + per-peer 时间戳 PAWS 全部生效"},
	K310: {K310, 3, 10, true, false, false, "RHEL7 时代内核，recycle 语义与 2.6 一致"},
	K49:  {K49, 4, 9, true, false, false, "4.12 前最后一个保留 recycle 的 LTS"},
	K414: {K414, 4, 14, false, false, false, "4.12 移除了 tcp_tw_recycle，sysctl 保留为无效兼容项"},
	K54:  {K54, 5, 4, false, false, true, "无 recycle；timestamps=2 时每连接随机时间戳偏移"},
	K515: {K515, 5, 15, false, false, true, "现代 LTS，行为与 5.4 一致并持续维护 tcp_metrics"},
	KBack: {KBack, 4, 18, true, false, true,
		"厂商回移内核：保留 recycle，同时 timestamps=2 提供每连接随机（对服务器入向判定无保护作用）"},
}

// RecycleActive 返回在该画像下 recycle 是否真的在协议栈里生效。
// 这是扫描模块的关键判定：4.12+ 机器即使 sysctl 文件里残留 recycle=1 也不会踩坑。
func (p KernelProfile) RecycleActive(params KernelParams) bool {
	return p.RecycleSupported && params.TCPTWRecycle == 1
}

// PawsActive 返回入向 SYN 是否会走 per-peer 时间戳 PAWS 门：
// 必须 recycle 生效且时间戳选项开启。
func (p KernelProfile) PawsActive(params KernelParams) bool {
	return p.RecycleActive(params) && params.TCPTimestamp != 0
}

// DefaultParams 返回该世代常见发行版的出厂/常见调优后的参数组合。
func DefaultParams(f KernelFamily) KernelParams {
	base := KernelParams{
		TCPTimestamp:       1,
		TCPTWReuse:         2,
		TCPMaxTWBacklog:    4096,
		TCPTWTimeout:       60,
		TCPSynBacklog:      1024,
		Somaxconn:          4096,
		ConntrackMax:       65536,
		ConntrackTcpTWEout: 120,
		ConntrackTcpEstTO:  432000,
		PawsWindowMS:       60000,
	}
	switch f {
	case K26, K310:
		base.TCPTWRecycle = 1 // 当年网上"优化文章"的标配
		base.TCPTimestamp = 1
		base.TCPMaxTWBacklog = 262144
		base.TCPSynBacklog = 8192
	case K49:
		base.TCPTWRecycle = 1
	case K414, K54, K515:
		base.TCPTWRecycle = 0 // sysctl 仍存在但已无效
		base.TCPTimestamp = 2
	case KBack:
		base.TCPTWRecycle = 1
		base.TCPTimestamp = 2
	}
	return base
}
