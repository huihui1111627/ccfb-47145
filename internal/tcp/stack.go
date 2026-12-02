package tcp

import (
	"container/heap"
	"fmt"

	"pawsim/internal/model"
)

// Verdict 是一个建连请求在服务器协议栈里的最终去向。
type Verdict int

const (
	VAccept Verdict = iota // 回 SYNACK，进入握手
	VDrop                  // 静默丢弃，不回任何包，无日志
)

// Reason 记录丢弃/接受的具体规则，验收时逐请求对账。
type Reason string

const (
	RAccepted            Reason = "accepted"                     // 正常受理
	RAcceptedNoTS        Reason = "accepted-no-timestamp"        // 对端没带时间戳，PAWS 门不适用
	RAcceptedPawsExpired Reason = "accepted-paws-window-expired" // 60s 门已过期，旧 ts 也受理
	RAcceptedPeerUnknown Reason = "accepted-peer-unknown"        // 该地址还没有 proven 的时间戳记录
	RPawsRecycleDrop     Reason = "drop-paws-recycle"            // 核心坑：recycle+时间戳，ts 不增反被静默丢
	RSynBacklogDrop      Reason = "drop-syn-backlog-full"        // tcp_max_syn_backlog 满（或 syncookie 未启用）
	RTWBucketDrop        Reason = "drop-tw-bucket-full"          // tcp_max_tw_buckets 满，tw 直接销毁（不影响 SYN，计入资源视图）
)

// IsSilent 对应真实内核行为：这些丢弃没有任何 printk/错误日志，
// 运维"只看服务器有没有报错"时完全不可见。
func IsSilent(r Reason) bool {
	switch r {
	case RPawsRecycleDrop, RTWBucketDrop:
		return true
	default:
		return false
	}
}

// SYNRequest 是到达服务器的一个建连请求（已过 NAT/LB）。
type SYNRequest struct {
	FlowID     string // 全局唯一连接标识（引擎生成）
	PeerID     string // 服务器看到的对端键（LB/SNAT 后通常是出口 IP）
	ClientID   string // 真实发起主机（保留客户端地址的 LB 下与 PeerID 同源）
	Attempt    int    // 第几次重传（0 = 首次）
	At         int64  // 到达时刻（纳秒）
	SawTS      bool   // 是否携带 TCP 时间戳选项
	TSVal      uint32 // tsval
	SourceIP   string // 报文源 IP（展示用）
	SourcePort uint16
}

// twEntry 是一条 TIME_WAIT 记录。
type twEntry struct {
	flowID string
	peerID string
	expire int64
	sawTS  bool
	tsval  uint32 // 关闭时刻对端最后时间戳，回收时写入 peer 表
}

// Stack 是一台服务器的入向 TCP 协议栈仿真。
type Stack struct {
	Name    string
	Profile model.KernelProfile
	Params  model.KernelParams
	Cnt     *model.Counters

	peers *PeerTable
	tw    map[string]*twEntry // flowID -> tw
	twN   int
	// 到期小顶堆：让 TW 老化从"每事件全表扫描"降为"每条目一次入堆/出堆"，
	// 大体量短连接仿真下避免 O(事件数 × TW 数) 的二次复杂度。
	twHeap twExpiryHeap

	// 半连接（SYN_RCVD）数量，简化为按当前在握手中的流计数。
	synBacklog  int
	heldBacklog map[string]bool // 持有半连接槽的 flow，防止重传/失败路径泄漏槽位
	// 全连接 accept 队列占用，仿真里握手完成即被应用取走，默认不积压；
	// 可通过 SlowAppAccept 注入应用取走过慢的场景。
	acceptQ int
	SlowApp bool
}

func NewStack(name string, profile model.KernelProfile, params model.KernelParams, cnt *model.Counters) *Stack {
	return &Stack{
		Name: name, Profile: profile, Params: params, Cnt: cnt,
		peers: NewPeerTable(), tw: make(map[string]*twEntry),
		heldBacklog: make(map[string]bool),
	}
}

// PawsActive 暴露给引擎/页面：该栈当前是否真的启用了 per-peer 时间戳门。
func (s *Stack) PawsActive() bool { return s.Profile.PawsActive(s.Params) }

// RecycleActive 暴露快速回收是否生效。
func (s *Stack) RecycleActive() bool { return s.Profile.RecycleActive(s.Params) }

// OnSYN 处理一个入向 SYN，返回裁决与原因。整个过程严格按内核顺序：
//  1. recycle 开启时的 per-peer PAWS 门（静默丢，发生在分配任何队列槽之前）
//  2. SYN 队列容量检查（ListenDrops，可能触发 syncookie——本仿真默认不开）
//  3. 受理，占用半连接槽
func (s *Stack) OnSYN(req SYNRequest) (Verdict, Reason) {
	s.Cnt.Inc(model.CntInSegs)

	// 1. PAWS 门（仅 recycle+timestamps 真正生效时存在）。
	//    被丢的 SYN 不占用任何队列资源——这与"服务器毫无压力却不回包"的现象一致。
	if s.PawsActive() {
		p := s.peers.Get(req.PeerID)
		p.LastSYN = req.At
		windowNS := s.Params.PawsWindowMS * 1_000_000
		if PawsReject(p, req.At, req.TSVal, req.SawTS, windowNS, 1) {
			s.silentPawsCount()
			return VDrop, RPawsRecycleDrop
		}
	}

	// 2. 半连接队列
	if s.synBacklog >= s.Params.TCPSynBacklog {
		s.Cnt.Inc(model.CntListenDrops)
		return VDrop, RSynBacklogDrop
	}

	// 3. 受理并占用半连接槽（仅首次受理占槽，重传 SYN 不重复占）
	if !s.heldBacklog[req.FlowID] {
		s.synBacklog++
		s.heldBacklog[req.FlowID] = true
	}
	if req.Attempt == 0 {
		// 与 netstat 语义对齐：每个被动连接只记一次，SYN 重传不重复计数
		s.Cnt.Inc(model.CntPassiveOpens)
	}
	return VAccept, s.acceptReason(req)
}

func (s *Stack) acceptReason(req SYNRequest) Reason {
	if !req.SawTS {
		return RAcceptedNoTS
	}
	if !s.PawsActive() {
		return RAccepted
	}
	p := s.peers.Get(req.PeerID)
	if !p.Proven {
		return RAcceptedPeerUnknown
	}
	windowNS := s.Params.PawsWindowMS * 1_000_000
	if req.At-p.LastSeen > windowNS {
		return RAcceptedPawsExpired
	}
	return RAccepted
}

// silentPawsCount 按内核世代记账：
//   - 2.6.32/3.10：计入 TcpExtPAWSActive（冷门计数器，无报错、无日志）
//   - 4.9：计入 PAWSEstab 同源路径的静默丢弃；4.12+ 根本进不来
//
// 同时写一份仿真专用真值 PawsSYNDrop（不导出给"服务器可见视图"）。
func (s *Stack) silentPawsCount() {
	switch s.Profile.Family {
	case model.K26, model.K310:
		s.Cnt.Add("TcpExtPAWSActive", 1)
	default:
		s.Cnt.Add("TcpExtPAWSEstab", 1)
	}
	s.Cnt.Add("PawsSYNDrop", 1) // 仿真真值，真实机器不存在这个名字
}

// HandshakeDone 由引擎在三次握手完成后调用，释放半连接槽；
// 应用取走过慢时占用 accept 队列（本仿真默认立即取走）。
func (s *Stack) HandshakeDone(flowID string) {
	if s.heldBacklog[flowID] {
		s.heldBacklog[flowID] = false
		if s.synBacklog > 0 {
			s.synBacklog--
		}
	}
	if s.SlowApp {
		s.acceptQ++
	}
}

// ReleaseBacklog 供失败路径兜底，防止半连接槽泄漏（每流最多持有一个槽）。
func (s *Stack) ReleaseBacklog(flowID string) {
	if s.heldBacklog[flowID] {
		s.heldBacklog[flowID] = false
		if s.synBacklog > 0 {
			s.synBacklog--
		}
	}
}

// EnterTimeWait 在连接主动关闭后调用，按 recycle 语义计算 TW 存活时间并入表。
// 返回该连接实际占用 TW 的时长（纳秒），供连接数占用统计。
func (s *Stack) EnterTimeWait(flowID, peerID string, sawTS bool, lastPeerTS uint32, now int64) (int64, Reason) {
	delete(s.heldBacklog, flowID) // 防御性清理：正常路径已在 HandshakeDone 释放
	if s.twN >= s.Params.TCPMaxTWBacklog {
		// tcp_tw_buckets 满：内核直接销毁新 tw 并递增 TCPTimeWaitOflow，
		// 同样静默、无日志。
		s.Cnt.Inc(model.CntTCPTimeWaitOflow)
		return 0, RTWBucketDrop
	}
	base := s.Params.TCPTWTimeout * 1_000_000_000
	ttl := base
	if s.RecycleActive() {
		// recycle 下 RTO 驱动的快速回收：LAN/同机房约 3.5*RTO，
		// 仿真按典型 0.7~3s 区间取值（0.7s 为常见 Linux 行为）。
		ttl = 700 * 1_000_000
		s.Cnt.Inc(model.CntTWRecycled)
	}
	e := &twEntry{
		flowID: flowID, peerID: peerID, expire: now + ttl,
		sawTS: sawTS, tsval: lastPeerTS,
	}
	s.tw[flowID] = e
	heap.Push(&s.twHeap, e)
	s.twN++
	return ttl, RAccepted
}

// Tick 推进到时刻 now：到期 TW 写回 per-peer 时间戳状态后清除。
// 注意顺序——TSRecent 只在 TW 结束/回收时落盘，这是复现"窗口内被丢"的关键。
// 用到期堆只处理真正到期的条目，复杂度与 TW 总数解耦。
func (s *Stack) Tick(now int64) {
	for s.twHeap.Len() > 0 && s.twHeap[0].expire <= now {
		e := heap.Pop(&s.twHeap).(*twEntry)
		// 桶溢出等路径可能已从 map 删除，堆里若残留则跳过
		if _, ok := s.tw[e.flowID]; !ok {
			continue
		}
		s.peers.SaveOnClose(e.peerID, e.tsval, e.sawTS, now)
		delete(s.tw, e.flowID)
		s.twN--
	}
}

// PeerSnapshot 供页面与推理模块读取（不暴露内部指针的可变方法）。
func (s *Stack) PeerSnapshot(id string) (PeerState, bool) {
	p, ok := s.peers.m[id]
	if !ok {
		return PeerState{}, false
	}
	return *p, true
}

// TWCount / Backlog 供资源占用曲线使用。
func (s *Stack) TWCount() int   { return s.twN }
func (s *Stack) Backlog() int   { return s.synBacklog }
func (s *Stack) AcceptQ() int   { return s.acceptQ }
func (s *Stack) PeerCount() int { return len(s.peers.m) }

func (r Reason) String() string { return string(r) }

func (v Verdict) String() string {
	if v == VAccept {
		return "ACCEPT"
	}
	return "DROP"
}

// TraceLine 是每个建连请求的逐请求对账记录。
type TraceLine struct {
	Seq        int    `json:"seq"`
	At         int64  `json:"at"`
	FlowID     string `json:"flow_id"`
	Attempt    int    `json:"attempt"`
	ClientID   string `json:"client_id"`
	EgressID   string `json:"egress_id"`
	PeerID     string `json:"peer_id"` // 服务器视角
	SawTS      bool   `json:"saw_ts"`
	TSVal      uint32 `json:"tsval"`
	Verdict    string `json:"verdict"`
	Reason     string `json:"reason"`
	Silent     bool   `json:"silent"`
	KernelHint string `json:"kernel_hint"` // 该内核世代下对应哪个真实计数器/为何无报错
	CloseAt    int64  `json:"close_at"`    // 该流进入 TIME_WAIT 的时刻（oracle 重建 peer 写入用）
	TWTTL      int64  `json:"tw_ttl"`      // 该流 TIME_WAIT 实际存活时长
}

func (s *Stack) HintFor(r Reason) string {
	switch r {
	case RPawsRecycleDrop:
		if s.Profile.Family == model.K26 || s.Profile.Family == model.K310 {
			return fmt.Sprintf("静默丢弃；仅冷门计数器 TcpExtPAWSActive+1，无 printk；内核=%s", s.Profile.Family)
		}
		return fmt.Sprintf("静默丢弃；无报错无日志；内核=%s", s.Profile.Family)
	case RTWBucketDrop:
		return "TCPTimeWaitOflow+1，连接直接销毁，无报错日志"
	case RSynBacklogDrop:
		return "ListenDrops+1，有计数器可查但默认无日志"
	default:
		return "—"
	}
}
