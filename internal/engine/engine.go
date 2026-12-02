// Package engine 是事件驱动的四节点仿真：客户端 → 出口NAT → 负载均衡 → 服务器协议栈。
package engine

import (
	"container/heap"
	"fmt"
	"sort"

	"pawsim/internal/clock"
	"pawsim/internal/model"
	"pawsim/internal/nat"
	"pawsim/internal/tcp"
	"pawsim/internal/topology"
)

const (
	dstIP         = "203.0.113.254" // 服务器 VIP
	dstPort       = uint16(443)
	maxSYNRetries = 6
)

// sessionPhase 标记一条连接当前所处阶段。
type sessionPhase int

const (
	phSYNSent sessionPhase = iota
	phEstablished
	phClosing
	phDone
	phFailed
)

// Session 是一条连接的运行时状态。
type Session struct {
	FlowID      string
	Plan        SessionPlan
	Client      *topology.Client
	Egress      *topology.Egress
	Attempt     int
	Phase       sessionPhase
	SawTS       bool
	LastPeerTS  uint32
	PeerID      string // 服务器视角的 per-peer 键，建连时确定，TW 回收时复用
	Success     bool
	FirstReason tcp.Reason // 首次 SYN 的裁决原因（验收对账用）
	TraceSeq    []int      // 每次尝试在 trace 里的序号
	CloseAt     int64      // 进入 TIME_WAIT 时刻
	TWTTL       int64      // TW 存活时长
}

// Event 是事件堆元素。
type Event struct {
	At      int64
	Seq     int64 // 同刻排序用的稳定序号
	Kind    string
	FlowID  string
	Attempt int
}

type eventHeap []Event

func (h eventHeap) Len() int { return len(h) }
func (h eventHeap) Less(i, j int) bool {
	if h[i].At != h[j].At {
		return h[i].At < h[j].At
	}
	return h[i].Seq < h[j].Seq
}
func (h eventHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *eventHeap) Push(x any)   { *h = append(*h, x.(Event)) }
func (h *eventHeap) Pop() any {
	old := *h
	n := len(old)
	e := old[n-1]
	*h = old[:n-1]
	return e
}

// Bucket 是一个时间桶上的聚合统计（默认 10s 一桶）。
type Bucket struct {
	StartNS         int64 `json:"start_ns"`
	SYN             int64 `json:"syn"`
	Accepted        int64 `json:"accepted"`
	Retransmitted   int64 `json:"retransmitted"`
	PawsDrop        int64 `json:"paws_drop"`
	BacklogDrop     int64 `json:"backlog_drop"`
	NATDrop         int64 `json:"nat_drop"`
	TWOverflow      int64 `json:"tw_overflow"`
	SilentDrops     int64 `json:"silent_drops"`
	TWCount         int64 `json:"tw_count_peak"`
	BacklogPeak     int64 `json:"backlog_peak"`
	NATFlowsPeak    int64 `json:"nat_flows_peak"`
	EstablishedPeak int64 `json:"established_peak"`
}

// Result 是一次仿真的完整产物。
type Result struct {
	Scenario     string                 `json:"scenario"`
	Seed         int64                  `json:"seed"`
	DurationNS   int64                  `json:"duration_ns"`
	BucketNS     int64                  `json:"bucket_ns"`
	Trace        []tcp.TraceLine        `json:"trace"`
	Buckets      []Bucket               `json:"buckets"`
	CounterLog   []CounterSample        `json:"counter_log"` // 每桶一次的服务器/NAT 计数器快照
	FailureRate  float64                `json:"failure_rate"`
	SessionTotal int                    `json:"session_total"`
	SessionFail  int                    `json:"session_fail"`
	ReasonCount  map[string]int64       `json:"reason_count"`
	EgressStats  map[string]*EgressStat `json:"egress_stats"`
	// PeerToEgress 把"服务器看到的 peer 键"映射回承载它的出口。
	// SNAT-LB 下多个出口汇聚成同一个 peer 键，这是检测评分跨命名空间对账的桥。
	PeerToEgress   map[string][]string `json:"peer_to_egress"`
	FinalTWPeak    int64               `json:"final_tw_peak"`
	FinalEstabPeak int64               `json:"final_estab_peak"`
	ServerParams   model.KernelParams  `json:"server_params"`
	ServerFamily   model.KernelFamily  `json:"server_family"`
}

// EgressStat 按出口聚合（推理模块识别受影响出口的真值）。
type EgressStat struct {
	EgressID              string `json:"egress_id"`
	Label                 string `json:"label"`
	NAT                   string `json:"nat"`
	SYN                   int64  `json:"syn"`
	Accepted              int64  `json:"accepted"`
	PawsDrop              int64  `json:"paws_drop"`
	OtherDrop             int64  `json:"other_drop"`
	DistinctHostsAffected int    `json:"hosts_affected"`
	affected              map[string]bool
}

// CounterSample 是某时刻的计数器快照（供推理模块复现"服务器上看到什么"）。
type CounterSample struct {
	AtNS   int64            `json:"at_ns"`
	Server map[string]int64 `json:"server"`
	NAT    map[string]int64 `json:"nat"`
}

// Engine 持有一次运行的全部运行时对象。
type Engine struct {
	world        *topology.World
	stack        *tcp.Stack
	serverCnt    *model.Counters
	natCnt       *model.Counters
	natDevs      map[string]*nat.Device
	clk          *clock.Clock
	sessions     map[string]*Session
	events       eventHeap
	evSeq        int64
	trace        []tcp.TraceLine
	traceSeq     int
	buckets      []Bucket
	bucketNS     int64
	counterLog   []CounterSample
	egressStats  map[string]*EgressStat
	peerToEgress map[string]map[string]bool
	natFlowTotal int64 // 增量维护的全网 NAT/conntrack 流总数，避免每事件遍历设备
	established  int64
	estabPeak    int64
	twPeak       int64
	natPeak      int64
	rngSeed      int64
	scenario     string
}

// New 构造引擎。serverCnt 可外部传入以便扫描模块复用。
func New(scenario string, w *topology.World, family model.KernelFamily,
	params model.KernelParams, seed int64) *Engine {
	// 防御性补全：零值参数会让队列容量为 0、所有 SYN 被误判为队列满。
	// 真实语义下未设置的值取该内核世代的默认值。
	if params.TCPSynBacklog == 0 || params.TCPMaxTWBacklog == 0 || params.PawsWindowMS == 0 {
		def := model.DefaultParams(family)
		if params.TCPSynBacklog == 0 {
			params.TCPSynBacklog = def.TCPSynBacklog
		}
		if params.TCPMaxTWBacklog == 0 {
			params.TCPMaxTWBacklog = def.TCPMaxTWBacklog
		}
		if params.Somaxconn == 0 {
			params.Somaxconn = def.Somaxconn
		}
		if params.PawsWindowMS == 0 {
			params.PawsWindowMS = def.PawsWindowMS
		}
		if params.TCPTWTimeout == 0 {
			params.TCPTWTimeout = def.TCPTWTimeout
		}
	}
	serverCnt := model.NewCounters()
	natCnt := model.NewCounters()
	stack := tcp.NewStack(w.ServerID, model.Profiles[family], params, serverCnt)

	devs := make(map[string]*nat.Device)
	for _, eg := range w.Egresses {
		devs[eg.ID] = nat.NewDevice(eg, natCnt, 0)
	}
	egs := make(map[string]*EgressStat)
	for _, eg := range w.Egresses {
		egs[eg.ID] = &EgressStat{
			EgressID: eg.ID, Label: eg.Label, NAT: string(eg.NAT),
			affected: make(map[string]bool),
		}
	}
	return &Engine{
		world: w, stack: stack, serverCnt: serverCnt, natCnt: natCnt,
		natDevs: devs, clk: clock.New(0), sessions: make(map[string]*Session),
		bucketNS: 10 * clock.Second, egressStats: egs,
		peerToEgress: make(map[string]map[string]bool),
		rngSeed:      seed, scenario: scenario,
	}
}

// Run 喂入会话计划并推进到事件耗尽。
func (e *Engine) Run(plans []SessionPlan, durationNS int64) *Result {
	heap.Init(&e.events)
	nb := int(durationNS/e.bucketNS) + 1
	e.buckets = make([]Bucket, nb)
	for i := range e.buckets {
		e.buckets[i].StartNS = int64(i) * e.bucketNS
	}

	for i := range plans {
		p := plans[i]
		c := e.world.ClientIndex()[p.ClientID]
		eg := e.world.EgressIndex()[p.EgressID]
		fid := fmt.Sprintf("flow-%07d", i)
		s := &Session{FlowID: fid, Plan: p, Client: c, Egress: eg}
		e.sessions[fid] = s
		e.push(p.StartNS, "syn", fid, 0)
	}

	for e.events.Len() > 0 {
		ev := heap.Pop(&e.events).(Event)
		e.clk.Set(ev.At)
		s := e.sessions[ev.FlowID]
		switch ev.Kind {
		case "syn":
			e.doSYN(s, ev.Attempt)
		case "established":
			e.doEstablished(s)
		case "close":
			e.doClose(s)
		case "twend":
			e.doTWEnd(s)
		case "fail":
			// 重传耗尽：该流从未受理，不占槽；若曾受理后链路异常则在此兜底释放
			s.Phase = phFailed
			e.stack.ReleaseBacklog(s.FlowID)
		}
		// 每个事件后推进协议栈 TW 老化与 NAT 老化
		e.stack.Tick(ev.At)
		e.sampleBuckets(ev.At)
	}

	return e.buildResult(durationNS)
}

func (e *Engine) push(at int64, kind, fid string, attempt int) {
	e.evSeq++
	heap.Push(&e.events, Event{At: at, Seq: e.evSeq, Kind: kind, FlowID: fid, Attempt: attempt})
}

func (e *Engine) curBucket(at int64) *Bucket {
	idx := int(at / e.bucketNS)
	if idx >= len(e.buckets) {
		idx = len(e.buckets) - 1
	}
	return &e.buckets[idx]
}

// doSYN 处理一次 SYN 尝试（含首次与重传）。
func (e *Engine) doSYN(s *Session, attempt int) {
	if s.Phase == phDone || s.Phase == phEstablished || s.Phase == phClosing {
		return
	}
	s.Attempt = attempt
	at := e.clk.Now()
	c := s.Client

	sawTS := !c.TSDisabled
	var rawTS uint32
	if sawTS {
		rawTS = c.TSAt(at)
	}
	s.SawTS = sawTS

	b := e.curBucket(at)
	egStat := e.egressStats[s.Egress.ID]
	b.SYN++
	egStat.SYN++
	if attempt > 0 {
		b.Retransmitted++
	}

	// 1) 出口 NAT（可能改写时间戳）
	dev := e.natDevs[s.Egress.ID]
	tr := dev.Outbound(c.ID, sawTS, rawTS, dstIP, dstPort, at)
	if tr.NewFlow {
		e.natFlowTotal++
	}
	if tr.Drop {
		b.NATDrop++
		egStat.OtherDrop++
		e.recordTrace(s, at, tr.SrcIP, rawTS, tcp.VDrop, tcp.Reason("drop-nat-"+tr.Reason))
		e.scheduleRetryOrFail(s, at)
		return
	}
	// 服务器协议栈看到的是 NAT 之后的时间戳；TW 回收写回 peer 表也必须用它，
	// 否则 rewrite-ts 出口的修复作用会被原始 tsval 污染掉。
	s.LastPeerTS = tr.TSVal

	// 2) 负载均衡决定服务器看到的 peer 键
	peerID, srcIP := e.lbView(s, tr)
	s.PeerID = peerID
	// 记录 peer 键 → 出口 的归属，供检测评分在 SNAT-LB 汇聚场景下对账
	if set, ok := e.peerToEgress[peerID]; ok {
		set[s.Egress.ID] = true
	} else {
		e.peerToEgress[peerID] = map[string]bool{s.Egress.ID: true}
	}
	// 3. 服务器协议栈
	req := tcp.SYNRequest{
		FlowID: s.FlowID, PeerID: peerID, ClientID: c.ID, Attempt: attempt,
		At: at, SawTS: tr.SawTS, TSVal: tr.TSVal,
		SourceIP: srcIP, SourcePort: tr.SrcPort,
	}
	verdict, reason := e.stack.OnSYN(req)
	e.recordTrace(s, at, srcIP, tr.TSVal, verdict, reason)

	switch reason {
	case tcp.RPawsRecycleDrop:
		b.PawsDrop++
		b.SilentDrops++
		egStat.PawsDrop++
		egStat.affected[c.ID] = true
		if attempt == 0 {
			s.FirstReason = reason
		}
		e.scheduleRetryOrFail(s, at)
	case tcp.RSynBacklogDrop:
		b.BacklogDrop++
		egStat.OtherDrop++
		if attempt == 0 {
			s.FirstReason = reason
		}
		e.scheduleRetryOrFail(s, at)
	default:
		// 受理：RTT 后进入 ESTABLISHED
		if attempt == 0 {
			s.FirstReason = reason
			// 受理计数只在首次建连时累加，SYN 重传受理不重复计数
			b.Accepted++
			egStat.Accepted++
		}
		rtt := e.rtt(s.Egress.Type)
		e.push(at+rtt, "established", s.FlowID, attempt)
	}
}

// lbView 决定服务器看到的源标识与展示 IP。
// peer 键刻意保持为真实网络里服务器能拿到的地址形态，
// 这样推理模块输出的"受影响对端"可以直接映射回出口设备做验收对账。
func (e *Engine) lbView(s *Session, tr nat.Translated) (peerID, srcIP string) {
	lb := e.world.LB
	if lb == nil || lb.Mode == topology.LBNone {
		// 直连：static-1to1 下每主机独立地址，否则共享出口地址
		if s.Egress.NAT == topology.NATStatic1to1 {
			return tr.SrcIP, tr.SrcIP
		}
		return tr.SrcIP, tr.SrcIP
	}
	switch lb.Mode {
	case topology.LBPreserveClient:
		// 服务器看到真实客户端源地址。passthrough 出口下报文源仍是出口公网 IP
		// （保留的是网络层可达的客户端地址；本仿真用 出口IP#主机 表达每主机独立键），
		// static-1to1 下就是主机自己的公网地址。
		if s.Egress.NAT == topology.NATStatic1to1 {
			return tr.SrcIP, tr.SrcIP
		}
		return tr.SrcIP + "#" + s.Client.ID, tr.SrcIP
	default: // SNAT：服务器只看到 LB 的地址，所有用户共用一个 peer 键
		return lb.IP, lb.IP
	}
}

func (e *Engine) rtt(t topology.ClientType) int64 {
	switch t {
	case topology.CorpOffice:
		return 5_000_000 + int64(hash64(e.evSeq)%5_000_000) // 5-10ms
	case topology.Home:
		return 15_000_000 + int64(hash64(e.evSeq)%25_000_000)
	default:
		return 25_000_000 + int64(hash64(e.evSeq)%45_000_000)
	}
}

// scheduleRetryOrFail 复刻客户端 SYN RTO 退避：1,2,4,8,16,32s（上限 6 次）。
func (e *Engine) scheduleRetryOrFail(s *Session, now int64) {
	if s.Attempt >= maxSYNRetries {
		s.Phase = phFailed
		e.push(now+1_000_000, "fail", s.FlowID, s.Attempt)
		return
	}
	rto := int64(1<<s.Attempt) * clock.Second
	e.push(now+rto, "syn", s.FlowID, s.Attempt+1)
}

func (e *Engine) doEstablished(s *Session) {
	at := e.clk.Now()
	e.stack.HandshakeDone(s.FlowID)
	s.Phase = phEstablished
	e.established++
	if e.established > e.estabPeak {
		e.estabPeak = e.established
	}
	e.push(at+s.Plan.AppDuration, "close", s.FlowID, s.Attempt)
}

func (e *Engine) doClose(s *Session) {
	at := e.clk.Now()
	s.Phase = phClosing
	e.established--
	// 主动关闭 → 服务器进 TIME_WAIT；peer 键必须与建连时一致，
	// per-peer 时间戳状态才会被后续 SYN 的 PAWS 门读到
	ttl, reason := e.stack.EnterTimeWait(s.FlowID, s.PeerID, s.SawTS, s.LastPeerTS, at)
	s.CloseAt = at
	s.TWTTL = ttl
	b := e.curBucket(at)
	if reason == tcp.RTWBucketDrop {
		b.TWOverflow++
		b.SilentDrops++
	}
	// 把关闭时刻与 TW 寿命回填到该流的全部 trace 行，供独立 oracle 精确重建
	for _, idx := range s.TraceSeq {
		e.trace[idx-1].CloseAt = at
		e.trace[idx-1].TWTTL = ttl
	}
	// 回收出口 NAT 端口/conntrack
	if e.natDevs[s.Egress.ID].Release(s.Client.ID, dstIP, dstPort, at) {
		e.natFlowTotal--
	}
	s.Success = true
	s.Phase = phDone
	if ttl > 0 {
		e.push(at+ttl, "twend", s.FlowID, s.Attempt)
	}
}

func (e *Engine) doTWEnd(s *Session) {
	// TW 老化在 stack.Tick 内统一处理；这里仅占事件位保持时序
}

func (e *Engine) recordTrace(s *Session, at int64, srcIP string, tsval uint32,
	v tcp.Verdict, r tcp.Reason) {
	e.traceSeq++
	line := tcp.TraceLine{
		Seq: e.traceSeq, At: at, FlowID: s.FlowID, Attempt: s.Attempt,
		ClientID: s.Client.ID, EgressID: s.Egress.ID, PeerID: srcIP,
		SawTS: s.SawTS, TSVal: tsval,
		Verdict: v.String(), Reason: string(r),
		Silent: tcp.IsSilent(r), KernelHint: e.stack.HintFor(r),
	}
	e.trace = append(e.trace, line)
	s.TraceSeq = append(s.TraceSeq, line.Seq)
}

func (e *Engine) sampleBuckets(at int64) {
	b := e.curBucket(at)
	if int64(e.stack.TWCount()) > b.TWCount {
		b.TWCount = int64(e.stack.TWCount())
	}
	if int64(e.stack.TWCount()) > e.twPeak {
		e.twPeak = int64(e.stack.TWCount())
	}
	if int64(e.stack.Backlog()) > b.BacklogPeak {
		b.BacklogPeak = int64(e.stack.Backlog())
	}
	totalFlows := e.natFlowTotal
	if totalFlows > b.NATFlowsPeak {
		b.NATFlowsPeak = totalFlows
	}
	if e.estabPeak > b.EstablishedPeak {
		b.EstablishedPeak = e.estabPeak
	}
}

func (e *Engine) buildResult(durationNS int64) *Result {
	fail := 0
	rc := map[string]int64{}
	for _, s := range e.sessions {
		if !s.Success {
			fail++
		}
		if s.FirstReason != "" {
			rc[string(s.FirstReason)]++
		}
	}
	// 收敛每个出口的受影响主机数。保留全部出口（含零丢包），
	// "是否受影响"由推理侧按静默率阈值统一判定，保证真值与预测同口径。
	for id, st := range e.egressStats {
		st.DistinctHostsAffected = len(st.affected)
		st.affected = nil
		_ = id
	}
	// 收敛 peer→出口 映射为去重后的有序切片
	p2e := make(map[string][]string, len(e.peerToEgress))
	for peer, set := range e.peerToEgress {
		list := make([]string, 0, len(set))
		for id := range set {
			list = append(list, id)
		}
		sort.Strings(list)
		p2e[peer] = list
	}
	// 计数器快照序列（每桶一个，模拟服务器上周期性 /proc 采集）
	logs := make([]CounterSample, 0, len(e.buckets))
	for i := range e.buckets {
		logs = append(logs, CounterSample{
			AtNS:   e.buckets[i].StartNS,
			Server: e.serverCnt.Snapshot(),
			NAT:    e.natCnt.Snapshot(),
		})
	}
	return &Result{
		Scenario: e.scenario, Seed: e.rngSeed, DurationNS: durationNS,
		BucketNS: e.bucketNS, Trace: e.trace, Buckets: e.buckets,
		CounterLog:   logs,
		FailureRate:  float64(fail) / float64(len(e.sessions)),
		SessionTotal: len(e.sessions), SessionFail: fail,
		ReasonCount: rc, EgressStats: e.egressStats, PeerToEgress: p2e,
		FinalTWPeak: e.twPeak, FinalEstabPeak: e.estabPeak,
		ServerParams: e.stack.Params, ServerFamily: e.stack.Profile.Family,
	}
}

// hash64 是一个稳定的小型整数哈希，避免在引擎里引 math/rand 破坏确定性。
func hash64(x int64) uint64 {
	z := uint64(x)
	z ^= z >> 33
	z *= 0xff51afd7ed558ccd
	z ^= z >> 33
	z *= 0xc4ceb9fe1a85ec53
	z ^= z >> 33
	return z
}
