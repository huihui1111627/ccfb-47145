// Package tcp 仿真 Linux TCP 协议栈中与时间戳 PAWS、快速回收（tw_recycle）、
// TIME_WAIT 桶和 SYN 队列相关的入向建连判定。
//
// 参考的内核代码路径（2.6.32 / 3.10 / 4.9 一脉相承，4.12 移除 recycle）：
//   - net/ipv4/tcp_ipv4.c: tcp_v4_conn_request() 中的 per-peer 时间戳门
//   - net/ipv4/tcp_minisocks.c: tcp_timewait_state_process()
//   - include/net/tcp.h: tcp_paws_check() / TCP_PAWS_MSL(60s) / TCP_PAWS_WINDOW(1 tick)
//   - net/ipv4/tcp_metrics.c（3.x 后期起替代 inetpeer 保存 per-peer ts）
package tcp

// Diff 按内核 (s32)(a - b) 的方式解释两个 32 位时间戳的差，自动处理回绕。
// 返回负数表示 a 比 b "旧"。这是 PAWS 判定唯一允许使用的比较方式，
// 直接用整数大小比较会在时间戳回绕/不同起点下全部算错。
func Diff(a, b uint32) int32 { return int32(a - b) }

// PeerState 对应 inetpeer / tcp_metrics 里按"对端地址"保存的时间戳状态。
// 注意键是对端 IP——NAT 后几百台主机共享同一个键，这就是整个故障的根。
type PeerState struct {
	ID       string // 服务器看到的对端标识（SNAT 后即出口地址）
	TSRecent uint32 // 最近一次记录的 tsval（来自 TIME_WAIT 回收）
	HasTS    bool   // 是否曾记录过时间戳
	LastSeen int64  // 最近一次更新 TSRecent 的虚拟时刻（纳秒）
	LastSYN  int64  // 最近一次收到该对端 SYN 的时刻
	Proven   bool   // 内核语义：metrics 是否"已证实"（发生过完整连接并回收）
}

// PeerTable 是 per-peer 时间戳状态表，等价于 tcp_metrics cache。
type PeerTable struct {
	m map[string]*PeerState
}

func NewPeerTable() *PeerTable { return &PeerTable{m: make(map[string]*PeerState)} }

func (t *PeerTable) Get(id string) *PeerState {
	if p, ok := t.m[id]; ok {
		return p
	}
	p := &PeerState{ID: id}
	t.m[id] = p
	return p
}

// PawsReject 复刻 tcp_v4_conn_request() 里的门：
//
//	if (peer proven) &&
//	   now < peer->ts_stamp + TCP_PAWS_MSL &&
//	   (s32)(peer->ts - rcvd_tsval) <= TCP_PAWS_WINDOW { 静默丢弃 }
//
// 等价写法：窗口内 && Diff(rcv, recent) <= windowTicks。
// 返回 true 表示该 SYN 应当被静默丢弃。
func PawsReject(p *PeerState, now int64, rcvdTS uint32, sawTS bool,
	pawsWindowNS int64, marginTicks int32) bool {
	if !sawTS || !p.Proven || !p.HasTS {
		return false
	}
	if now-p.LastSeen > pawsWindowNS {
		return false // 超过 TCP_PAWS_MSL，门失效，新时间戳会被接纳
	}
	return Diff(rcvdTS, p.TSRecent) <= marginTicks
}

// SaveOnClose 复刻 TIME_WAIT 结束时 tcp_tw_update_metrics() /
// inetpeer tcp_ts 的写入：只在连接确实带过时间戳时记录。
func (t *PeerTable) SaveOnClose(id string, tsval uint32, sawTS bool, now int64) {
	p := t.Get(id)
	if !sawTS {
		return
	}
	p.TSRecent = tsval
	p.HasTS = true
	p.LastSeen = now
	p.Proven = true
}

// Expire 清理超过 MSL 未再使用的 peer，等价于 tcp_metrics 的老化。
func (t *PeerTable) Expire(now int64, pawsWindowNS int64) int {
	n := 0
	for id, p := range t.m {
		if now-p.LastSeen > pawsWindowNS && now-p.LastSYN > pawsWindowNS {
			delete(t.m, id)
			n++
		}
	}
	return n
}
