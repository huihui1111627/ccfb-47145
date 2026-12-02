package model

import "sync"

// Counter 名字常量，与 Linux SNMP MIB / netstat / nf_conntrack_stat 里的语义对齐。
const (
	CntActiveOpens      = "TcpActiveOpens"
	CntPassiveOpens     = "TcpPassiveOpens" // 走完三次握手的被动连接
	CntAttemptFails     = "TcpAttemptFails" // RST/超时类失败，PAWS 静默丢弃不计入
	CntEstabResets      = "TcpEstabResets"
	CntInSegs           = "TcpInSegs"
	CntOutSegs          = "TcpOutSegs"
	CntPAWSEstab        = "TcpExtPAWSEstab" // 已建连接上的 PAWS 丢弃
	CntSyncookiesSent   = "TcpExtSyncookiesSent"
	CntSyncookiesRecv   = "TcpExtSyncookiesRecv"
	CntListenDrops      = "TcpExtListenDrops"      // SYN 队列满等
	CntTCPTimeWaitOflow = "TcpExtTCPTimeWaitOflow" // tw 桶超限，新 tw 直接销毁
	CntTWRecycled       = "TcpExtTWRecycled"       // recycle 命中次数（旧内核）
	CntIPReversePath    = "IpExtReversePathFilter"
	CntNoRoute          = "IpExtNoRoute"
	CntConntrackInsert  = "nf_conntrack_insert"
	CntConntrackDrop    = "nf_conntrack_drop"  // conntrack 表满
	CntNATPortDrop      = "nat_port_exhausted" // 仿真自定义：SNAT 端口耗尽
)

// Counters 是一台设备（NAT/LB/服务器）上的单调计数器集合。
// 真实系统里这些计数器只增不减、且没有任何一项记录"PAWS 静默丢弃"，
// 仿真额外维护 PawsSYNDrop 仅用于对账，推演"服务器可见视图"时不导出它。
type Counters struct {
	mu sync.Mutex
	v  map[string]int64
}

func NewCounters() *Counters {
	return &Counters{v: make(map[string]int64)}
}

func (c *Counters) Inc(name string) {
	c.mu.Lock()
	c.v[name]++
	c.mu.Unlock()
}

func (c *Counters) Add(name string, delta int64) {
	c.mu.Lock()
	c.v[name] += delta
	c.mu.Unlock()
}

func (c *Counters) Get(name string) int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.v[name]
}

// Snapshot 返回全量副本。
func (c *Counters) Snapshot() map[string]int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make(map[string]int64, len(c.v))
	for k, v := range c.v {
		out[k] = v
	}
	return out
}

// Delta 计算相对旧快照的增量。
func Delta(old, cur map[string]int64) map[string]int64 {
	out := make(map[string]int64, len(cur))
	for k, v := range cur {
		out[k] = v - old[k]
	}
	return out
}
