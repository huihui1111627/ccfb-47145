// Package nat 仿真出口设备的连接跟踪、SNAT 端口分配与时间戳改写。
package nat

import (
	"fmt"

	"pawsim/internal/model"
	"pawsim/internal/topology"
)

// flowKey 标识一条经过 NAT 的连接（出向）。
type flowKey struct {
	clientID string
	dstIP    string
	dstPort  uint16
}

type flowState struct {
	publicIP string
	port     uint16
	expire   int64
}

// Device 是一个出口/负载均衡上的 NAT 数据面。
type Device struct {
	eg    *topology.Egress
	cnt   *model.Counters
	flows map[flowKey]*flowState
	used  map[uint16]bool // 该出口公网地址上已占用的 SNAT 端口
	// rewrite-ts 模式下出口自己的时间戳时钟参数
	bootAtNS int64
	tickNS   int64
}

func NewDevice(eg *topology.Egress, cnt *model.Counters, bootAtNS int64) *Device {
	return &Device{
		eg:       eg,
		cnt:      cnt,
		flows:    make(map[flowKey]*flowState),
		used:     make(map[uint16]bool),
		bootAtNS: bootAtNS,
		tickNS:   1_000_000, // 出口设备自身 1ms/tick
	}
}

// Translated 是 NAT 处理后的报文视角。
type Translated struct {
	SrcIP   string
	SrcPort uint16
	TSVal   uint32
	SawTS   bool
	Drop    bool
	NewFlow bool // 是否新建了 conntrack 流（重传复用为 false）
	Reason  string
}

// Outbound 处理一个出向 SYN。
//   - static-1to1：每主机独立公网 IP，端口不冲突，TS 原样保留
//   - passthrough：共享公网 IP + 每流端口，TS 原样保留（故障场景）
//   - rewrite-ts：同上但用出口时钟统一改写 TS（修复场景）
func (d *Device) Outbound(clientID string, sawTS bool, tsval uint32,
	dstIP string, dstPort uint16, at int64) Translated {
	eg := d.eg
	k := flowKey{clientID, dstIP, dstPort}

	// 连接跟踪表容量（与内核 nf_conntrack_max 语义一致）
	if eg.ConntrackMax > 0 && len(d.flows) >= eg.ConntrackMax {
		if _, busy := d.flows[k]; !busy {
			d.cnt.Inc(model.CntConntrackDrop)
			return Translated{Drop: true, Reason: model.CntConntrackDrop}
		}
	}

	if eg.NAT == topology.NATStatic1to1 {
		// 每主机独立地址，不存在端口争抢与时间戳共享问题
		if f, ok := d.flows[k]; ok { // 重传复用既有转换，不重复建表
			return Translated{SrcIP: f.publicIP, SrcPort: f.port, TSVal: tsval, SawTS: sawTS}
		}
		d.flows[k] = &flowState{publicIP: clientPublicIP(eg, clientID), port: dstPort, expire: at + 120*1e9}
		return Translated{
			SrcIP: clientPublicIP(eg, clientID), SrcPort: dstPort,
			TSVal: tsval, SawTS: sawTS, NewFlow: true,
		}
	}

	// 重传：conntrack 命中既有流，复用同一 SNAT 端口，不泄漏端口表
	if f, ok := d.flows[k]; ok {
		f.expire = at + 120*1e9
		out := Translated{SrcIP: eg.PublicIP, SrcPort: f.port, SawTS: sawTS, TSVal: tsval}
		if eg.NAT == topology.NATRewriteTS && sawTS {
			out.TSVal = d.rewriteTS(at)
		}
		return out
	}

	// 共享地址：新流分配 SNAT 端口
	port, ok := d.allocPort()
	if !ok {
		d.cnt.Inc(model.CntNATPortDrop)
		return Translated{Drop: true, Reason: model.CntNATPortDrop}
	}
	d.flows[k] = &flowState{publicIP: eg.PublicIP, port: port, expire: at + 120*1e9}
	d.cnt.Inc(model.CntConntrackInsert)

	out := Translated{SrcIP: eg.PublicIP, SrcPort: port, SawTS: sawTS, TSVal: tsval, NewFlow: true}
	if eg.NAT == topology.NATRewriteTS && sawTS {
		out.TSVal = d.rewriteTS(at)
	}
	return out
}

func (d *Device) allocPort() (uint16, bool) {
	lo, hi := d.eg.PortBase, d.eg.PortEnd
	for p := lo; p <= hi; p++ {
		if !d.used[p] {
			d.used[p] = true
			return p, true
		}
	}
	return 0, false
}

func (d *Device) rewriteTS(at int64) uint32 {
	elapsed := at - d.bootAtNS
	if elapsed < 0 {
		elapsed = 0
	}
	return uint32(elapsed / d.tickNS)
}

// Release 连接关闭时回收端口与 conntrack 表项，返回是否真的移除了一条流。
func (d *Device) Release(clientID, dstIP string, dstPort uint16, at int64) bool {
	k := flowKey{clientID, dstIP, dstPort}
	if f, ok := d.flows[k]; ok {
		delete(d.used, f.port)
		delete(d.flows, k)
		return true
	}
	return false
}

// Tick 老化过期 conntrack（仿真会话都会显式 Release，这里只做兜底）。
func (d *Device) Tick(at int64) {
	for k, f := range d.flows {
		if f.expire <= at {
			delete(d.used, f.port)
			delete(d.flows, k)
		}
	}
}

func (d *Device) FlowCount() int { return len(d.flows) }

func clientPublicIP(eg *topology.Egress, clientID string) string {
	// static-1to1 下用确定性映射造每主机独立地址
	return fmt.Sprintf("10-pool-%s", clientID) // 仅作展示键，真实 IP 在生成器里分配
}
