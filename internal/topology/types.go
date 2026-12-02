// Package topology 定义客户端主机、公司出口 NAT、家庭/移动用户、负载均衡
// 以及它们之间的地址转换关系。
package topology

// ClientType 区分用户群，不同群的公网地址共享方式完全不同。
type ClientType string

const (
	CorpOffice ClientType = "corp"   // 公司办公网：几百台主机藏在一个出口后
	Home       ClientType = "home"   // 家庭宽带：每户独立公网/CGN 地址
	Mobile     ClientType = "mobile" // 手机流量：运营商 CGN，但同一终端地址稳定
)

// NATMode 是出口设备对 TCP 时间戳选项的处理方式。
type NATMode string

const (
	NATPassthrough NATMode = "passthrough" // 只改 IP/端口，保留各主机原始 TS（踩坑标配）
	NATRewriteTS   NATMode = "rewrite-ts"  // 用出口自己的时钟统一改写 TS（修复手段之一）
	NATStatic1to1  NATMode = "static-1to1" // 静态一对一映射，每主机独立公网地址
)

// LBMode 是负载均衡对源地址的处理方式。
type LBMode string

const (
	LBSNAT           LBMode = "snat"            // 负载均衡做源地址转换，服务器只看到 LB 地址
	LBPreserveClient LBMode = "preserve-client" // 透明代理/DSR/Proxy Protocol，服务器看到真实客户端地址
	LBNone           LBMode = "direct"          // 无负载均衡，客户端直达服务器
)

// Client 是一台发起建连的主机。每台主机有自己独立的时间戳起点和走速，
// 这是"同一公网地址后时间戳互相打架"的来源。
type Client struct {
	ID         string     `json:"id"`
	Type       ClientType `json:"type"`
	EgressID   string     `json:"egress_id"`   // 所属出口（home/mobile 也挂在一个逻辑出口下，便于聚合）
	PublicIP   string     `json:"public_ip"`   // static-1to1 / home / mobile 下的独立地址；passthrough 下留空
	TSDisabled bool       `json:"ts_disabled"` // 老系统关闭 TCP 时间戳选项
	BootAtNS   int64      `json:"boot_at_ns"`  // 时间戳时钟的起点（可早于仿真开始，甚至为负）
	TickNS     int64      `json:"tick_ns"`     // 时间戳走一个 tick 的纳秒数：常见 1ms/10ms，老机器 100ms
	PPM        int        `json:"ppm"`         // 晶振偏差，百万分之几，可正可负 → 走速各不相同
}

// TSAt 按 Linux tcp_time_stamp 的语义计算该主机在虚拟时刻 t 的 tsval：
// 单调递增、随 tick 取整、带 ppm 漂移；uint32 自然回绕由调用方做 wrap 比较。
func (c Client) TSAt(t int64) uint32 {
	elapsed := t - c.BootAtNS
	if elapsed <= 0 {
		return 0
	}
	rate := 1.0 + float64(c.PPM)/1e6
	v := float64(elapsed) / float64(c.TickNS) * rate
	if v < 0 {
		v = 0
	}
	return uint32(int64(v))
}

// Egress 是一个公司出口 / 运营商地址池 / 家宽地址的抽象。
type Egress struct {
	ID           string     `json:"id"`
	Label        string     `json:"label"`
	Type         ClientType `json:"type"` // 该出口承载的用户类型
	NAT          NATMode    `json:"nat"`
	PublicIP     string     `json:"public_ip"`     // passthrough/rewrite 下共享的公网地址
	ConntrackMax int        `json:"conntrack_max"` // 连接跟踪表容量；0 表示不做 conntrack 建模
	PortBase     uint16     `json:"port_base"`     // SNAT 端口范围
	PortEnd      uint16     `json:"port_end"`
	// 统计用：地址池大小（CGN/家宽场景下每个地址承载的主机数 = 主机数/池大小）
	AddrPoolSize int `json:"addr_pool_size"`
}

// LB 描述负载均衡。
type LB struct {
	ID   string `json:"id"`
	Mode LBMode `json:"mode"`
	IP   string `json:"ip"` // SNAT 模式下服务器看到的源地址
}

// World 是一次仿真的完整静态拓扑。
type World struct {
	Clients  []*Client `json:"clients"`
	Egresses []*Egress `json:"egresses"`
	LB       *LB       `json:"lb"` // nil 表示直连
	ServerID string    `json:"server_id"`
}

// ClientIndex 便于按 ID 查找。
func (w *World) ClientIndex() map[string]*Client {
	m := make(map[string]*Client, len(w.Clients))
	for _, c := range w.Clients {
		m[c.ID] = c
	}
	return m
}

func (w *World) EgressIndex() map[string]*Egress {
	m := make(map[string]*Egress, len(w.Egresses))
	for _, e := range w.Egresses {
		m[e.ID] = e
	}
	return m
}
