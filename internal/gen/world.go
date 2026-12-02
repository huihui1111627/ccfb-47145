// Package gen 构造确定性的测试世界：公司出口、家庭/移动用户、
// 主机时间戳时钟、负载均衡与服务器内核参数组合。
package gen

import (
	"fmt"
	"math/rand"

	"pawsim/internal/model"
	"pawsim/internal/topology"
)

// Spec 控制一次测试数据的规模。零值字段由 Normalize 填默认。
type Spec struct {
	Seed              int64
	DurationNS        int64
	CorpEgresses      int // 公司出口数量
	HostsPerCorp      int // 每个出口后的主机数
	HomeUsers         int
	MobileUsers       int
	HomeSet           bool             // 显式设置过 HomeUsers（含置 0），Normalize 不再填默认
	MobileSet         bool             // 同上
	RewriteTSEgresses int              // 多少个公司出口用"改写时间戳"NAT
	StaticNATEgresses int              // 多少个公司出口用静态 1:1
	CorpNATOverride   topology.NATMode // 非空时强制所有公司出口使用该模式（场景对比用）
	AllNATOverride    topology.NATMode // 非空时连家庭/移动出口一并改写（修复场景全覆盖）
	OldNoTSClients    int              // 多少台老主机关闭了时间戳
	LB                topology.LBMode
	ServerFamily      model.KernelFamily
	ServerParams      model.KernelParams
}

// Normalize 补默认值。HomeSet/MobileSet 让调用方可以显式表达"零家庭/手机用户"，
// 否则零值会被填成默认规模。
func (s *Spec) Normalize() {
	if s.DurationNS == 0 {
		s.DurationNS = 2 * 60 * 60 * 1_000_000_000 // 默认仿真 2 小时
	}
	if s.CorpEgresses == 0 {
		s.CorpEgresses = 40
	}
	if s.HostsPerCorp == 0 {
		s.HostsPerCorp = 300
	}
	if s.HomeUsers == 0 && !s.HomeSet {
		s.HomeUsers = 1200
	}
	if s.MobileUsers == 0 && !s.MobileSet {
		s.MobileUsers = 1500
	}
	if s.LB == "" {
		s.LB = topology.LBSNAT
	}
	if s.ServerFamily == "" {
		s.ServerFamily = model.K310
	}
	if s.ServerParams.PawsWindowMS == 0 {
		s.ServerParams = model.DefaultParams(s.ServerFamily)
	}
}

// World 生成完整拓扑。所有随机都来自按种子构造的 rand，保证可复现。
func World(spec Spec) *topology.World {
	spec.Normalize()
	r := rand.New(rand.NewSource(spec.Seed))

	var clients []*topology.Client
	var egresses []*topology.Egress
	hostSeq := 0
	noTSLeft := spec.OldNoTSClients

	// ---- 公司出口 ----
	for i := 0; i < spec.CorpEgresses; i++ {
		egID := fmt.Sprintf("eg-corp-%02d", i+1)
		mode := topology.NATPassthrough
		pool := 1
		switch {
		case spec.CorpNATOverride != "":
			mode = spec.CorpNATOverride
			if mode == topology.NATStatic1to1 {
				pool = spec.HostsPerCorp
			}
		case i < spec.RewriteTSEgresses:
			mode = topology.NATRewriteTS
		case i < spec.RewriteTSEgresses+spec.StaticNATEgresses:
			mode = topology.NATStatic1to1
			pool = spec.HostsPerCorp // 每主机一个地址
		}
		publicIP := fmt.Sprintf("203.0.113.%d", i+1)
		eg := &topology.Egress{
			ID: egID, Label: fmt.Sprintf("公司出口#%02d(%s)", i+1, mode),
			Type: topology.CorpOffice, NAT: mode, PublicIP: publicIP,
			ConntrackMax: 65536, PortBase: 1024, PortEnd: 65000, AddrPoolSize: pool,
		}
		egresses = append(egresses, eg)

		for h := 0; h < spec.HostsPerCorp; h++ {
			hostSeq++
			c := newCorpClient(r, fmt.Sprintf("host-%05d", hostSeq), egID, &noTSLeft)
			if mode == topology.NATStatic1to1 {
				c.PublicIP = fmt.Sprintf("198.51.100.%d", hostSeq%250+1)
			}
			clients = append(clients, c)
		}
	}

	// ---- 家庭用户：每户一个（CGN 池内的）地址，同一地址共享度很低 ----
	for i := 0; i < spec.HomeUsers; i++ {
		egID := fmt.Sprintf("eg-home-%05d", i+1)
		ip := fmt.Sprintf("192.0.2.%d", i%250+1)
		egresses = append(egresses, &topology.Egress{
			ID: egID, Label: fmt.Sprintf("家庭宽带#%05d", i+1), Type: topology.Home,
			NAT: overrideOr(topology.NATPassthrough, spec.AllNATOverride), PublicIP: ip,
			ConntrackMax: 8192, PortBase: 2048, PortEnd: 65000, AddrPoolSize: 1,
		})
		c := newClient(r, fmt.Sprintf("home-%05d", i+1), egID, topology.Home, &noTSLeft)
		c.PublicIP = ip
		clients = append(clients, c)
	}

	// ---- 手机用户：运营商 CGN。一个 CGN 池含多个公网地址，终端按哈希分摊，
	// 因此单个公网地址背后的主机数远低于公司出口（这是手机流量不易复现的关键）。 ----
	cgnPools := 32
	addrPerPool := 32
	for p := 0; p < cgnPools; p++ {
		for a := 0; a < addrPerPool; a++ {
			egresses = append(egresses, &topology.Egress{
				ID:           fmt.Sprintf("eg-mobile-p%02d-a%02d", p+1, a+1),
				Label:        fmt.Sprintf("运营商CGN 池#%02d 地址#%02d", p+1, a+1),
				Type:         topology.Mobile,
				NAT:          overrideOr(topology.NATPassthrough, spec.AllNATOverride),
				PublicIP:     fmt.Sprintf("172.31.%d.%d", p+1, a+1),
				ConntrackMax: 262144, PortBase: 1024, PortEnd: 65000,
				AddrPoolSize: addrPerPool,
			})
		}
	}
	totalCGNAddr := cgnPools * addrPerPool
	for i := 0; i < spec.MobileUsers; i++ {
		addrIdx := i % totalCGNAddr
		p, a := addrIdx/addrPerPool, addrIdx%addrPerPool
		egID := fmt.Sprintf("eg-mobile-p%02d-a%02d", p+1, a+1)
		c := newClient(r, fmt.Sprintf("mobile-%05d", i+1), egID, topology.Mobile, &noTSLeft)
		clients = append(clients, c)
	}

	var lb *topology.LB
	if spec.LB != topology.LBNone {
		lb = &topology.LB{ID: "lb-1", Mode: spec.LB, IP: "10.255.0.1"}
	}

	return &topology.World{
		Clients: clients, Egresses: egresses, LB: lb,
		ServerID: "srv-access-1",
	}
}

func newCorpClient(r *rand.Rand, id, egID string, noTSLeft *int) *topology.Client {
	c := newClient(r, id, egID, topology.CorpOffice, noTSLeft)
	return c
}

func overrideOr(def, override topology.NATMode) topology.NATMode {
	if override != "" {
		return override
	}
	return def
}

func newClient(r *rand.Rand, id, egID string, t topology.ClientType, noTSLeft *int) *topology.Client {
	// 时间戳起点：模拟各机器开机时间不同——相对仿真开始 -30 天 ~ 0
	bootOffset := -r.Int63n(30 * 24 * 3600 * 1_000_000_000)
	// 走速档位：1ms/10ms/100ms 每 tick，老设备/虚拟化常见后两档
	ticks := []int64{1_000_000, 10_000_000, 100_000_000}
	tick := ticks[r.Intn(3)]
	ppm := r.Intn(201) - 100 // -100 ~ +100 ppm

	c := &topology.Client{
		ID: id, Type: t, EgressID: egID,
		BootAtNS: bootOffset, TickNS: tick, PPM: ppm,
	}
	if *noTSLeft > 0 && r.Intn(20) == 0 {
		c.TSDisabled = true
		*noTSLeft--
	}
	return c
}
