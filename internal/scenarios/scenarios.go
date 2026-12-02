// Package scenarios 在同一份工作负载上对比不同修复做法的效果：
// 基线、关快速回收、NAT 改写时间戳、LB 保留客户端地址、调回收窗口/TW 时间。
package scenarios

import (
	"pawsim/internal/engine"
	"pawsim/internal/gen"
	"pawsim/internal/model"
	"pawsim/internal/topology"
)

// Variant 是一种修复做法的配置差异。
type Variant struct {
	Key    string `json:"key"`
	Title  string `json:"title"`
	Detail string `json:"detail"`
	Apply  func(s *gen.Spec)
}

// Catalog 返回全部对比场景。每个场景都从同一个 Spec 派生，只改一项，
// 保证差异可归因、工作负载逐流相同。
func Catalog() []Variant {
	return []Variant{
		{
			Key: "baseline", Title: "现状：recycle 开启 + SNAT-LB + 透传时间戳",
			Detail: "老接入服务器默认画像（内核 3.10，tcp_tw_recycle=1），公司出口透传各主机时间戳，LB 做 SNAT。",
			Apply:  func(s *gen.Spec) {},
		},
		{
			Key: "recycle-off", Title: "做法①：关闭 tcp_tw_recycle",
			Detail: "服务器侧 net.ipv4.tcp_tw_recycle=0，per-peer PAWS 门整体消失；代价是 TIME_WAIT 回到 60s 常规寿命。",
			Apply: func(s *gen.Spec) {
				s.ServerParams.TCPTWRecycle = 0
			},
		},
		{
			Key: "nat-rewrite-ts", Title: "做法②：出口设备统一改写 TCP 时间戳",
			Detail: "公司出口用自己的时钟重写所有主机的 tsval，服务器看到的时间戳对同一地址严格单调，PAWS 门不再误杀。",
			Apply: func(s *gen.Spec) {
				// 强制所有出口（公司+家庭+移动）切换为 rewrite-ts，
				// 服务器看到的每个源地址时间戳都严格单调，PAWS 门不再误杀
				s.CorpNATOverride = topology.NATRewriteTS
				s.AllNATOverride = topology.NATRewriteTS
				s.RewriteTSEgresses = 0
				s.StaticNATEgresses = 0
			},
		},
		{
			Key: "lb-preserve", Title: "做法③：负载均衡保留真实客户端地址",
			Detail: "LB 改为透明/DSR，服务器 per-peer 键从单一 LB 地址变回每客户端独立键，时间戳不再互相比较。",
			Apply: func(s *gen.Spec) {
				s.LB = topology.LBPreserveClient
			},
		},
		{
			Key: "tune-window", Title: "做法④：调连接回收时间（TW 超时 + 实验性 PAWS 窗口）",
			Detail: "TW 超时 60s→15s 降低连接占用；PAWS 窗口 60s→10s 试图缩短误杀窗口。注意两点真实约束：(1) 上游内核 PAWS 窗口 TCP_PAWS_MSL 硬编码为 60s，真实环境只能靠补丁/升级调整；(2) 仿真会证明——密集短连接的丢弃都发生在 TW 写入后数秒内，单纯缩短窗口不能消除误杀，这解释了为什么'调回收时间'在实战中无效，正解是关 recycle 或改写时间戳。",
			Apply: func(s *gen.Spec) {
				s.ServerParams.TCPTWTimeout = 15
				s.ServerParams.PawsWindowMS = 10_000
			},
		},
	}
}

// RunAll 用同种子依次跑全部场景，返回每个场景的完整 Result。
func RunAll(base gen.Spec) []*engine.Result {
	base.Normalize()
	out := make([]*engine.Result, 0, len(Catalog()))
	for _, v := range Catalog() {
		spec := base
		spec.ServerParams = cloneParams(base.ServerParams)
		v.Apply(&spec)
		w := gen.World(spec)
		plans := engine.Workload(w, spec.Seed, spec.DurationNS)
		en := engine.New(v.Key, w, spec.ServerFamily, spec.ServerParams, spec.Seed)
		res := en.Run(plans, spec.DurationNS)
		res.Scenario = v.Key
		out = append(out, res)
	}
	return out
}

func cloneParams(p model.KernelParams) model.KernelParams { return p } // 值类型，直接拷贝即可
