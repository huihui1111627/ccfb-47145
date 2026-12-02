package engine

import (
	"math/rand"

	"pawsim/internal/topology"
)

// SessionPlan 是预生成的一次会话（一条连接的生命周期计划）。
type SessionPlan struct {
	ClientID    string
	EgressID    string
	StartNS     int64
	AppDuration int64 // ESTABLISHED 停留时长
	Bytes       int64
}

// Workload 为世界里的所有主机生成确定性的会话计划。
// 公司主机访问最频繁（最容易在 60s 窗口内反复撞门），
// 家庭次之，手机最低。
func Workload(w *topology.World, seed int64, durationNS int64) []SessionPlan {
	r := rand.New(rand.NewSource(seed ^ 0x51ee1))
	var out []SessionPlan

	rateByType := map[topology.ClientType]int{
		topology.CorpOffice: 45, // 每主机 2 小时内平均 ~45 次会话
		topology.Home:       16,
		topology.Mobile:     10,
	}
	durByType := map[topology.ClientType][2]int64{
		// 应用层时长区间（纳秒）：短连接多 → TIME_WAIT 多 → peer 时间戳刷新频繁
		topology.CorpOffice: {50_000_000, 8_000_000_000},
		topology.Home:       {200_000_000, 30_000_000_000},
		topology.Mobile:     {500_000_000, 60_000_000_000},
	}

	for _, c := range w.Clients {
		n := rateByType[c.Type]
		// 泊松式抖动：±40%
		n = int(float64(n) * (0.6 + r.Float64()*0.8))
		durRange := durByType[c.Type]
		for i := 0; i < n; i++ {
			start := r.Int63n(durationNS)
			dur := durRange[0] + r.Int63n(durRange[1]-durRange[0])
			out = append(out, SessionPlan{
				ClientID:    c.ID,
				EgressID:    c.EgressID,
				StartNS:     start,
				AppDuration: dur,
				Bytes:       1024 + r.Int63n(65536),
			})
		}
	}
	return out
}
