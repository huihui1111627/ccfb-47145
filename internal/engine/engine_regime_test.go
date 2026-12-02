package engine

import (
	"testing"

	"pawsim/internal/gen"
	"pawsim/internal/model"
	"pawsim/internal/topology"
)

// TestRegimeLBvsDirect 锁定两种部署形态下手机/公司用户的差异化表现：
// 直连时手机 CGN 因地址分散零丢包；SNAT-LB 把所有用户汇聚成一个 peer 键，
// 抹平 CGN 保护，三类用户都中招。这解释了"换网络出口/加 LB 后才出问题"。
func TestRegimeLBvsDirect(t *testing.T) {
	measure := func(lb topology.LBMode) map[topology.ClientType]float64 {
		cfg := gen.Spec{
			Seed: 5, DurationNS: 20 * 60 * 1_000_000_000,
			CorpEgresses: 6, HostsPerCorp: 200,
			HomeUsers: 400, MobileUsers: 800, HomeSet: true, MobileSet: true,
			LB: lb, ServerFamily: model.K310,
		}
		cfg.Normalize()
		w := gen.World(cfg)
		plans := Workload(w, cfg.Seed, cfg.DurationNS)
		res := New("x", w, model.K310, cfg.ServerParams, cfg.Seed).Run(plans, cfg.DurationNS)
		egType := map[string]topology.ClientType{}
		for _, e := range w.Egresses {
			egType[e.ID] = e.Type
		}
		synCnt := map[topology.ClientType]int64{}
		dropCnt := map[topology.ClientType]int64{}
		for id, st := range res.EgressStats {
			synCnt[egType[id]] += st.SYN
			dropCnt[egType[id]] += st.PawsDrop
		}
		out := map[topology.ClientType]float64{}
		for _, ty := range []topology.ClientType{topology.CorpOffice, topology.Home, topology.Mobile} {
			if synCnt[ty] > 0 {
				out[ty] = float64(dropCnt[ty]) / float64(synCnt[ty])
			}
		}
		return out
	}

	direct := measure(topology.LBNone)
	snat := measure(topology.LBSNAT)
	t.Logf("direct: corp=%.3f home=%.3f mobile=%.3f",
		direct[topology.CorpOffice], direct[topology.Home], direct[topology.Mobile])
	t.Logf("snat-lb: corp=%.3f home=%.3f mobile=%.3f",
		snat[topology.CorpOffice], snat[topology.Home], snat[topology.Mobile])

	// 直连：手机 CGN 地址分散，应当零丢包；公司出口高丢包
	if direct[topology.Mobile] != 0 {
		t.Errorf("直连形态手机用户应零丢包，got %.3f", direct[topology.Mobile])
	}
	if direct[topology.CorpOffice] < 0.3 {
		t.Errorf("直连形态公司出口应高丢包，got %.3f", direct[topology.CorpOffice])
	}
	// SNAT-LB：手机保护被抹平，也应高丢包，与公司用户处于同一量级
	if snat[topology.Mobile] < 0.3 {
		t.Errorf("SNAT-LB 应抹平 CGN 保护、手机也高丢包，got %.3f", snat[topology.Mobile])
	}
}
