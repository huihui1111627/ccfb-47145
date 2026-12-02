package engine

import (
	"testing"

	"pawsim/internal/gen"
	"pawsim/internal/model"
	"pawsim/internal/topology"
)

// TestCorpWorseThanMobile 复现现场特征：公司网络偶发连不上、手机流量几乎没事。
// 根因：公司出口几百主机共享一个地址且短连接频繁；手机走 CGN 池，每地址
// 主机数少、会话少且长，时间戳撞车概率低。
func TestCorpWorseThanMobile(t *testing.T) {
	spec := gen.Spec{
		Seed: 11, DurationNS: 30 * 60 * 1_000_000_000,
		CorpEgresses: 6, HostsPerCorp: 200,
		HomeUsers: 300, MobileUsers: 600, HomeSet: true, MobileSet: true,
		LB: topology.LBNone, ServerFamily: model.K310,
	}
	spec.Normalize()
	w := gen.World(spec)
	plans := Workload(w, spec.Seed, spec.DurationNS)
	en := New("baseline", w, model.K310, spec.ServerParams, spec.Seed)
	res := en.Run(plans, spec.DurationNS)

	rateByType := map[topology.ClientType]struct{ syn, drop int64 }{}
	for _, eg := range w.Egresses {
		st, ok := res.EgressStats[eg.ID]
		if !ok {
			continue
		}
		a := rateByType[eg.Type]
		a.syn += st.SYN
		a.drop += st.PawsDrop
		rateByType[eg.Type] = a
	}
	dropRate := func(x struct{ syn, drop int64 }) float64 {
		if x.syn == 0 {
			return 0
		}
		return float64(x.drop) / float64(x.syn)
	}
	corp := rateByType[topology.CorpOffice]
	mobile := rateByType[topology.Mobile]
	t.Logf("corp drop rate=%.4f (syn=%d drop=%d)", dropRate(corp), corp.syn, corp.drop)
	t.Logf("mobile drop rate=%.4f (syn=%d drop=%d)", dropRate(mobile), mobile.syn, mobile.drop)
	if corp.drop == 0 {
		t.Fatal("公司出口应当复现显著的 PAWS 丢弃")
	}
	if dropRate(corp) <= dropRate(mobile) {
		t.Fatalf("公司出口的静默丢弃率应高于手机用户: corp=%.4f mobile=%.4f",
			dropRate(corp), dropRate(mobile))
	}
}
