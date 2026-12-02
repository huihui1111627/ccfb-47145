package tcp

import (
	"testing"

	"pawsim/internal/model"
)

func TestTSDiff(t *testing.T) {
	cases := []struct {
		name    string
		a, b    uint32
		wantNeg bool // a 比 b 旧
	}{
		{"normal-older", 100, 200, true},
		{"normal-newer", 200, 100, false},
		{"wrap-a-newer", 10, 0xFFFFFFF0, false}, // 回绕后 10 其实比 FFFFFFF0 新 26
		{"wrap-a-older", 0xFFFFFFF0, 10, true},
		{"equal", 500, 500, true}, // 差值 0 <= 窗口，PAWS 视为旧
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := Diff(tc.a, tc.b)
			if (d <= 0) != tc.wantNeg {
				t.Fatalf("Diff(%d,%d)=%d, wantNeg=%v", tc.a, tc.b, d, tc.wantNeg)
			}
		})
	}
}

func TestPawsRejectGolden(t *testing.T) {
	const windowNS int64 = 60_000_000_000 // TCP_PAWS_MSL
	const margin int32 = 1                // TCP_PAWS_WINDOW
	t0 := int64(100_000_000_000)

	t.Run("no-ts-never-reject", func(t *testing.T) {
		p := &PeerState{Proven: true, HasTS: true, TSRecent: 1000, LastSeen: t0 - 1e9}
		if PawsReject(p, t0, 900, false, windowNS, margin) {
			t.Fatal("不带时间戳的 SYN 永远不该被 PAWS 丢弃")
		}
	})
	t.Run("unproven-peer-accepted", func(t *testing.T) {
		p := &PeerState{Proven: false}
		if PawsReject(p, t0, 1, true, windowNS, margin) {
			t.Fatal("没有 proven 记录的地址必须放行（首个连接）")
		}
	})
	t.Run("in-window-smaller-ts-dropped", func(t *testing.T) {
		// 经典踩坑：同地址另一台主机，tsval 更小，60s 窗口内
		p := &PeerState{Proven: true, HasTS: true, TSRecent: 5_000_000, LastSeen: t0 - 5e9}
		if !PawsReject(p, t0, 4_999_990, true, windowNS, margin) {
			t.Fatal("窗口内更小的 tsval 必须静默丢弃")
		}
	})
	t.Run("in-window-equal-ts-dropped", func(t *testing.T) {
		p := &PeerState{Proven: true, HasTS: true, TSRecent: 5_000_000, LastSeen: t0 - 1e9}
		if !PawsReject(p, t0, 5_000_000, true, windowNS, margin) {
			t.Fatal("差值为 0 满足 <= TCP_PAWS_WINDOW，必须丢")
		}
	})
	t.Run("in-window-larger-by-one-kept", func(t *testing.T) {
		p := &PeerState{Proven: true, HasTS: true, TSRecent: 5_000_000, LastSeen: t0 - 1e9}
		// diff = 2 > 1，放行
		if PawsReject(p, t0, 5_000_002, true, windowNS, margin) {
			t.Fatal("严格大于窗口余量的新 tsval 必须放行")
		}
	})
	t.Run("outside-window-older-ts-kept", func(t *testing.T) {
		// 超过 60s 没有新记录：门失效，即使 tsval 更小也放行
		p := &PeerState{Proven: true, HasTS: true, TSRecent: 9_999_999, LastSeen: t0 - 61_000_000_000}
		if PawsReject(p, t0, 100, true, windowNS, margin) {
			t.Fatal("超过 TCP_PAWS_MSL 后 PAWS 门必须失效")
		}
	})
	t.Run("wrap-aware-larger-kept", func(t *testing.T) {
		// 对端 tsval 回绕：FFFFFFFF -> 10，内核按 wrap 比较应视为更新
		p := &PeerState{Proven: true, HasTS: true, TSRecent: 0xFFFFFFFF, LastSeen: t0 - 1e9}
		if PawsReject(p, t0, 16, true, windowNS, margin) {
			t.Fatal("回绕后的 tsval 必须按 wrap-aware 比较，视为更新并放行")
		}
	})
}

// TestStackEndToEndPaws 用两台"主机"共享同一对端地址，复现完整故障链：
// A 建连关闭写入 TSRecent → B 在窗口内以更小 tsval 建连被静默丢 →
// 60s 后 B 再建连被放行。
func TestStackEndToEndPaws(t *testing.T) {
	prof := modelProfile()
	st := NewStack("srv", prof, profParams(), newCnt())
	const peer = "203.0.113.1"
	t0 := int64(1_000_000_000)

	// 主机 A：tsval 大
	v, r := st.OnSYN(SYNRequest{FlowID: "fA", PeerID: peer, At: t0, SawTS: true, TSVal: 8_000_000})
	if v != VAccept || r != RAcceptedPeerUnknown {
		t.Fatalf("首连接应放行，got %v/%v", v, r)
	}
	st.HandshakeDone("fA")
	ttl, _ := st.EnterTimeWait("fA", peer, true, 8_000_500, t0+100_000_000)
	if ttl <= 0 {
		t.Fatal("recycle 下应建立短 TTL 的 TIME_WAIT")
	}
	// TW 到期（recycle 下 TTL=700ms）→ per-peer ts 落盘
	st.Tick(t0 + ttl + 100_000_000)
	ps, ok := st.PeerSnapshot(peer)
	if !ok || !ps.Proven || ps.TSRecent != 8_000_500 {
		t.Fatalf("TW 回收后应写入 proven 的 TSRecent，got %+v ok=%v", ps, ok)
	}

	// 主机 B：共享同一出口地址，自己的 tsval 更小，5s 后建连
	v, r = st.OnSYN(SYNRequest{FlowID: "fB", PeerID: peer, At: t0 + 5_000_000_000, SawTS: true, TSVal: 12_000})
	if v != VDrop || r != RPawsRecycleDrop {
		t.Fatalf("窗口内小 tsval 必须静默丢弃，got %v/%v", v, r)
	}
	if !IsSilent(r) {
		t.Fatal("该丢弃必须无报错无日志")
	}

	// B 重传若干次仍在 60s 窗口内 → 继续丢
	v, r = st.OnSYN(SYNRequest{FlowID: "fB", PeerID: peer, At: t0 + 30_000_000_000, SawTS: true, TSVal: 12_030})
	if v != VDrop {
		t.Fatalf("窗口内重传仍应丢弃，got %v/%v", v, r)
	}

	// 61s 后门失效 → 放行（这就是"刷新一下又好了"的来源：重传熬过了窗口）
	v, r = st.OnSYN(SYNRequest{FlowID: "fB2", PeerID: peer, At: t0 + 61_000_000_000, SawTS: true, TSVal: 12_100})
	if v != VAccept || r != RAcceptedPawsExpired {
		t.Fatalf("窗口过期后应放行，got %v/%v", v, r)
	}
}

// TestRecycleOffNoPaws 验证关闭快速回收后，同样的小 tsval 一律放行。
func TestRecycleOffNoPaws(t *testing.T) {
	prof := modelProfile()
	p := profParams()
	p.TCPTWRecycle = 0
	st := NewStack("srv", prof, p, newCnt())
	const peer = "203.0.113.1"
	t0 := int64(1_000_000_000)

	st.OnSYN(SYNRequest{FlowID: "fA", PeerID: peer, At: t0, SawTS: true, TSVal: 8_000_000})
	st.HandshakeDone("fA")
	ttl, _ := st.EnterTimeWait("fA", peer, true, 8_000_500, t0+100_000_000)
	st.Tick(t0 + ttl + 100_000_000)

	v, r := st.OnSYN(SYNRequest{FlowID: "fB", PeerID: peer, At: t0 + 5_000_000_000, SawTS: true, TSVal: 1})
	if v != VAccept {
		t.Fatalf("关闭 recycle 后不应有 PAWS 丢弃，got %v/%v", v, r)
	}
}

// TestKernel414IgnoresRecycle 验证 4.14+ 即使参数残留 recycle=1 也不生效。
func TestKernel414IgnoresRecycle(t *testing.T) {
	prof := model.Profiles[model.K414]
	p := model.DefaultParams(model.K414)
	p.TCPTWRecycle = 1 // 残留配置
	if prof.RecycleActive(p) {
		t.Fatal("4.14 起 recycle 必须被内核忽略")
	}
	if prof.PawsActive(p) {
		t.Fatal("4.14+ 不应存在 per-peer SYN PAWS 门")
	}
}
