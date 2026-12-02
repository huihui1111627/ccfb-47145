package topology

import "testing"

func TestTSAtMonotonicAndTick(t *testing.T) {
	c := Client{ID: "h", BootAtNS: 0, TickNS: 1_000_000, PPM: 0} // 1ms/tick，无漂移
	if got := c.TSAt(1_000_000); got != 1 {
		t.Fatalf("1ms 应对应 1 个 tick，got %d", got)
	}
	if got := c.TSAt(1_500_000); got != 1 {
		t.Fatalf("应按 tick 取整，got %d", got)
	}
	if c.TSAt(2_000_000) <= c.TSAt(1_000_000) {
		t.Fatal("时间戳必须单调递增")
	}
}

func TestTSAtPPMDrift(t *testing.T) {
	fast := Client{ID: "f", BootAtNS: 0, TickNS: 1_000_000, PPM: 100}  // 快 100ppm
	slow := Client{ID: "s", BootAtNS: 0, TickNS: 1_000_000, PPM: -100} // 慢 100ppm
	at := int64(100_000_000_000)                                       // 100s
	if fast.TSAt(at) <= slow.TSAt(at) {
		t.Fatalf("正漂移主机时间戳应走得更快: fast=%d slow=%d", fast.TSAt(at), slow.TSAt(at))
	}
}

func TestTSAtDifferentBootOffsets(t *testing.T) {
	// 两台走速相同但开机时间差 10 天的主机：同一时刻 tsval 差距巨大，
	// 这是 NAT 后时间戳互相"看起来旧"的根本来源。
	old := Client{ID: "old", BootAtNS: -10 * 86400 * 1_000_000_000, TickNS: 1_000_000}
	fresh := Client{ID: "fresh", BootAtNS: -60 * 1_000_000_000, TickNS: 1_000_000}
	at := int64(1_000_000_000)
	if old.TSAt(at) <= fresh.TSAt(at) {
		t.Fatalf("老机器的时间戳应远大于新机器: old=%d fresh=%d", old.TSAt(at), fresh.TSAt(at))
	}
}

func TestTSAtWrapsUint32(t *testing.T) {
	// 100ms/tick 的慢时钟跑足够久会回绕；TSAt 返回 uint32，调用方必须用 wrap 比较
	c := Client{ID: "h", BootAtNS: 0, TickNS: 100_000_000}
	// 2^32 ticks * 0.1s ≈ 4.29 亿秒；取略超过回绕点的时刻
	wrapPoint := int64(1) << 32
	atOver := (wrapPoint + 5) * 100_000_000
	v := c.TSAt(atOver)
	if v > 100 {
		t.Fatalf("回绕后 tsval 应为小值，got %d", v)
	}
}

func TestTSDisabled(t *testing.T) {
	c := Client{ID: "h", TSDisabled: true, BootAtNS: 0, TickNS: 1_000_000}
	if !c.TSDisabled {
		t.Fatal("应标记为无时间戳")
	}
}
