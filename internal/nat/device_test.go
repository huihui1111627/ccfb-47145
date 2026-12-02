package nat

import (
	"testing"

	"pawsim/internal/model"
	"pawsim/internal/topology"
)

func TestRewriteTSMonotonic(t *testing.T) {
	eg := &topology.Egress{
		ID: "eg", NAT: topology.NATRewriteTS, PublicIP: "203.0.113.1",
		ConntrackMax: 1000, PortBase: 1024, PortEnd: 65000,
	}
	d := NewDevice(eg, model.NewCounters(), 0)
	// 多台主机各自带乱序的原始 tsval，但出口改写后必须严格随虚拟时间单调
	raw := []uint32{9_999_999, 12_000, 800_000_000, 3, 42}
	var prev uint32
	for i, ts := range raw {
		at := int64(i+1) * 1_000_000 // 每毫秒一个
		out := d.Outbound("host", true, ts, "dst", 443, at)
		if out.Drop {
			t.Fatalf("第 %d 个报文不应被丢", i)
		}
		if i > 0 && out.TSVal <= prev {
			t.Fatalf("改写后时间戳必须单调递增: %d -> %d", prev, out.TSVal)
		}
		prev = out.TSVal
	}
}

func TestPassthroughKeepsRawTS(t *testing.T) {
	eg := &topology.Egress{
		ID: "eg", NAT: topology.NATPassthrough, PublicIP: "203.0.113.1",
		ConntrackMax: 1000, PortBase: 1024, PortEnd: 65000,
	}
	d := NewDevice(eg, model.NewCounters(), 0)
	out := d.Outbound("h", true, 777, "dst", 443, 1_000_000)
	if out.TSVal != 777 {
		t.Fatalf("passthrough 必须保留原始 tsval，got %d", out.TSVal)
	}
	if out.SrcIP != "203.0.113.1" {
		t.Fatalf("应共享出口公网 IP，got %s", out.SrcIP)
	}
}

func TestConntrackAndPortExhaustion(t *testing.T) {
	eg := &topology.Egress{
		ID: "eg", NAT: topology.NATPassthrough, PublicIP: "203.0.113.1",
		ConntrackMax: 100000, PortBase: 1000, PortEnd: 1002, // 只有 3 个端口
	}
	d := NewDevice(eg, model.NewCounters(), 0)
	for i := 0; i < 3; i++ {
		out := d.Outbound("h"+string(rune('a'+i)), false, 0, "dst", 443, int64(i)*1_000_000)
		if out.Drop {
			t.Fatalf("前 3 个流应成功，第 %d 个被丢", i)
		}
	}
	// 不同 flowKey（不同客户端）触发端口/conntrack 耗尽
	out := d.Outbound("h2", false, 0, "dst", 443, 9_000_000)
	if !out.Drop || out.Reason != model.CntNATPortDrop {
		t.Fatalf("端口耗尽应返回 nat 端口丢弃，got drop=%v reason=%s", out.Drop, out.Reason)
	}
}

func TestConntrackFull(t *testing.T) {
	eg := &topology.Egress{
		ID: "eg", NAT: topology.NATPassthrough, PublicIP: "203.0.113.1",
		ConntrackMax: 2, PortBase: 1000, PortEnd: 65000,
	}
	d := NewDevice(eg, model.NewCounters(), 0)
	for i := 0; i < 2; i++ {
		out := d.Outbound("h"+string(rune('a'+i)), false, 0, "dst", 443, int64(i)*1e9)
		if out.Drop {
			t.Fatalf("前 2 个流应成功，第 %d 个被丢", i)
		}
	}
	out := d.Outbound("h3", false, 0, "dst", 443, 9e9)
	if !out.Drop || out.Reason != model.CntConntrackDrop {
		t.Fatalf("conntrack 满应返回表满丢弃，got drop=%v reason=%s", out.Drop, out.Reason)
	}
}

func TestReleaseFreesPort(t *testing.T) {
	eg := &topology.Egress{
		ID: "eg", NAT: topology.NATPassthrough, PublicIP: "203.0.113.1",
		ConntrackMax: 1, PortBase: 1000, PortEnd: 1000,
	}
	d := NewDevice(eg, model.NewCounters(), 0)
	if out := d.Outbound("h", false, 0, "dst", 443, 1e9); out.Drop {
		t.Fatal("首个流应成功")
	}
	d.Release("h", "dst", 443, 2e9)
	if out := d.Outbound("h2", false, 0, "dst", 443, 3e9); out.Drop {
		t.Fatal("释放端口后新流应能成功")
	}
}
