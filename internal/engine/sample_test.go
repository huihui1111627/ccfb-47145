package engine

import (
	"testing"

	"pawsim/internal/tcp"
)

func makeTrace(n int, dropEvery int) []tcp.TraceLine {
	out := make([]tcp.TraceLine, n)
	for i := 0; i < n; i++ {
		ln := tcp.TraceLine{Seq: i + 1, FlowID: "f", EgressID: "eg"}
		if dropEvery > 0 && i%dropEvery == 0 {
			ln.Verdict = "DROP"
			ln.Reason = string(tcp.RPawsRecycleDrop)
		} else {
			ln.Verdict = "ACCEPT"
			ln.Reason = string(tcp.RAccepted)
		}
		out[i] = ln
	}
	return out
}

func TestSampleTraceDeterministic(t *testing.T) {
	tr := makeTrace(5000, 3)
	a := SampleTrace(tr, 200, 2000)
	b := SampleTrace(tr, 200, 2000)
	if len(a) != len(b) {
		t.Fatalf("两次采样长度应一致: %d vs %d", len(a), len(b))
	}
	for i := range a {
		if a[i].Seq != b[i].Seq {
			t.Fatalf("采样不确定，第 %d 条不同", i)
		}
	}
}

func TestSampleTracePreservesDrops(t *testing.T) {
	tr := makeTrace(2000, 2) // 一半是丢弃
	out := SampleTrace(tr, 100, 500)
	if len(out) > 500 {
		t.Fatalf("不应超过总上限，got %d", len(out))
	}
	drops := 0
	for _, ln := range out {
		if ln.Verdict == "DROP" {
			drops++
		}
	}
	if drops == 0 {
		t.Fatal("采样必须保留有诊断价值的丢弃事件，不能全是受理")
	}
}

func TestSampleTraceSmallInputPassthrough(t *testing.T) {
	tr := makeTrace(50, 5)
	out := SampleTrace(tr, 400, 120000)
	// 小输入受每出口上限约束，但应保留相当比例
	if len(out) == 0 {
		t.Fatal("小输入采样后不应为空")
	}
	if len(out) > len(tr) {
		t.Fatal("采样不能凭空增加记录")
	}
}
