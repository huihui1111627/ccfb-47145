package cli

import (
	"fmt"
	"os"

	"pawsim/internal/app"
	"pawsim/internal/model"
	"pawsim/internal/scan"
)

// runVerify 输出完整验收：逐请求对账、检测准确率、朴素做法对比、场景对比。
// 全部结论在生成数据集时已用完整 trace 计算好，这里直接读取。
func runVerify(ds *app.Dataset) int {
	if ds.Verify == nil {
		fmt.Fprintln(os.Stderr, "数据集缺少预计算验收结果，请用新版重新 generate")
		return 1
	}
	v := ds.Verify
	fmt.Println("===== 验收 1：逐请求对账（独立 oracle 重算每个 SYN）=====")
	fmt.Printf("检查 %d 条 SYN 记录，通过 %d，不一致 %d\n",
		v.Reconcile.Checked, v.Reconcile.Passed, len(v.Reconcile.Mismatches))
	if len(v.Reconcile.Mismatches) > 0 {
		for _, m := range v.Reconcile.Mismatches {
			fmt.Printf("  不一致 seq=%d flow=%s got=%s want=%s %s\n",
				m.TraceSeq, m.FlowID, m.Got, m.Expected, m.Detail)
		}
		return 1
	}

	fmt.Println("\n===== 验收 2：受影响出口识别准确率 =====")
	fmt.Printf("识别 TP=%d FP=%d FN=%d\n", v.Score.TruePositives, v.Score.FalsePositives, v.Score.FalseNegatives)
	fmt.Printf("精确率=%.1f%% 召回率=%.1f%% F1=%.3f\n",
		v.Score.Precision*100, v.Score.Recall*100, v.Score.F1)

	fmt.Println("\n===== 验收 3：与'只看服务器报错'朴素做法对比 =====")
	fmt.Printf("朴素做法发现问题数: %d（%s）\n", v.Naive.DetectedIssues, v.Naive.Note)
	fmt.Printf("本工具多发现: %d 个受影响对象\n", v.Score.ExtraFound)

	fmt.Println("\n===== 验收 4：四种修复做法对比（同一工作负载）=====")
	fmt.Printf("%-16s %10s %12s %12s %10s %10s\n",
		"场景", "失败率", "PAWS丢弃", "静默丢弃", "TW峰值", "建连峰值")
	for _, c := range v.Comparison {
		fmt.Printf("%-16s %9.2f%% %12d %12d %10d %10d\n",
			c.Scenario, c.FailureRate*100, c.PawsDrops, c.SilentDrops, c.TWPeak, c.EstabPeak)
	}
	return 0
}

// demoHosts 构造一批覆盖各内核世代/参数组合的演示服务器供扫描。
func demoHosts() []scan.HostDump {
	tweaked := func(f model.KernelFamily, mut func(*model.KernelParams)) model.KernelParams {
		p := model.DefaultParams(f)
		mut(&p)
		return p
	}
	return []scan.HostDump{
		{
			Host: "access-legacy-01", Family: model.K310,
			Params: model.DefaultParams(model.K310), BehindSNATLB: true,
			Notes: "本次故障服务器，照网上优化文章配置",
		},
		{
			Host: "access-rhel6-02", Family: model.K26,
			Params: model.DefaultParams(model.K26), BehindSNATLB: true,
		},
		{
			Host: "access-k49-03", Family: model.K49,
			Params: model.DefaultParams(model.K49), BehindSNATLB: false,
		},
		{
			Host: "access-modern-04", Family: model.K54,
			Params: model.DefaultParams(model.K54), BehindSNATLB: true,
		},
		{
			Host: "access-upgraded-05", Family: model.K414,
			Params:       tweaked(model.K414, func(p *model.KernelParams) { p.TCPTWRecycle = 1 }),
			BehindSNATLB: true, Notes: "升级后残留 recycle=1",
		},
		{
			Host: "access-tight-06", Family: model.K49,
			Params: tweaked(model.K49, func(p *model.KernelParams) {
				p.TCPMaxTWBacklog = 4096
				p.ConntrackMax = 8192
				p.Somaxconn = 128
				p.TCPSynBacklog = 512
			}),
		},
		{
			Host: "access-backport-07", Family: model.KBack,
			Params: model.DefaultParams(model.KBack), BehindSNATLB: true,
		},
		{
			Host: "access-nots-08", Family: model.K310,
			Params: tweaked(model.K310, func(p *model.KernelParams) { p.TCPTimestamp = 0 }),
		},
	}
}
