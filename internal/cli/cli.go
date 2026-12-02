// Package cli 实现 pawsim 的命令行入口。
package cli

import (
	"flag"
	"fmt"
	"os"

	"pawsim/internal/app"
	"pawsim/internal/engine"
	"pawsim/internal/model"
	"pawsim/internal/topology"
)

// Run 是命令行总入口。
func Run(args []string) int {
	if len(args) < 2 {
		usage()
		return 2
	}
	switch args[1] {
	case "generate":
		return cmdGenerate(args[2:])
	case "infer":
		return cmdInfer(args[2:])
	case "scan":
		return cmdScan(args[2:])
	case "verify":
		return cmdVerify(args[2:])
	case "serve":
		return cmdServe(args[2:])
	case "help", "-h", "--help":
		usage()
		return 0
	default:
		fmt.Fprintf(os.Stderr, "未知子命令: %s\n", args[1])
		usage()
		return 2
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `pawsim — TCP 时间戳 + tw_recycle 静默丢包仿真诊断工具

用法:
  pawsim generate [--seed N] [--out FILE] [--quick]
      生成测试世界并跑基线 + 四种修复做法对比，落盘完整数据集
  pawsim infer --dataset FILE
      仅用服务器可见的计数器/抓包证据反推受影响出口，输出诊断报告
  pawsim scan --dataset FILE
      对数据集中的服务器内核参数跑规则引擎，标出 recycle 及同类老参数坑
  pawsim verify --dataset FILE
      逐请求对账 + 检测准确率 + 与"只看报错"朴素做法对比
  pawsim serve --dataset FILE [--addr :8080]
      启动可视化页面
`)
}

func cmdGenerate(args []string) int {
	fs := flag.NewFlagSet("generate", flag.ContinueOnError)
	seed := fs.Int64("seed", 20261203, "随机种子（同种子可逐字节复现）")
	out := fs.String("out", "data/dataset.json", "数据集落盘路径")
	quick := fs.Bool("quick", false, "小规模快速跑（用于演示/CI）")
	lb := fs.String("lb", "snat", "负载均衡模式: snat|preserve|direct")
	family := fs.String("kernel", "3.10", "服务器内核世代")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	spec := app.BaselineSpec(*seed)
	spec.LB = topology.LBMode(*lb)
	spec.ServerFamily = model.KernelFamily(*family)
	spec.ServerParams = model.DefaultParams(spec.ServerFamily)
	if *quick {
		spec.CorpEgresses, spec.HostsPerCorp = 8, 120
		spec.HomeUsers, spec.MobileUsers = 200, 200
		spec.HomeSet, spec.MobileSet = true, true
		spec.DurationNS = 30 * 60 * 1_000_000_000
	}
	ds := app.BuildDataset(spec, demoHosts())
	if err := app.WriteJSON(*out, ds); err != nil {
		fmt.Fprintf(os.Stderr, "落盘失败: %v\n", err)
		return 1
	}
	fmt.Printf("数据集已生成: %s\n", *out)
	fmt.Printf("拓扑: %d 出口 / %d 主机 / %d 基线会话\n",
		len(ds.World.Egresses), len(ds.World.Clients), ds.Baseline.SessionTotal)
	fmt.Printf("基线: 失败率 %.2f%%, PAWS 静默丢弃 %d 次, 受影响出口 %d 个\n",
		ds.Baseline.FailureRate*100, sumPaws(ds.Baseline), len(ds.Baseline.EgressStats))
	return 0
}

// sumPaws 汇总一次仿真全部时间桶里的 PAWS 静默丢弃数。
func sumPaws(r *engine.Result) int64 {
	var n int64
	for _, b := range r.Buckets {
		n += b.PawsDrop
	}
	return n
}

func cmdInfer(args []string) int {
	fs := flag.NewFlagSet("infer", flag.ContinueOnError)
	path := fs.String("dataset", "data/dataset.json", "数据集路径")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	ds, err := loadDataset(*path)
	if err != nil {
		return 1
	}
	rep := ds.Verify.Diagnosis
	fmt.Println("===== 反推诊断报告（仅基于服务器可见证据）=====")
	fmt.Printf("PAWS 成因前提成立: %v\n", rep.PawsPossible)
	for _, p := range rep.Preconditions {
		fmt.Printf("  前提: %s\n", p)
	}
	fmt.Printf("只看报错能否发现: %v — %s\n", rep.NaiveDetected, rep.NaiveReason)
	fmt.Printf("识别到 %d 个高/中置信度受影响对端:\n", len(rep.Hypotheses))
	for _, h := range rep.Hypotheses {
		fmt.Printf("  [%s] %s 静默率=%.1f%% 原因=%s\n",
			h.Confidence, h.PeerID, h.SilentRate*100, h.Cause)
	}
	fmt.Println("排除的其他成因:")
	for _, a := range rep.AlternativeCauses {
		fmt.Printf("  - %s\n", a)
	}
	return 0
}

func cmdScan(args []string) int {
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	path := fs.String("dataset", "data/dataset.json", "数据集路径")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	ds, err := loadDataset(*path)
	if err != nil {
		return 1
	}
	reports := ds.ScanReports
	fmt.Println("===== 内核参数扫描（规则引擎）=====")
	for _, hr := range reports {
		fmt.Printf("\n[%s] 内核=%s 风险分=%d/100 命中 %d 条\n", hr.Host, hr.Family, hr.Score, len(hr.Findings))
		for _, f := range hr.Findings {
			fmt.Printf("  %s %s: %s\n", f.Severity, f.RuleID, f.Title)
			fmt.Printf("      %s\n", f.Detail)
			fmt.Printf("  建议: %s\n", f.Advice)
		}
	}
	return 0
}

func cmdVerify(args []string) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	path := fs.String("dataset", "data/dataset.json", "数据集路径")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	ds, err := loadDataset(*path)
	if err != nil {
		return 1
	}
	return runVerify(ds)
}

func cmdServe(args []string) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	path := fs.String("dataset", "data/dataset.json", "数据集路径")
	addr := fs.String("addr", ":8080", "监听地址")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	return Serve(*addr, *path)
}

func loadDataset(path string) (*app.Dataset, error) {
	ds := &app.Dataset{}
	if err := app.ReadJSON(path, ds); err != nil {
		fmt.Fprintf(os.Stderr, "读取数据集失败: %v（先跑 generate）\n", err)
		return nil, err
	}
	return ds, nil
}
