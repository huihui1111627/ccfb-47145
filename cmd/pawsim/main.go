// pawsim 是 TCP 时间戳 + tw_recycle 静默连接丢弃的仿真诊断工具。
// 客户端、NAT、负载均衡、服务器协议栈全部由仿真替代，时间戳与连接回收
// 规则照 Linux 内核 2.6.32/3.10/4.9 的真实实现建模。
package main

import (
	"os"

	"pawsim/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args))
}
