package cli

import (
	"fmt"
	"net/http"

	"pawsim/internal/web"
)

// Serve 加载数据集并启动 HTTP 页面服务。
func Serve(addr, datasetPath string) int {
	ds, err := loadDataset(datasetPath)
	if err != nil {
		return 1
	}
	srv := web.NewServer(ds)
	fmt.Printf("pawsim 可视化页面: http://localhost%s （数据集 %s）\n", addr, datasetPath)
	if err := http.ListenAndServe(addr, srv.Handler()); err != nil {
		fmt.Printf("服务退出: %v\n", err)
		return 1
	}
	return 0
}
