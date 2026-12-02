// Package clock 提供仿真用的虚拟时钟。所有组件（客户端、NAT、LB、服务器协议栈）
// 共享同一个虚拟时钟，保证同一种子下结果可逐字节复现，便于验收对账。
package clock

const (
	Nanosecond  int64 = 1
	Microsecond       = 1000 * Nanosecond
	Millisecond       = 1000 * Microsecond
	Second            = 1000 * Millisecond
	Minute            = 60 * Second
	Hour              = 60 * Minute
)

// Clock 是只能由仿真引擎向前推进的虚拟时钟。
type Clock struct {
	now int64
}

func New(start int64) *Clock { return &Clock{now: start} }

func (c *Clock) Now() int64 { return c.now }

// Set 由引擎在弹出事件时调用，不允许回拨。
func (c *Clock) Set(t int64) {
	if t < c.now {
		panic("clock cannot go backwards")
	}
	c.now = t
}
