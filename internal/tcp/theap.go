package tcp

// twExpiryHeap 是按到期时刻排序的 TIME_WAIT 小顶堆。
type twExpiryHeap []*twEntry

func (h twExpiryHeap) Len() int           { return len(h) }
func (h twExpiryHeap) Less(i, j int) bool { return h[i].expire < h[j].expire }
func (h twExpiryHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *twExpiryHeap) Push(x any)        { *h = append(*h, x.(*twEntry)) }
func (h *twExpiryHeap) Pop() any {
	old := *h
	n := len(old)
	e := old[n-1]
	old[n-1] = nil
	*h = old[:n-1]
	return e
}
