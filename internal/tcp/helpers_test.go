package tcp

import "pawsim/internal/model"

func modelProfile() model.KernelProfile { return model.Profiles[model.K310] }

func profParams() model.KernelParams {
	p := model.DefaultParams(model.K310) // recycle=1, timestamps=1, 60s 窗口
	return p
}

func newCnt() *model.Counters { return model.NewCounters() }
