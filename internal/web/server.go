// Package web 提供 pawsim 的可视化页面与只读 JSON API。
package web

import (
	"embed"
	"encoding/json"
	"io/fs"
	"net/http"

	"pawsim/internal/app"
	"pawsim/internal/engine"
	"pawsim/internal/eval"
	"pawsim/internal/infer"
)

//go:embed static/*
var staticFS embed.FS

// Server 持有数据集并暴露 API。
type Server struct {
	ds *app.Dataset
}

func NewServer(ds *app.Dataset) *Server { return &Server{ds: ds} }

// Handler 组装路由。
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	sub, err := fs.Sub(staticFS, "static")
	if err != nil {
		panic(err)
	}
	fileServer := http.FileServer(http.FS(sub))
	mux.Handle("/static/", http.StripPrefix("/static/", fileServer))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		data, err := staticFS.ReadFile("static/index.html")
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(data)
	})
	mux.HandleFunc("/api/overview", s.handleOverview)
	mux.HandleFunc("/api/egresses", s.handleEgresses)
	mux.HandleFunc("/api/egress/", s.handleEgressDetail)
	mux.HandleFunc("/api/timeline", s.handleTimeline)
	mux.HandleFunc("/api/scenarios", s.handleScenarios)
	mux.HandleFunc("/api/diagnosis", s.handleDiagnosis)
	mux.HandleFunc("/api/verify", s.handleVerify)
	mux.HandleFunc("/api/scan", s.handleScan)
	return mux
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	b := s.ds.Baseline
	var paws, silent int64
	for _, bk := range b.Buckets {
		paws += bk.PawsDrop
		silent += bk.SilentDrops
	}
	writeJSON(w, map[string]any{
		"spec":          s.ds.Spec,
		"client_count":  len(s.ds.World.Clients),
		"egress_count":  len(s.ds.World.Egresses),
		"session_total": b.SessionTotal,
		"session_fail":  b.SessionFail,
		"failure_rate":  b.FailureRate,
		"paws_drops":    paws,
		"silent_drops":  silent,
		"affected":      len(b.EgressStats),
		"server_family": b.ServerFamily,
		"server_params": b.ServerParams,
		"buckets":       b.Buckets,
	})
}

func (s *Server) handleEgresses(w http.ResponseWriter, r *http.Request) {
	type row struct {
		ID string `json:"id"`
		*engine.EgressStat
	}
	out := make([]row, 0, len(s.ds.Baseline.EgressStats))
	for id, st := range s.ds.Baseline.EgressStats {
		out = append(out, row{ID: id, EgressStat: st})
	}
	writeJSON(w, out)
}

// handleEgressDetail 返回某出口下主机的时间戳时钟参数与该出口的 trace 时间线。
func (s *Server) handleEgressDetail(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Path[len("/api/egress/"):]
	type hostClock struct {
		ID         string `json:"id"`
		Type       string `json:"type"`
		TickNS     int64  `json:"tick_ns"`
		PPM        int    `json:"ppm"`
		TSDisabled bool   `json:"ts_disabled"`
		BootAtNS   int64  `json:"boot_at_ns"`
	}
	var hosts []hostClock
	for _, c := range s.ds.World.Clients {
		if c.EgressID == id {
			hosts = append(hosts, hostClock{
				ID: c.ID, Type: string(c.Type), TickNS: c.TickNS, PPM: c.PPM,
				TSDisabled: c.TSDisabled, BootAtNS: c.BootAtNS,
			})
		}
	}
	var traces []map[string]any
	for _, ln := range s.ds.Baseline.Trace {
		if ln.EgressID == id {
			traces = append(traces, map[string]any{
				"at": ln.At, "client": ln.ClientID, "tsval": ln.TSVal,
				"verdict": ln.Verdict, "reason": ln.Reason, "attempt": ln.Attempt,
				"flow": ln.FlowID,
			})
		}
	}
	writeJSON(w, map[string]any{"egress": id, "hosts": hosts, "trace": traces})
}

func (s *Server) handleTimeline(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, s.ds.Baseline.Buckets)
}

func (s *Server) handleScenarios(w http.ResponseWriter, r *http.Request) {
	if s.ds.Verify != nil {
		writeJSON(w, s.ds.Verify.Comparison)
		return
	}
	writeJSON(w, eval.Compare(s.ds.Scenarios))
}

func (s *Server) handleDiagnosis(w http.ResponseWriter, r *http.Request) {
	if s.ds.Verify != nil {
		writeJSON(w, s.ds.Verify.Diagnosis)
		return
	}
	obs := infer.BuildObservation(
		s.ds.Spec.ServerFamily, s.ds.Spec.ServerParams,
		s.ds.Baseline.Trace, s.ds.Baseline.CounterLog,
	)
	writeJSON(w, infer.Diagnose(obs))
}

func (s *Server) handleVerify(w http.ResponseWriter, r *http.Request) {
	if s.ds.Verify != nil {
		writeJSON(w, map[string]any{
			"reconcile": s.ds.Verify.Reconcile, "score": s.ds.Verify.Score,
			"naive": s.ds.Verify.Naive, "comparison": s.ds.Verify.Comparison,
		})
		return
	}
	rec := eval.Reconcile(s.ds.Baseline.Trace, s.ds.Spec.ServerFamily,
		s.ds.Spec.ServerParams, s.ds.World)
	obs := infer.BuildObservation(
		s.ds.Spec.ServerFamily, s.ds.Spec.ServerParams,
		s.ds.Baseline.Trace, s.ds.Baseline.CounterLog,
	)
	rep := infer.Diagnose(obs)
	naive := infer.EvaluateNaive(obs)
	score := eval.ScoreDetection(rep, s.ds.Baseline.EgressStats,
		s.ds.Baseline.PeerToEgress, naive)
	writeJSON(w, map[string]any{
		"reconcile": rec, "score": score, "naive": naive,
		"comparison": eval.Compare(s.ds.Scenarios),
	})
}

func (s *Server) handleScan(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, s.ds.ScanReports)
}
