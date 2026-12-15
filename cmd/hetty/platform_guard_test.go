package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/dstotijn/hetty/pkg/exttool"
	"github.com/dstotijn/hetty/pkg/monitor"
	"github.com/dstotijn/hetty/pkg/workflow"
)

// Workflows and monitors are checked against the external-tool allow-list
// when they are saved, not only when they run.
func TestSavingWorkflowsAndMonitorsChecksToolArguments(t *testing.T) {
	api := &restAPI{
		exttools:  exttool.NewRunner(exttool.DefaultCatalog(), 0),
		workflows: workflow.NewStore(),
		monitor:   monitor.NewStore(),
	}
	srv := httptest.NewServer(api.Handler())
	defer srv.Close()

	cases := []struct {
		name, path string
		body       interface{}
		want       int
	}{
		{"workflow with refused flag", "/api/workflows",
			workflow.Workflow{Name: "w", Steps: []workflow.Step{{Type: "tool", Name: "nmap", Extra: "--script x"}}}, http.StatusBadRequest},
		{"workflow with unknown tool", "/api/workflows",
			workflow.Workflow{Name: "w", Steps: []workflow.Step{{Type: "tool", Name: "no-such-tool"}}}, http.StatusBadRequest},
		{"workflow with allowed flag", "/api/workflows",
			workflow.Workflow{Name: "w", Steps: []workflow.Step{{Type: "tool", Name: "nmap", Extra: "-Pn"}}}, http.StatusOK},
		{"monitor with refused flag", "/api/monitor/schedules",
			monitor.Schedule{Target: "example.com", Kind: "tool:nmap", Extra: "-oN /tmp/x"}, http.StatusBadRequest},
		{"monitor with flag-like target", "/api/monitor/schedules",
			monitor.Schedule{Target: "-iL/tmp/x", Kind: "tool:nmap"}, http.StatusBadRequest},
		{"workflow monitor with flag-like target", "/api/monitor/schedules",
			monitor.Schedule{Target: "--script=x", Kind: "workflow:w"}, http.StatusBadRequest},
		{"monitor with allowed flag", "/api/monitor/schedules",
			monitor.Schedule{Target: "example.com", Kind: "tool:nmap", Extra: "-Pn"}, http.StatusOK},
	}
	for _, c := range cases {
		if code, out := doReq(t, srv.URL, http.MethodPut, c.path, c.body); code != c.want {
			t.Errorf("%s: status %d (%v), want %d", c.name, code, out, c.want)
		}
	}
}

// A workflow monitor whose step is refused must fail the run rather than
// report a smaller result, which the monitor would record as a change.
func TestWorkflowMonitorFailsOnRefusedStep(t *testing.T) {
	store := workflow.NewStore()
	if err := store.Set(workflow.Workflow{Name: "legacy", Steps: []workflow.Step{
		{Type: "tool", Name: "nmap", Extra: "--script x"}, // saved before the allow-list existed
	}}); err != nil {
		t.Fatal(err)
	}
	p := &platform{exttools: exttool.NewRunner(exttool.DefaultCatalog(), 0), workflows: store}
	_, err := p.probe(monitor.Schedule{Target: "example.com", Kind: "workflow:legacy"})
	if !errors.Is(err, exttool.ErrRefused) {
		t.Fatalf("probe err = %v, want a refusal", err)
	}
}
