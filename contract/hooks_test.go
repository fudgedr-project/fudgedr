package contract

import "testing"

func addExitedWebHook(h *testHarness) {
	h.prodUC.state.mu.Lock()
	defer h.prodUC.state.mu.Unlock()
	h.prodUC.state.containers["web-hook"] = &fakeContainer{
		MachineID: "m-a", MachineName: "host-a",
		ServiceID: "svc-web", ServiceName: "web",
		ID: "web-hook", Name: "web-hook", Image: "nextcloud:30-apache",
		Running: false, IsHook: true,
	}
}

func webHookRunning(h *testHarness) bool {
	h.prodUC.state.mu.Lock()
	defer h.prodUC.state.mu.Unlock()
	return h.prodUC.state.containers["web-hook"].Running
}

// Spec: DRV-007, SAF-005, SAF-006
func TestHookContainerIgnoredByBackupRestoreQuiesce(t *testing.T) {
	t.Parallel()
	h := newTestHarness(t)
	addExitedWebHook(h)
	record := h.mustBackup()
	if webHookRunning(h) {
		t.Fatal("backup quiesce started the exited hook container")
	}
	if !h.prodUC.containerRunning("web") {
		t.Fatal("main web container not restarted after backup")
	}
	writeLiveCanaries(t, h)
	assertRestoreSucceeds(t, h, record.RunID)
	if webHookRunning(h) {
		t.Fatal("restore quiesce started the exited hook container")
	}
	if !h.prodUC.containerRunning("web") {
		t.Fatal("main web container not restarted after restore")
	}
}
