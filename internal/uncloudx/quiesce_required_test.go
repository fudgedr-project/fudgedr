package uncloudx

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func newQuiesceTestClient(t *testing.T, server *fakeDockerServer) *Client {
	t.Helper()
	socketPath := startFakeDockerServer(t, server)
	t.Setenv("FUDGE_UNCLOUD_SOCKET", socketPath)
	uncloudClient, err := New(context.Background())
	if err != nil {
		t.Fatalf("connect uncloud: %v", err)
	}
	t.Cleanup(func() { _ = uncloudClient.Close() })
	return uncloudClient
}

func TestQuiesceStartRequiredErrorsOnMissingService(t *testing.T) {
	uncloudClient := newQuiesceTestClient(t, &fakeDockerServer{})
	err := uncloudClient.QuiesceStartRequired(context.Background(), []string{"missing"}, 5*time.Second)
	if err == nil {
		t.Fatal("QuiesceStartRequired accepted missing service")
	}
	if !errors.Is(err, ErrNotFound) || !strings.Contains(err.Error(), "missing") {
		t.Fatalf("QuiesceStartRequired err = %v, want ErrNotFound for missing", err)
	}
}

func TestQuiesceStartRemainsTolerantOfMissingService(t *testing.T) {
	uncloudClient := newQuiesceTestClient(t, &fakeDockerServer{})
	if err := uncloudClient.QuiesceStart(context.Background(), []string{"missing"}, 5*time.Second); err != nil {
		t.Fatalf("QuiesceStart missing service err = %v, want nil", err)
	}
}

func TestQuiesceStartRequiredStartsExistingService(t *testing.T) {
	server := &fakeDockerServer{
		containers: []*fakeDockerContainer{
			{serviceID: "svc-web", serviceName: "web", id: "web-main", name: "web-main", machineID: "m-a", machineName: "host-a", running: false},
		},
	}
	uncloudClient := newQuiesceTestClient(t, server)
	if err := uncloudClient.QuiesceStartRequired(context.Background(), []string{"web"}, 5*time.Second); err != nil {
		t.Fatalf("QuiesceStartRequired: %v", err)
	}
	server.mu.Lock()
	defer server.mu.Unlock()
	if len(server.startCalls) != 1 || server.startCalls[0] != "web-main" {
		t.Fatalf("start calls = %v, want web-main", server.startCalls)
	}
	if !server.containers[0].running {
		t.Fatal("existing service was not started")
	}
}
