package core_test

import (
	"context"
	"errors"
	. "github.com/fudgedr-project/fudgedr/internal/flow/flowtest"
	"github.com/fudgedr-project/fudgedr/internal/uncloudx"
	"github.com/psviderski/uncloud/api/pb"
	"google.golang.org/grpc"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type emptyFlowDockerServer struct {
	pb.UnimplementedDockerServer
}

func (emptyFlowDockerServer) ListServiceContainers(context.Context, *pb.ListServiceContainersRequest) (*pb.ListServiceContainersResponse, error) {
	return &pb.ListServiceContainersResponse{}, nil
}

func TestQuiesceStartRequiredUsesRealUncloudClient(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "flow-uc-")
	if err != nil {
		t.Fatal(err)
	}
	socketPath := filepath.Join(dir, "uncloud.sock")
	listener, err := net.Listen("unix", socketPath)
	if err != nil {
		_ = os.RemoveAll(dir)
		t.Fatal(err)
	}
	grpcServer := grpc.NewServer()
	pb.RegisterDockerServer(grpcServer, emptyFlowDockerServer{})
	go func() { _ = grpcServer.Serve(listener) }()
	t.Cleanup(func() {
		grpcServer.Stop()
		_ = os.RemoveAll(dir)
	})
	t.Setenv("FUDGE_UNCLOUD_SOCKET", socketPath)
	uncloudClient, err := uncloudx.New(context.Background())
	if err != nil {
		t.Fatalf("connect uncloud: %v", err)
	}
	t.Cleanup(func() { _ = uncloudClient.Close() })
	rt := &Runtime{UC: uncloudClient}
	err = rt.QuiesceStartRequiredServices(context.Background(), []string{"missing"}, time.Second)
	if !errors.Is(err, uncloudx.ErrNotFound) {
		t.Fatalf("quiesceStartRequired real uncloud err = %v, want ErrNotFound", err)
	}
}
