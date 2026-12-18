package inspector

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"google.golang.org/grpc"
	cri "k8s.io/cri-api/pkg/apis/runtime/v1"
)

// fakeRuntime answers the three calls the cri page makes.
type fakeRuntime struct {
	cri.UnimplementedRuntimeServiceServer
}

func (fakeRuntime) Version(context.Context, *cri.VersionRequest) (*cri.VersionResponse, error) {
	return &cri.VersionResponse{RuntimeName: "containerd", RuntimeVersion: "v2.1.4"}, nil
}

func (fakeRuntime) ListPodSandbox(context.Context, *cri.ListPodSandboxRequest) (*cri.ListPodSandboxResponse, error) {
	return &cri.ListPodSandboxResponse{Items: []*cri.PodSandbox{
		{Id: "old", CreatedAt: 1, State: cri.PodSandboxState_SANDBOX_NOTREADY,
			Metadata: &cri.PodSandboxMetadata{Name: "coredns-1", Namespace: "kube-system"}},
		{Id: "new", CreatedAt: 2, State: cri.PodSandboxState_SANDBOX_READY, RuntimeHandler: "runc",
			Metadata: &cri.PodSandboxMetadata{Name: "web-1", Namespace: "default", Attempt: 1}},
	}}, nil
}

func (fakeRuntime) ListContainers(context.Context, *cri.ListContainersRequest) (*cri.ListContainersResponse, error) {
	return &cri.ListContainersResponse{Containers: []*cri.Container{
		{Id: "c2", PodSandboxId: "new", State: cri.ContainerState_CONTAINER_RUNNING, ImageRef: "sha256:abc",
			Image:    &cri.ImageSpec{Image: "sha256:abc", UserSpecifiedImage: "nginx:1.27"},
			Metadata: &cri.ContainerMetadata{Name: "web", Attempt: 1}},
		{Id: "c1", PodSandboxId: "new", State: cri.ContainerState_CONTAINER_EXITED,
			Metadata: &cri.ContainerMetadata{Name: "web"}},
		{Id: "c3", PodSandboxId: "gone", State: cri.ContainerState_CONTAINER_CREATED,
			Metadata: &cri.ContainerMetadata{Name: "orphan"}},
	}}, nil
}

// PodSandboxStatus answers only the Ready pod, with containerd's verbose info.
func (fakeRuntime) PodSandboxStatus(_ context.Context, r *cri.PodSandboxStatusRequest) (*cri.PodSandboxStatusResponse, error) {
	if r.GetPodSandboxId() != "new" || !r.GetVerbose() {
		return nil, fmt.Errorf("unexpected status request %+v", r)
	}
	return &cri.PodSandboxStatusResponse{
		Status: &cri.PodSandboxStatus{Network: &cri.PodSandboxNetworkStatus{
			Ip: "10.244.0.5", AdditionalIps: []*cri.PodIP{{Ip: "fd00:10:244::5"}}}},
		Info: map[string]string{"info": `{"pid":42,"cniResult":{"Interfaces":{"eth0":{"IPConfigs":[{"IP":"10.244.0.5","Gateway":"10.244.0.1"}],"Mac":"aa:bb:cc:dd:ee:ff","Sandbox":"/var/run/netns/cni-1"}},"DNS":[{},{}],"Routes":null}}`}}, nil
}

// TestListCRIPods checks that the runtime is found by its socket under pid 1's
// root, and that its containers come back nested under their pods.
func TestListCRIPods(t *testing.T) {
	procRoot, err := os.MkdirTemp("", "cri")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(procRoot) })
	sock := filepath.Join(procRoot, "1", "root", "run", "containerd", "containerd.sock")
	if err := os.MkdirAll(filepath.Dir(sock), 0o755); err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer()
	cri.RegisterRuntimeServiceServer(srv, fakeRuntime{})
	go srv.Serve(l)
	t.Cleanup(srv.Stop)

	got := listCRIPods(context.Background(), procRoot, "/nonexistent")
	if got.Err != "" {
		t.Fatalf("unexpected error: %s", got.Err)
	}
	if got.Endpoint != "unix:///run/containerd/containerd.sock" || got.RuntimeName != "containerd" || got.RuntimeVersion != "v2.1.4" {
		t.Errorf("unexpected runtime: %q %q %q", got.Endpoint, got.RuntimeName, got.RuntimeVersion)
	}
	if len(got.Pods) != 3 {
		t.Fatalf("expected 3 pods, got %+v", got.Pods)
	}
	web := got.Pods[0]
	if web.ID != "new" || web.Name != "web-1" || web.State != "Ready" || web.Attempt != 1 || web.Runtime != "runc" {
		t.Errorf("expected the newest pod first, got %+v", web)
	}
	if len(web.Containers) != 2 || web.Containers[0].ID != "c1" || web.Containers[0].State != "Exited" ||
		web.Containers[1].State != "Running" || web.Containers[1].Image != "nginx:1.27" || web.Containers[1].ImageRef != "sha256:abc" {
		t.Errorf("expected web's two attempts in order, got %+v", web.Containers)
	}
	if r := web.CNIResult; r == nil || r.Err != "" || len(r.Interfaces) != 1 || r.Interfaces[0].IPs[0].IP != "10.244.0.5" {
		t.Errorf("expected web's CNI result, got %+v", r)
	}
	if !slices.Equal(web.RuntimeIPs, []string{"10.244.0.5", "fd00:10:244::5"}) {
		t.Errorf("expected web's runtime IPs, got %v", web.RuntimeIPs)
	}
	if got.Pods[1].State != "NotReady" || got.Pods[1].CNIResult != nil {
		t.Errorf("expected coredns NotReady and not asked for its status, got %+v", got.Pods[1])
	}
	if o := got.Pods[2]; o.ID != "gone" || o.Name != "" || len(o.Containers) != 1 || o.Containers[0].State != "Created" {
		t.Errorf("expected the orphaned container under a pod known by ID, got %+v", o)
	}
}

// TestListCRIPodsNoSocket checks that a node with no runtime socket says where
// it looked rather than failing.
func TestListCRIPodsNoSocket(t *testing.T) {
	procRoot := t.TempDir()
	if err := os.MkdirAll(filepath.Join(procRoot, "1", "root"), 0o755); err != nil {
		t.Fatal(err)
	}
	got := listCRIPods(context.Background(), procRoot, "/nonexistent")
	if got.Endpoint != "" || got.Err == "" {
		t.Errorf("expected no endpoint and an error, got %+v", got)
	}
}
