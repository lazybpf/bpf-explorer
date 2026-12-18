package inspector

import (
	"cmp"
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	cri "k8s.io/cri-api/pkg/apis/runtime/v1"
)

// criSockets are the runtime sockets tried, in order, when looking for the
// node's CRI endpoint: crictl's defaults, then k3s's embedded containerd. They
// are spelled under /run, not /var/run: /var/run is an absolute symlink, and one
// met under /proc/1/root resolves against the agent's root, not the node's.
var criSockets = []string{
	"/run/containerd/containerd.sock",
	"/run/crio/crio.sock",
	"/run/cri-dockerd.sock",
	"/run/k3s/containerd/containerd.sock",
}

// CRIPods is what the node's container runtime reports over CRI: its pods,
// each with its containers, the way crictl pods and crictl ps -a list them.
type CRIPods struct {
	Endpoint       string // the socket asked, as the node names it
	RuntimeName    string
	RuntimeVersion string
	Pods           []CRIPod
	Note           string
	Err            string // why no runtime answered
	NetworkNote    string // why no pod's network could be read
}

// CRIPod is one pod sandbox and its containers.
type CRIPod struct {
	ID         string
	Name       string
	Namespace  string
	Attempt    uint32
	State      string // "Ready", "NotReady", as crictl pods prints it
	CreatedAt  int64  // unix nanoseconds
	Runtime    string // the runtime handler, e.g. "runc"; empty for the default
	Containers []CRIContainer
	Network    *PodNetwork // nil when no process of the pod is running
	CNIResult  *CNIResult  // nil when the runtime reported none
	// RuntimeIPs are the pod's IPs from PodSandboxStatus, as the kubelet
	// copies them into status.podIPs.
	RuntimeIPs []string
}

// CRIContainer is one container in a pod.
type CRIContainer struct {
	ID        string
	Name      string
	Attempt   uint32
	State     string // "Created", "Running", "Exited", "Unknown"
	Image     string // the image as the pod spec named it, when the runtime kept it
	ImageRef  string // the image's ID, e.g. "sha256:..."
	CreatedAt int64
}

// ListCRIPods asks the node's container runtime for its pods and containers.
// The socket is reached through pid 1's root, so the agent needs no mount for
// it beyond the host pid namespace it already has.
func (i *Inspector) ListCRIPods(ctx context.Context) CRIPods {
	return listCRIPods(ctx, "/proc", "/")
}

func listCRIPods(ctx context.Context, procRoot, root string) CRIPods {
	var out CRIPods
	nodeRoot := filepath.Join(procRoot, "1", "root")
	if _, err := os.Stat(nodeRoot + "/"); err != nil {
		nodeRoot = root
		out.Note = "The agent cannot read pid 1's root, so the runtime socket is looked for in its own."
	}
	var socket string
	for _, s := range criSockets {
		if fi, err := os.Stat(filepath.Join(nodeRoot, s)); err == nil && fi.Mode()&os.ModeSocket != 0 {
			socket = s
			break
		}
	}
	if socket == "" {
		out.Err = "No container runtime socket found at " + strings.Join(criSockets, ", ") + "."
		return out
	}
	out.Endpoint = "unix://" + socket

	// crictl allows replies up to 16 MiB; a node with a few hundred containers
	// is past grpc's 4 MiB default.
	conn, err := grpc.NewClient("unix://"+filepath.Join(nodeRoot, socket),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(16<<20)))
	if err != nil {
		out.Err = err.Error()
		return out
	}
	defer conn.Close()
	rt := cri.NewRuntimeServiceClient(conn)

	v, err := rt.Version(ctx, &cri.VersionRequest{})
	if err != nil {
		out.Err = err.Error()
		return out
	}
	out.RuntimeName, out.RuntimeVersion = v.GetRuntimeName(), v.GetRuntimeVersion()

	sandboxes, err := rt.ListPodSandbox(ctx, &cri.ListPodSandboxRequest{})
	if err != nil {
		out.Err = err.Error()
		return out
	}
	containers, err := rt.ListContainers(ctx, &cri.ListContainersRequest{})
	if err != nil {
		out.Err = err.Error()
		return out
	}
	out.Pods = groupCRIPods(sandboxes.GetItems(), containers.GetContainers())
	addSandboxStatuses(ctx, rt, out.Pods)
	out.NetworkNote = attachPodNetworks(procRoot, out.Pods)
	return out
}

// groupCRIPods nests each container under its pod. Pods come newest first, as
// crictl pods lists them; containers within a pod by name, then attempt, so a
// restarted container's attempts sit together. A container whose pod the
// runtime did not list still shows, under a pod known only by its ID.
func groupCRIPods(sandboxes []*cri.PodSandbox, containers []*cri.Container) []CRIPod {
	pods := make([]CRIPod, 0, len(sandboxes))
	index := map[string]int{}
	for _, s := range sandboxes {
		index[s.GetId()] = len(pods)
		pods = append(pods, CRIPod{
			ID:        s.GetId(),
			Name:      s.GetMetadata().GetName(),
			Namespace: s.GetMetadata().GetNamespace(),
			Attempt:   s.GetMetadata().GetAttempt(),
			State:     podState(s.GetState()),
			CreatedAt: s.GetCreatedAt(),
			Runtime:   s.GetRuntimeHandler(),
		})
	}
	for _, c := range containers {
		i, ok := index[c.GetPodSandboxId()]
		if !ok {
			i = len(pods)
			index[c.GetPodSandboxId()] = i
			pods = append(pods, CRIPod{ID: c.GetPodSandboxId()})
		}
		pods[i].Containers = append(pods[i].Containers, CRIContainer{
			ID:        c.GetId(),
			Name:      c.GetMetadata().GetName(),
			Attempt:   c.GetMetadata().GetAttempt(),
			State:     containerState(c.GetState()),
			Image:     c.GetImage().GetUserSpecifiedImage(),
			ImageRef:  c.GetImageRef(),
			CreatedAt: c.GetCreatedAt(),
		})
	}
	slices.SortStableFunc(pods, func(a, b CRIPod) int { return cmp.Compare(b.CreatedAt, a.CreatedAt) })
	for _, p := range pods {
		slices.SortFunc(p.Containers, func(a, b CRIContainer) int {
			return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.Attempt, b.Attempt))
		})
	}
	return pods
}

// podState and containerState spell a state the way crictl prints it.
func podState(s cri.PodSandboxState) string {
	switch s {
	case cri.PodSandboxState_SANDBOX_READY:
		return "Ready"
	case cri.PodSandboxState_SANDBOX_NOTREADY:
		return "NotReady"
	}
	return s.String()
}

func containerState(s cri.ContainerState) string {
	switch s {
	case cri.ContainerState_CONTAINER_CREATED:
		return "Created"
	case cri.ContainerState_CONTAINER_RUNNING:
		return "Running"
	case cri.ContainerState_CONTAINER_EXITED:
		return "Exited"
	case cri.ContainerState_CONTAINER_UNKNOWN:
		return "Unknown"
	}
	return s.String()
}
