package web

import (
	"strings"
	"testing"

	pb "github.com/lazybpf/bpf-explorer/gen/bpfinspectorv1"
)

// TestCRIPageNestsContainers checks that each pod lists its containers beneath
// it with their state, and that the summary counts the running ones.
func TestCRIPageNestsContainers(t *testing.T) {
	res := &pb.ListCRIPodsResponse{
		Endpoint: "unix:///run/containerd/containerd.sock", RuntimeName: "containerd", RuntimeVersion: "v2.1.4",
		Pods: []*pb.CRIPod{{
			Id: "5f2c1e9a0b7d4c3e8f", Name: "web-1", Namespace: "default", State: "Ready",
			Containers: []*pb.CRIContainer{
				{Id: "aa11bb22cc33dd44", Name: "web", State: "Exited", ImageRef: "sha256:0123456789abcdef"},
				{Id: "ee55ff66aa77bb88", Name: "web", Attempt: 1, State: "Running",
					Image: "nginx:1.27", ImageRef: "sha256:0123456789abcdef"},
			},
		}},
	}
	out := renderUtil(t, "cri", pageData{Node: "node-a", Tab: "utils", Util: "cri", CRI: newCRIView(res)})
	for _, want := range []string{
		"containerd v2.1.4 at unix:///run/containerd/containerd.sock",
		"1 pod,\n  2 containers, 1 running",
		`<span class="name">web-1</span>`,
		`<code title="5f2c1e9a0b7d4c3e8f">5f2c1e9a0b7d4</code>`,
		`<span class="muted">(default)</span>`,
		`<span class="muted">Exited</span>`,
		`<td>Running</td>`,
		`<code title="sha256:0123456789abcdef">0123456789abc</code>`,
		`<span class="hinted" title="sha256:0123456789abcdef">nginx:1.27</span>`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("expected the page to contain %q\n%s", want, out)
		}
	}
	if !strings.Contains(out, `class="active" href="/nodes/node-a/utils/cri"`) {
		t.Error("expected the utils menu to link the cri page and mark it as the one open")
	}
}

// TestCRIPageNoRuntime checks that a node without a runtime socket shows why,
// and no table.
func TestCRIPageNoRuntime(t *testing.T) {
	res := &pb.ListCRIPodsResponse{Error: "No container runtime socket found at /run/containerd/containerd.sock."}
	out := renderUtil(t, "cri", pageData{Node: "node-a", Tab: "utils", Util: "cri", CRI: newCRIView(res)})
	if !strings.Contains(out, `<p class="err">No container runtime socket found`) {
		t.Errorf("expected the error on the page\n%s", out)
	}
	if strings.Contains(out, "<table>") {
		t.Error("expected no table without a runtime")
	}
}
