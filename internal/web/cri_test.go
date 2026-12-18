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

// TestCRIPageShowsPodNetwork checks that a pod's name opens onto its
// interfaces, each with its node end linked to the net page, and that a pod
// on the node's network says so instead of opening.
func TestCRIPageShowsPodNetwork(t *testing.T) {
	res := &pb.ListCRIPodsResponse{
		Endpoint: "unix:///run/containerd/containerd.sock",
		Pods: []*pb.CRIPod{
			{Id: "s1", Name: "web-1", Namespace: "default", State: "Ready",
				Network: &pb.PodNetwork{NetnsInode: 4026532301, NetnsName: "cni-1a2b", Pid: 4242,
					Devices: []*pb.NetDevice{
						{Ifindex: 1, Name: "lo", Operstate: "UNKNOWN", LinkType: "loopback", Addrs: []string{"127.0.0.1/8"}},
						{Ifindex: 2, Name: "eth0", Link: "if9", Kind: "veth", Operstate: "UP", Mtu: 1450,
							LinkType: "ether", Address: "aa:bb:cc:dd:ee:ff",
							Addrs: []string{"fd00:10:244::5/64", "fe80::a8bb:ccff:fedd:eeff/64", "10.244.0.5/24"},
							Peer:  &pb.NetPeer{Name: "veth1a2b", Ifindex: 9, Master: "cni0"}},
					}},
				CniResult: &pb.CNIResult{
					Interfaces: []*pb.CNIInterface{
						{Name: "eth0", Mac: "aa:bb:cc:dd:ee:ff", Sandbox: "/var/run/netns/cni-1a2b",
							Ips: []*pb.CNIIPConfig{{Ip: "10.244.0.5", Gateway: "10.244.0.1"}}},
						{Name: "cni0", Mac: "26:d1:2d:45:a2:1c"},
					},
					Routes:      []*pb.CNIRoute{{Dst: "10.244.0.0/16", Gw: "10.244.0.1"}},
					Nameservers: []string{"10.96.0.10"},
				}},
			{Id: "s2", Name: "kube-proxy-x", Namespace: "kube-system", State: "Ready",
				Network: &pb.PodNetwork{NetnsInode: 4026531840, Pid: 900, HostNetwork: true}},
		},
	}
	out := renderUtil(t, "cri", pageData{Node: "node-a", Tab: "utils", Util: "cri", CRI: newCRIView(res)})
	for _, want := range []string{
		`<details class="cfg"><summary title="Show the pod's network interfaces"><span class="name">web-1</span></summary></details>`,
		`netns 4026532301 cni-1a2b &middot; pid <a href="/nodes/node-a/utils/pid?pid=4242"`,
		`<span class="name">eth0</span><span class="muted">@if9</span>`,
		`<td>fd00:10:244::5/64 fe80::a8bb:ccff:fedd:eeff/64 10.244.0.5/24</td>`,
		`<td>10.244.0.5, fd00:10:244::5</td>`,
		`<a href="/nodes/node-a/utils/net#dev-9" title="Show it on the net page">veth1a2b</a> <span class="muted">on cni0</span>`,
		`<span class="name">kube-proxy-x</span> <span class="muted" title="Uses the node's network interfaces">host network</span>`,
		`<td>/var/run/netns/cni-1a2b</td>`,
		`<td><span class="muted">node</span></td>`,
		"<td>10.244.0.5</td>\n            <td>10.244.0.1</td>",
		`<span class="muted">routes</span> 10.244.0.0/16 via 10.244.0.1`,
		`<span class="muted">dns</span> 10.96.0.10`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("expected the page to contain %q\n%s", want, out)
		}
	}
	if n := strings.Count(out, `<tr class="cfg-content">`); n != 1 {
		t.Errorf("expected one pod to open onto its network, got %d", n)
	}
}
