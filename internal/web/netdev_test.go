package web

import (
	"strings"
	"testing"

	pb "github.com/lazybpf/bpf-explorer/gen/bpfinspectorv1"
)

// TestNetPage checks a row reads as ip link prints it, that an XDP program
// links to the program, and that a peer in this namespace links to its row
// while one in a pod's namespace is only named.
func TestNetPage(t *testing.T) {
	out := renderUtil(t, "net", pageData{Node: "node-a", Tab: "utils", Util: "net", NetDevices: &pb.ListNetDevicesResponse{
		Note: "The agent cannot see pid 1's network namespace, so these may be its own interfaces rather than the node's.",
		Devices: []*pb.NetDevice{
			{Ifindex: 2, Name: "eth0", Flags: []string{"BROADCAST", "MULTICAST", "UP", "LOWER_UP"}, Mtu: 1500,
				Qdisc: "mq", Operstate: "UP", LinkType: "ether", Address: "00:1c:42:7e:cf:6a",
				Xdp: []*pb.XdpAttachment{{Mode: "xdpgeneric", ProgId: 42}}},
			{Ifindex: 6, Name: "veth4b42", Link: "if2", Master: "cni0", Kind: "veth", LinkType: "ether"},
			{Ifindex: 7, Name: "vethpeer", Link: "veth4b42", LinkIndex: 6, Kind: "veth", LinkType: "ether"},
		},
	}})
	for _, want := range []string{
		"may be its own interfaces",
		"3 interfaces,\n  1 with XDP",
		`<tr id="dev-2">`,
		"BROADCAST,MULTICAST,UP,LOWER_UP",
		`<span class="muted">ether</span> 00:1c:42:7e:cf:6a`,
		`<a href="/nodes/node-a/programs/42" target="_blank" rel="noopener" title="Open the program (new tab)">42</a> <span class="muted">xdpgeneric</span>`,
		`<span class="name">veth4b42</span><span class="muted">@if2</span>`,
		`<span class="muted">@<a href="#dev-6" title="Go to this interface">veth4b42</a></span>`,
		"cni0",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("expected the page to contain %q\n%s", want, out)
		}
	}
	if !strings.Contains(out, `class="active" href="/nodes/node-a/utils/net"`) {
		t.Error("expected the utils menu to link the net page and mark it as the one open")
	}
	if !strings.Contains(out, "<title>net - node-a - bpf-explorer</title>") {
		t.Errorf("expected the tab title to name the page\n%s", out)
	}
}
