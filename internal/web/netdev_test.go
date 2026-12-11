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
			{Ifindex: 6, Name: "veth4b42", Link: "if2", Master: "cni0", Kind: "veth", LinkType: "ether",
				Addrs: []string{"fe80::3469:b5ff:fe60:c77d/64"},
				Peer:  &pb.NetPeer{Name: "eth0", Pod: "nginx", PodNamespace: "default", Pid: 3981, Comm: "pause"}},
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
		`<span class="muted">@<a href="#dev-6" title="Go to this interface">veth4b42</a></span>`,
		"cni0",
		`<span class="name">veth4b42</span><span class="muted" title="eth0 in pod default/nginx">@if2</span>`,
		"<td>fe80::3469:b5ff:fe60:c77d/64</td>",
		`<input type="checkbox" role="switch" name="view" value="diagram">`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("expected the page to contain %q\n%s", want, out)
		}
	}
	if strings.Contains(out, `<pre class="mermaid">`) {
		t.Error("expected the table view to have no diagram")
	}
	if !strings.Contains(out, `class="active" href="/nodes/node-a/utils/net"`) {
		t.Error("expected the utils menu to link the net page and mark it as the one open")
	}
	if !strings.Contains(out, "<title>net - node-a - bpf-explorer</title>") {
		t.Errorf("expected the tab title to name the page\n%s", out)
	}
}

// flannelNode is a flannel node as the agent reports it: the uplink, a down
// docker bridge, the vxlan over the uplink, the cni bridge with two pods on
// it - one followed into its namespace, one not - and a veth pair kept on the
// node.
func flannelNode() []*pb.NetDevice {
	return []*pb.NetDevice{
		{Ifindex: 1, Name: "lo", LinkType: "loopback", Operstate: "UNKNOWN", Addrs: []string{"127.0.0.1/8"}},
		{Ifindex: 2, Name: "enp0s5", Operstate: "UP", Addrs: []string{"10.211.55.4/24", "fe80::21c:42ff:fe7e:cf6a/64"}},
		{Ifindex: 3, Name: "docker0", Kind: "bridge", Operstate: "DOWN", Addrs: []string{"172.17.0.1/16"}},
		{Ifindex: 4, Name: "flannel.1", Kind: "vxlan", Operstate: "UNKNOWN", VxlanId: 1, VxlanDev: "enp0s5",
			Addrs: []string{"10.244.0.0/32"}},
		{Ifindex: 5, Name: "cni0", Kind: "bridge", Operstate: "UP", Addrs: []string{"10.244.0.1/24"}},
		{Ifindex: 6, Name: "veth4b423bc6", Kind: "veth", Link: "if2", Master: "cni0", Operstate: "UP",
			Peer: &pb.NetPeer{Name: "eth0", Addrs: []string{"10.244.0.135/24", "fe80::1/64"}, Pid: 3981, Comm: "pause",
				Pod: "nginx", PodNamespace: "default",
				NetnsInode: 4026532645, NetnsName: "cni-2ee0cb5e-7edd-6005-c081-5572db4994b2"}},
		{Ifindex: 7, Name: "veth956291cc", Kind: "veth", Link: "if2", Master: "cni0", Operstate: "UP"},
		{Ifindex: 8, Name: "cali1", Kind: "veth", Link: "if3", Operstate: "UP",
			Peer: &pb.NetPeer{Name: "eth0", Addrs: []string{"192.168.1.5/32"}, Pid: 77, Comm: "sleep", NetnsInode: 4026533093}},
		{Ifindex: 9, Name: "xdptest0", Kind: "veth", Link: "xdptest1", LinkIndex: 10, Operstate: "UP"},
		{Ifindex: 10, Name: "xdptest1", Kind: "veth", Link: "xdptest0", LinkIndex: 9, Operstate: "UP"},
	}
}

// TestNetMermaid checks the diagram shows the node's interfaces with their
// addresses, joins each pod to its bridge by its veth (or to the veth itself
// when it is no bridge's port), draws the vxlan over its uplink and after the
// bridge, and leaves out loopback and link-local addresses.
func TestNetMermaid(t *testing.T) {
	got := string(netMermaid(&pb.ListNetDevicesResponse{Devices: flannelNode()}, "node-a"))
	for _, want := range []string{
		`dev_2["enp0s5&lt;br/&gt;10.211.55.4/24"]`,
		`dev_3["docker0 bridge&lt;br/&gt;172.17.0.1/16&lt;br/&gt;DOWN"]`,
		`dev_4["flannel.1 vxlan 1&lt;br/&gt;10.244.0.0/32&lt;br/&gt;no routes"]`,
		`dev_5["cni0 bridge&lt;br/&gt;10.244.0.1/24"]`,
		`pod_6("default&lt;br/&gt;nginx&lt;br/&gt;eth0 10.244.0.135/24&lt;br/&gt;netns 4026532645&lt;br/&gt;cni-2ee0cb5e-7edd-6005-c081-5572db4994b2")`,
		`pod_6 ---|veth4b423bc6| dev_5`,
		`pod_7("if2&lt;br/&gt;not followed")`,
		`pod_7 ---|veth956291cc| dev_5`,
		`pod_8("sleep(77)&lt;br/&gt;eth0 192.168.1.5/32&lt;br/&gt;netns 4026533093")`,
		`pod_8 --- dev_8["cali1"]`,
		`click dev_8 href "/nodes/node-a/utils/net#dev-8" "Show in the table"`,
		`dev_5 ~~~ dev_4`,
		`dev_4 -.-|vxlan| dev_2`,
		`dev_9 ---|veth| dev_10`,
		`click dev_5 href "/nodes/node-a/utils/net#dev-5" "Show in the table"`,
		`click pod_6 href "/nodes/node-a/utils/pid?pid=3981" "Describe this process"`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("expected the diagram to contain %q\n%s", want, got)
		}
	}
	for _, unwanted := range []string{"dev_1[", "127.0.0.1", "fe80", "dev_6[", "dev_10 ---|veth| dev_9", "click pod_7", "subgraph"} {
		if strings.Contains(got, unwanted) {
			t.Errorf("expected the diagram not to contain %q\n%s", unwanted, got)
		}
	}
}

// TestNetPageDiagram checks the diagram view replaces the table, shows its
// switch on, and says when some pods could not be followed.
func TestNetPageDiagram(t *testing.T) {
	devs := flannelNode()
	out := renderUtil(t, "net", pageData{Node: "node-a", Tab: "utils", Util: "net",
		Mermaid: netMermaid(&pb.ListNetDevicesResponse{Devices: devs}, "node-a"),
		NetDevices: &pb.ListNetDevicesResponse{Devices: devs,
			PeersNote: "1 interface in another network namespace could not be followed there."}})
	for _, want := range []string{
		`<pre class="mermaid">`,
		"pod_6(",
		`<input type="checkbox" role="switch" name="view" value="diagram" checked>`,
		`<p class="warn">1 interface in another network namespace could not be followed there.</p>`,
		"mermaid.esm.min.mjs",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("expected the page to contain %q\n%s", want, out)
		}
	}
	if strings.Contains(out, "<table>") {
		t.Error("expected the diagram view to have no table")
	}
}

// TestNetMermaidRoutes checks that with another node in the cluster, each of
// its pod ranges hangs off the vxlan with the node it is tunnelled to, the
// bridge's line to the vxlan becomes a real one, and routes elsewhere - the
// default, the bridge's own range, IPv6 link-local - draw nothing.
func TestNetMermaidRoutes(t *testing.T) {
	routes := []*pb.Route{
		{Dst: "default", Gateway: "10.211.55.1", Dev: "enp0s5", DevIndex: 2},
		{Dst: "10.244.0.0/24", Dev: "cni0", DevIndex: 5},
		{Dst: "10.244.1.0/24", Gateway: "10.244.1.0", Dev: "flannel.1", DevIndex: 4, Onlink: true, Underlay: "10.211.55.5"},
		{Dst: "10.244.2.0/24", Gateway: "10.244.2.0", Dev: "flannel.1", DevIndex: 4, Onlink: true},
		{Dst: "fe80::/64", Dev: "flannel.1", DevIndex: 4},
	}
	got := string(netMermaid(&pb.ListNetDevicesResponse{Devices: flannelNode(), Routes: routes}, "node-a"))
	for _, want := range []string{
		`dev_4["flannel.1 vxlan 1&lt;br/&gt;10.244.0.0/32"]`,
		`dev_5 -.-|routed| dev_4`,
		`dev_4 ---|via 10.244.1.0| route_1(["10.244.1.0/24&lt;br/&gt;node 10.211.55.5"])`,
		`dev_4 ---|via 10.244.2.0| route_2(["10.244.2.0/24"])`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("expected the diagram to contain %q\n%s", want, got)
		}
	}
	for _, unwanted := range []string{"no routes", "~~~", "route_3", "10.211.55.1", "fe80"} {
		if strings.Contains(got, unwanted) {
			t.Errorf("expected the diagram not to contain %q\n%s", unwanted, got)
		}
	}
}

// TestNetMermaidHostNS checks every node interface names the namespace it is
// in, marked as the host's only when the agent read pid 1's, and that the
// node's end of an unbridged pod veth stays a bare name.
func TestNetMermaidHostNS(t *testing.T) {
	host := string(netMermaid(&pb.ListNetDevicesResponse{Devices: flannelNode(), NetnsInode: 4026531840, NetnsHost: true}, "node-a"))
	for _, want := range []string{
		`dev_5["cni0 bridge&lt;br/&gt;10.244.0.1/24&lt;br/&gt;netns 4026531840 (host)"]`,
		`dev_2["enp0s5&lt;br/&gt;10.211.55.4/24&lt;br/&gt;netns 4026531840 (host)"]`,
		`dev_8["cali1"]`,
	} {
		if !strings.Contains(host, want) {
			t.Errorf("expected the diagram to contain %q\n%s", want, host)
		}
	}
	own := string(netMermaid(&pb.ListNetDevicesResponse{Devices: flannelNode(), NetnsInode: 4026532999}, "node-a"))
	if !strings.Contains(own, `dev_5["cni0 bridge&lt;br/&gt;10.244.0.1/24&lt;br/&gt;netns 4026532999"]`) || strings.Contains(own, "(host)") {
		t.Errorf("expected the agent's own namespace without the host mark\n%s", own)
	}
}
