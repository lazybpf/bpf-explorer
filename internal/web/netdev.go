package web

import (
	"context"
	"fmt"
	"html/template"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	pb "github.com/lazybpf/bpf-explorer/gen/bpfinspectorv1"
)

// netDevices shows the node's network interfaces - `ip -d link show`, one row
// a device - with the XDP programs on each linked to the program. It sits under
// utils beside the node page: it describes the node rather than listing what
// is loaded on it, though an XDP program is.
func (h *Handlers) netDevices(w http.ResponseWriter, r *http.Request) {
	node := r.PathValue("node")
	data := pageData{Node: node, Tab: "utils", Util: "net"}
	data.Nodes, _ = h.nodes()

	conn, err := h.dial(node)
	if err != nil {
		data.Err = err.Error()
		h.render(w, "net", data)
		return
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	res, err := pb.NewBpfInspectorClient(conn).ListNetDevices(ctx, &pb.ListNetDevicesRequest{})
	if err != nil {
		data.Err = err.Error()
	} else {
		data.NetDevices = res
		if r.URL.Query().Get("view") == "diagram" {
			data.Mermaid = netMermaid(res, node)
		}
	}
	h.render(w, "net", data)
}

// mermaidBR breaks a mermaid label's line. It is written escaped because the
// definition goes into the page as HTML: mermaid reads the <pre>'s markup and
// decodes it, so it gets "<br/>", while a raw tag would become an element and
// vanish from the definition.
const mermaidBR = "&lt;br/&gt;"

// podFacing reports whether a device is the node's end of a veth whose other
// end is in another network namespace: a pod's link to the node. The diagram
// draws the pod instead of the device.
func podFacing(d *pb.NetDevice) bool {
	return d.GetPeer() != nil || (d.GetKind() == "veth" && d.GetLinkIndex() == 0 && strings.HasPrefix(d.GetLink(), "if"))
}

// diagramAddrs is the addresses a diagram label shows, one a line: all but
// IPv6 link-local ones, which every interface has and which say nothing
// about where it sits.
func diagramAddrs(addrs []string) string {
	var out []string
	for _, a := range addrs {
		if p, err := netip.ParsePrefix(a); err == nil && p.Addr().IsLinkLocalUnicast() {
			continue
		}
		out = append(out, sanitizeLabel(a))
	}
	return strings.Join(out, mermaidBR)
}

// netLabel joins a label's lines, dropping empty ones.
func netLabel(lines ...string) string {
	var out []string
	for _, l := range lines {
		if l != "" {
			out = append(out, l)
		}
	}
	return strings.Join(out, mermaidBR)
}

// netMermaid draws the node's network: its own interfaces, and each pod joined
// by its veth to the bridge that veth is a port of (or to the node's end of
// the veth, under a CNI without a bridge). Bridge ports, same-namespace veth
// pairs, a vlan's or macvlan's lower device, and a vxlan's uplink are the
// edges between interfaces. Each route out a vxlan device is a box beyond it -
// another node's pod range, and the node it is tunnelled to - and makes the
// bridge's line to the vxlan a real one: packets from pods are routed there.
// Loopback is left out, as are the node ends of bridged pod veths, which are
// the edge labels instead. Every interface opens its row in the table, and a
// pod opens the process its network namespace was found by.
func netMermaid(res *pb.ListNetDevicesResponse, node string) template.HTML {
	devs, routes := res.GetDevices(), res.GetRoutes()
	// The namespace every node interface is in, a line on each box so it
	// reads against the pods' own.
	var hostNS string
	if ino := res.GetNetnsInode(); ino != 0 {
		hostNS = fmt.Sprintf("netns %d", ino)
		if res.GetNetnsHost() {
			hostNS += " (host)"
		}
	}
	byName := map[string]uint32{}
	drawn := map[uint32]bool{}
	for _, d := range devs {
		byName[d.GetName()] = d.GetIfindex()
		if d.GetLinkType() != "loopback" && !podFacing(d) {
			drawn[d.GetIfindex()] = true
		}
	}
	nodePath := "/nodes/" + url.PathEscape(node)

	// The routes out each vxlan device, but for the link-local one the kernel
	// adds to every interface with IPv6.
	overlay := map[uint32][]*pb.Route{}
	for _, r := range routes {
		if !drawn[r.GetDevIndex()] {
			continue
		}
		if p, err := netip.ParsePrefix(r.GetDst()); err == nil && p.Addr().IsLinkLocalUnicast() {
			continue
		}
		for _, d := range devs {
			if d.GetIfindex() == r.GetDevIndex() && d.GetKind() == "vxlan" {
				overlay[r.GetDevIndex()] = append(overlay[r.GetDevIndex()], r)
			}
		}
	}

	var b strings.Builder
	// mermaid wraps a label line at 200px, and a pod name breaks at its dashes
	// well before it fills a box: coredns-589f44dc88-8dw4h came out on two
	// lines. Wider here only, not in the shared config the loader diagrams use.
	b.WriteString("%%{init: {\"flowchart\": {\"wrappingWidth\": 400}}}%%\n")
	b.WriteString("graph LR\n")
	// No subgraphs: dagre ranks nodes into columns across the whole diagram,
	// and a box around the node's interfaces spans every column they fall in,
	// which pushes the pods out underneath it. Shape tells them apart instead:
	// pods are rounded, the node's interfaces square.
	var pods []*pb.NetDevice
	for _, d := range devs {
		if podFacing(d) {
			pods = append(pods, d)
		}
	}
	for _, d := range pods {
		var label string
		if p := d.GetPeer(); p != nil {
			who := fmt.Sprintf("%s(%d)", sanitizeLabel(p.GetComm()), p.GetPid())
			if p.GetPod() != "" {
				who = netLabel(sanitizeLabel(p.GetPodNamespace()), sanitizeLabel(p.GetPod()))
			}
			label = netLabel(who, strings.TrimSpace(sanitizeLabel(p.GetName())+" "+diagramAddrs(p.GetAddrs())),
				fmt.Sprintf("netns %d", p.GetNetnsInode()), sanitizeLabel(p.GetNetnsName()))
		} else {
			label = netLabel(sanitizeLabel(d.GetLink()), "not followed")
		}
		fmt.Fprintf(&b, "  pod_%d(\"%s\")\n", d.GetIfindex(), label)
	}

	for _, d := range devs {
		if !drawn[d.GetIfindex()] {
			continue
		}
		title := sanitizeLabel(d.GetName())
		switch {
		case d.GetKind() == "vxlan":
			title += fmt.Sprintf(" vxlan %d", d.GetVxlanId())
		case d.GetKind() != "":
			title += " " + sanitizeLabel(d.GetKind())
		}
		var state string
		if s := d.GetOperstate(); s != "UP" && s != "UNKNOWN" {
			state = sanitizeLabel(s)
		}
		if d.GetKind() == "vxlan" && len(overlay[d.GetIfindex()]) == 0 {
			state = netLabel(state, "no routes")
		}
		fmt.Fprintf(&b, "  dev_%d[\"%s\"]\n", d.GetIfindex(), netLabel(title, diagramAddrs(d.GetAddrs()), state, hostNS))
	}

	// A pod whose veth is no bridge's port - Calico, Cilium - is drawn as its
	// own pair: the pod, and the node's end of the veth.
	bridges := map[uint32]bool{}
	for _, d := range pods {
		if m, ok := byName[d.GetMaster()]; ok && drawn[m] {
			bridges[m] = true
			fmt.Fprintf(&b, "  pod_%d ---|%s| dev_%d\n", d.GetIfindex(), sanitizeLabel(d.GetName()), m)
		} else {
			fmt.Fprintf(&b, "  pod_%d --- dev_%d[\"%s\"]\n", d.GetIfindex(), d.GetIfindex(), sanitizeLabel(d.GetName()))
			fmt.Fprintf(&b, "  click dev_%d href \"%s/utils/net#dev-%d\" \"Show in the table\"\n", d.GetIfindex(), nodePath, d.GetIfindex())
		}
	}
	// Each bridge with pods on it to each vxlan device: a line when the vxlan
	// has routes, since pods' packets to those ranges are routed out it, and
	// an invisible link when it has none, which still lays the columns out as
	// pods, bridge, vxlan, uplink.
	n := 0
	for _, d := range devs {
		v := d.GetIfindex()
		if d.GetKind() != "vxlan" || !drawn[v] {
			continue
		}
		link := "~~~"
		if len(overlay[v]) > 0 {
			link = "-.-|routed|"
		}
		for _, br := range devs {
			if bridges[br.GetIfindex()] {
				fmt.Fprintf(&b, "  dev_%d %s dev_%d\n", br.GetIfindex(), link, v)
			}
		}
		for _, r := range overlay[v] {
			n++
			var remote string
			if u := r.GetUnderlay(); u != "" {
				remote = "node " + sanitizeLabel(u)
			}
			edge := "---"
			if g := r.GetGateway(); g != "" {
				edge = fmt.Sprintf("---|via %s|", sanitizeLabel(g))
			}
			fmt.Fprintf(&b, "  dev_%d %s route_%d([\"%s\"])\n", v, edge, n, netLabel(sanitizeLabel(r.GetDst()), remote))
		}
	}

	for _, d := range devs {
		if !drawn[d.GetIfindex()] {
			continue
		}
		if m, ok := byName[d.GetMaster()]; ok && drawn[m] {
			fmt.Fprintf(&b, "  dev_%d --- dev_%d\n", d.GetIfindex(), m)
		}
		if l := d.GetLinkIndex(); l != 0 && drawn[l] {
			if d.GetKind() != "veth" {
				fmt.Fprintf(&b, "  dev_%d -.-|%s| dev_%d\n", d.GetIfindex(), sanitizeLabel(d.GetKind()), l)
			} else if d.GetIfindex() < l { // a pair is listed from both ends
				fmt.Fprintf(&b, "  dev_%d ---|veth| dev_%d\n", d.GetIfindex(), l)
			}
		}
		if l, ok := byName[d.GetVxlanDev()]; ok && d.GetKind() == "vxlan" && drawn[l] {
			fmt.Fprintf(&b, "  dev_%d -.-|vxlan| dev_%d\n", d.GetIfindex(), l)
		}
	}

	for _, d := range devs {
		switch {
		case drawn[d.GetIfindex()]:
			fmt.Fprintf(&b, "  click dev_%d href \"%s/utils/net#dev-%d\" \"Show in the table\"\n", d.GetIfindex(), nodePath, d.GetIfindex())
		case d.GetPeer() != nil:
			fmt.Fprintf(&b, "  click pod_%d href \"%s/utils/pid?pid=%d\" \"Describe this process\"\n", d.GetIfindex(), nodePath, d.GetPeer().GetPid())
		}
	}
	return template.HTML(b.String())
}

// xdpCount is how many devices have an XDP program, for the page's summary.
func xdpCount(devs []*pb.NetDevice) int {
	n := 0
	for _, d := range devs {
		if len(d.GetXdp()) > 0 {
			n++
		}
	}
	return n
}
