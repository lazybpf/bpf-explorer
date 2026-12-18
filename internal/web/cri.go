package web

import (
	"cmp"
	"context"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	pb "github.com/lazybpf/bpf-explorer/gen/bpfinspectorv1"
)

// criView is the cri page: the node's pods and containers as its container
// runtime lists them, with the counts the summary line shows.
type criView struct {
	*pb.ListCRIPodsResponse
	Containers int
	Running    int
}

// cri lists the pods and containers the node's runtime reports over CRI, each
// pod with its containers beneath it. It sits under utils beside cni.
func (h *Handlers) cri(w http.ResponseWriter, r *http.Request) {
	node := r.PathValue("node")
	data := pageData{Node: node, Tab: "utils", Util: "cri"}
	data.Nodes, _ = h.nodes()

	conn, err := h.dial(node)
	if err != nil {
		data.Err = err.Error()
		h.render(w, "cri", data)
		return
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	res, err := pb.NewBpfInspectorClient(conn).ListCRIPods(ctx, &pb.ListCRIPodsRequest{})
	if err != nil {
		data.Err = err.Error()
		h.render(w, "cri", data)
		return
	}
	data.CRI = newCRIView(res)
	h.render(w, "cri", data)
}

func newCRIView(res *pb.ListCRIPodsResponse) *criView {
	v := &criView{ListCRIPodsResponse: res}
	for _, p := range res.GetPods() {
		for _, c := range p.GetContainers() {
			v.Containers++
			if c.GetState() == "Running" {
				v.Running++
			}
		}
	}
	return v
}

// podNetOpens reports whether a pod's row opens onto its network: there are
// interfaces to list, a reason there are none, IPs from the runtime, or a CNI
// result. A pod on the node's network says so on its row instead.
func podNetOpens(p *pb.CRIPod) bool {
	if p.GetCniResult() != nil || len(p.GetRuntimeIps()) > 0 {
		return true
	}
	n := p.GetNetwork()
	return n != nil && !n.GetHostNetwork() && (len(n.GetDevices()) > 0 || n.GetError() != "")
}

// podIPs is a pod's IPs as kubectl get pods -o wide shows them: bare
// addresses, IPv4 first, read off the interfaces in its namespace. Loopback and
// IPv6 link-local addresses are left out, as every namespace has them. Unlike
// kubectl, every interface counts, so a pod a meta plugin gave a second
// network shows both.
func podIPs(n *pb.PodNetwork) []string {
	var ips []netip.Addr
	for _, d := range n.GetDevices() {
		if d.GetLinkType() == "loopback" {
			continue
		}
		for _, a := range d.GetAddrs() {
			p, err := netip.ParsePrefix(a)
			if err != nil || p.Addr().IsLinkLocalUnicast() {
				continue
			}
			ips = append(ips, p.Addr())
		}
	}
	slices.SortStableFunc(ips, func(a, b netip.Addr) int { return cmp.Compare(a.BitLen(), b.BitLen()) })
	out := make([]string, len(ips))
	for i, ip := range ips {
		out[i] = ip.String()
	}
	return out
}

// cniGateways is the Gateway cell of an interface in a CNI result: each IP's
// gateway, in the IPs' order and "-" for one without, so a gateway stays
// beside its IP. None at all when no IP has one, so loopback's two addresses
// show one dash rather than two.
func cniGateways(ips []*pb.CNIIPConfig) []string {
	if !slices.ContainsFunc(ips, func(ip *pb.CNIIPConfig) bool { return ip.GetGateway() != "" }) {
		return nil
	}
	out := make([]string, len(ips))
	for i, ip := range ips {
		out[i] = cmp.Or(ip.GetGateway(), "-")
	}
	return out
}

// shortImage is an image name without its registry and digest: the repository
// path and tag, e.g. "eks/kube-proxy:v1.30.0" for
// "602401143452.dkr.ecr.eu-central-1.amazonaws.com/eks/kube-proxy:v1.30.0".
// The first path component is the registry when it holds a dot or a port, or
// is localhost, the way image references are parsed.
func shortImage(image string) string {
	if i := strings.IndexByte(image, '@'); i >= 0 {
		image = image[:i]
	}
	if host, rest, ok := strings.Cut(image, "/"); ok &&
		(strings.ContainsAny(host, ".:") || host == "localhost") {
		image = rest
	}
	return image
}

// shortID cuts a pod, container or image ID to the 13 characters crictl
// prints. An image ID loses its "sha256:" first, as crictl's does.
func shortID(id string) string {
	id = strings.TrimPrefix(id, "sha256:")
	if len(id) > 13 {
		return id[:13]
	}
	return id
}
