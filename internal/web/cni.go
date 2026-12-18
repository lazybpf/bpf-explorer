package web

import (
	"context"
	"net/http"
	"net/netip"
	"slices"
	"time"

	pb "github.com/lazybpf/bpf-explorer/gen/bpfinspectorv1"
	"github.com/lazybpf/bpf-explorer/internal/discovery"
)

// cniView is the cni page: the pod ranges the controller manager gave the node
// beside the ones its CNI configs allocate from.
type cniView struct {
	Dir  string
	Note string
	// NodeCIDRs is the node's spec.podCIDRs. NodeUnknown says why it is not
	// known, and is empty when it is: a node the controller manager gave no
	// range has neither.
	NodeCIDRs   []string
	NodeUnknown string
	Configs     []cniRow
}

// cniRow is one config file, and whether its range disagrees with the node's.
// Dir is the directory it was read from, for the file's full path.
type cniRow struct {
	*pb.CNIConfig
	Dir     string
	Differs bool
}

// cni shows the node's CNI configs and the pod range each one hands out,
// against the range in the node's spec. It sits under utils beside net.
func (h *Handlers) cni(w http.ResponseWriter, r *http.Request) {
	node := r.PathValue("node")
	data := pageData{Node: node, Tab: "utils", Util: "cni"}
	data.Nodes, _ = h.nodes()

	conn, err := h.dial(node)
	if err != nil {
		data.Err = err.Error()
		h.render(w, "cni", data)
		return
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	res, err := pb.NewBpfInspectorClient(conn).ListCNIConfigs(ctx, &pb.ListCNIConfigsRequest{})
	if err != nil {
		data.Err = err.Error()
		h.render(w, "cni", data)
		return
	}
	var nodeCIDRs []string
	var unknown string
	if lister, ok := h.disc.(discovery.PodCIDRLister); ok {
		if nodeCIDRs, err = lister.PodCIDRs(node); err != nil {
			unknown = err.Error()
		}
	} else {
		unknown = "Known only when the UI runs in the cluster."
	}
	data.CNI = newCNIView(res, nodeCIDRs, unknown)
	h.render(w, "cni", data)
}

func newCNIView(res *pb.ListCNIConfigsResponse, nodeCIDRs []string, unknown string) *cniView {
	v := &cniView{Dir: res.GetDir(), Note: res.GetNote(), NodeCIDRs: nodeCIDRs, NodeUnknown: unknown}
	for _, c := range res.GetConfigs() {
		row := cniRow{CNIConfig: c, Dir: v.Dir}
		if unknown == "" && len(nodeCIDRs) > 0 && len(c.GetPodCidrs()) > 0 {
			row.Differs = !sameNetworks(nodeCIDRs, c.GetPodCidrs())
		}
		v.Configs = append(v.Configs, row)
	}
	return v
}

// sameNetworks says two lists name the same networks, in any order and however
// each prefix is spelled. One that does not parse is compared as written.
func sameNetworks(a, b []string) bool {
	norm := func(in []string) []string {
		out := make([]string, 0, len(in))
		for _, s := range in {
			if p, err := netip.ParsePrefix(s); err == nil {
				s = p.Masked().String()
			}
			out = append(out, s)
		}
		slices.Sort(out)
		return out
	}
	return slices.Equal(norm(a), norm(b))
}
