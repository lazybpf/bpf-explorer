package web

import (
	"context"
	"net/http"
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
// interfaces to list, or a reason there are none. A pod on the node's network
// says so on its row instead.
func podNetOpens(n *pb.PodNetwork) bool {
	return n != nil && !n.GetHostNetwork() && (len(n.GetDevices()) > 0 || n.GetError() != "")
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
