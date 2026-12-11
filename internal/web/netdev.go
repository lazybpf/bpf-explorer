package web

import (
	"context"
	"net/http"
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
	}
	h.render(w, "net", data)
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
