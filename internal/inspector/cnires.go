package inspector

import (
	"cmp"
	"context"
	"encoding/json"
	"slices"

	cri "k8s.io/cri-api/pkg/apis/runtime/v1"
)

// CNIResult is what the CNI plugins reported when the runtime set a pod's
// sandbox up, as containerd keeps it: every interface a plugin said it made,
// in the pod or on the node, and the routes and DNS it handed back.
type CNIResult struct {
	Interfaces  []CNIInterface // the pod's first, then the node's, each by name
	Routes      []CNIRoute
	Nameservers []string
	Search      []string
	Domain      string
	Err         string
}

// CNIInterface is one interface a plugin reported.
type CNIInterface struct {
	Name    string
	Mac     string
	Sandbox string // the netns path it was made in; empty on the node
	IPs     []CNIIPConfig
}

// CNIIPConfig is an address a plugin assigned, and its gateway.
type CNIIPConfig struct {
	IP      string
	Gateway string
}

// CNIRoute is a route a plugin put in the pod.
type CNIRoute struct {
	Dst string
	GW  string
}

// sandboxInfo is the part of containerd's verbose PodSandboxStatus the page
// reads: the "info" entry is a JSON object whose cniResult is go-cni's Result,
// marshalled with its Go field names. Its routes and DNS are CNI's own types,
// which carry json tags.
type sandboxInfo struct {
	CNIResult *struct {
		Interfaces map[string]*struct {
			IPConfigs []struct {
				IP      string
				Gateway string
			}
			Mac     string
			Sandbox string
		}
		DNS []struct {
			Nameservers []string `json:"nameservers"`
			Domain      string   `json:"domain"`
			Search      []string `json:"search"`
		}
		Routes []struct {
			Dst string `json:"dst"`
			GW  string `json:"gw"`
		}
	} `json:"cniResult"`
}

// addSandboxStatuses asks the runtime for each Ready pod's verbose status and
// keeps its IPs and CNI result. A pod that is not Ready is skipped: its
// namespace is gone, and so are the interfaces the result names.
func addSandboxStatuses(ctx context.Context, rt cri.RuntimeServiceClient, pods []CRIPod) {
	for i := range pods {
		p := &pods[i]
		if p.State != "Ready" {
			continue
		}
		st, err := rt.PodSandboxStatus(ctx, &cri.PodSandboxStatusRequest{PodSandboxId: p.ID, Verbose: true})
		if err != nil {
			p.CNIResult = &CNIResult{Err: err.Error()}
			continue
		}
		if ip := st.GetStatus().GetNetwork().GetIp(); ip != "" {
			p.RuntimeIPs = append(p.RuntimeIPs, ip)
		}
		for _, ip := range st.GetStatus().GetNetwork().GetAdditionalIps() {
			p.RuntimeIPs = append(p.RuntimeIPs, ip.GetIp())
		}
		p.CNIResult = parseCNIResult(st.GetInfo()["info"])
	}
}

// parseCNIResult reads the cniResult out of containerd's verbose info. Nil
// when there is none: another runtime, or a pod on the node's network.
func parseCNIResult(info string) *CNIResult {
	if info == "" {
		return nil
	}
	var si sandboxInfo
	if err := json.Unmarshal([]byte(info), &si); err != nil {
		return &CNIResult{Err: "The runtime's sandbox info could not be read: " + err.Error()}
	}
	r := si.CNIResult
	if r == nil {
		return nil
	}
	out := &CNIResult{}
	for name, c := range r.Interfaces {
		if c == nil {
			continue
		}
		iface := CNIInterface{Name: name, Mac: c.Mac, Sandbox: c.Sandbox}
		for _, ip := range c.IPConfigs {
			iface.IPs = append(iface.IPs, CNIIPConfig{IP: ip.IP, Gateway: ip.Gateway})
		}
		out.Interfaces = append(out.Interfaces, iface)
	}
	onNode := func(i CNIInterface) int {
		if i.Sandbox == "" {
			return 1
		}
		return 0
	}
	slices.SortFunc(out.Interfaces, func(a, b CNIInterface) int {
		return cmp.Or(cmp.Compare(onNode(a), onNode(b)), cmp.Compare(a.Name, b.Name))
	})
	for _, rt := range r.Routes {
		out.Routes = append(out.Routes, CNIRoute{Dst: rt.Dst, GW: rt.GW})
	}
	for _, d := range r.DNS {
		out.Nameservers = append(out.Nameservers, d.Nameservers...)
		out.Search = append(out.Search, d.Search...)
		if out.Domain == "" {
			out.Domain = d.Domain
		}
	}
	return out
}
