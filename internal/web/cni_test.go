package web

import (
	"strings"
	"testing"

	pb "github.com/lazybpf/bpf-explorer/gen/bpfinspectorv1"
)

var cniConfigs = &pb.ListCNIConfigsResponse{
	Dir: "/etc/cni/net.d",
	Configs: []*pb.CNIConfig{
		{File: "05-cilium.conf", Network: "cilium", Plugins: []string{"cilium-cni"}},
		{File: "10-flannel.conflist", Network: "cbr0", Plugins: []string{"flannel", "portmap"},
			PodCidrs: []string{"10.244.1.0/24"}, PodCidrSource: "/run/flannel/subnet.env",
			Content: "{\n  \"name\": \"cbr0\"\n}", ContentTruncated: true},
	},
}

// TestCNIPageFlagsMismatch checks that a plugin whose range differs from the
// node spec is called out, and that a plugin the agent cannot ask reads unknown.
func TestCNIPageFlagsMismatch(t *testing.T) {
	out := renderUtil(t, "cni", pageData{Node: "node-a", Tab: "utils", Util: "cni",
		CNI: newCNIView(cniConfigs, []string{"10.244.0.0/24"}, "")})
	for _, want := range []string{
		`<p class="warn">10-flannel.conflist uses 10.244.1.0/24, but the node spec says 10.244.0.0/24.</p>`,
		`<span class="name" title="/etc/cni/net.d/10-flannel.conflist">10-flannel.conflist</span> <span class="muted">cbr0</span>`,
		"flannel, portmap",
		`<span title="From /run/flannel/subnet.env">10.244.1.0/24</span>`,
		`<td><span class="muted">unknown</span></td>`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("expected the page to contain %q\n%s", want, out)
		}
	}
	if strings.Count(out, `<details class="cfg">`) != 1 {
		t.Error("expected only the config with content to open")
	}
	if !strings.Contains(out, `<tr class="cfg-content"><td colspan="3"><pre>{
  &#34;name&#34;: &#34;cbr0&#34;
}</pre><p class="muted">Cut at 64 KiB.</p></td></tr>`) {
		t.Errorf("expected the flannel config's content in the row under it\n%s", out)
	}
	if !strings.Contains(out, `class="active" href="/nodes/node-a/utils/cni"`) {
		t.Error("expected the utils menu to link the cni page and mark it as the one open")
	}
}

// TestCNIPageNodeSpecUnknown checks that without the API the node spec reads
// unknown and nothing is flagged, since there is nothing to compare with.
func TestCNIPageNodeSpecUnknown(t *testing.T) {
	out := renderUtil(t, "cni", pageData{Node: "node-a", Tab: "utils", Util: "cni",
		CNI: newCNIView(cniConfigs, nil, "Known only when the UI runs in the cluster.")})
	if !strings.Contains(out, `<span class="muted" title="Known only when the UI runs in the cluster.">unknown</span>`) {
		t.Errorf("expected the node spec to read unknown\n%s", out)
	}
	if strings.Contains(out, "but the node spec says") {
		t.Error("expected no mismatch without a node spec to compare with")
	}
}

func TestSameNetworks(t *testing.T) {
	for _, tc := range []struct {
		a, b []string
		want bool
	}{
		{[]string{"10.244.0.0/24"}, []string{"10.244.0.1/24"}, true},
		{[]string{"10.244.0.0/24", "fd00::/64"}, []string{"fd00::/64", "10.244.0.0/24"}, true},
		{[]string{"10.244.0.0/24"}, []string{"10.244.1.0/24"}, false},
		{[]string{"10.244.0.0/24", "fd00::/64"}, []string{"10.244.0.0/24"}, false},
	} {
		if got := sameNetworks(tc.a, tc.b); got != tc.want {
			t.Errorf("sameNetworks(%v, %v) = %v, want %v", tc.a, tc.b, got, tc.want)
		}
	}
}
