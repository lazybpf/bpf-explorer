package inspector

import (
	"reflect"
	"testing"
)

// flannelInfo is containerd's verbose sandbox info for a pod set up by
// flannel's bridge chain, trimmed to the parts around cniResult: the bridge
// plugin reports cni0 and the host veth with no namespace, and eth0 in the
// pod's.
const flannelInfo = `{
  "pid": 3382,
  "processStatus": "running",
  "cniResult": {
    "Interfaces": {
      "cni0": {"IPConfigs": null, "Mac": "26:d1:2d:45:a2:1c", "Sandbox": "", "PciID": "", "SocketPath": ""},
      "eth0": {"IPConfigs": [{"IP": "10.244.0.160", "Gateway": "10.244.0.1"}], "Mac": "72:e1:92:65:8a:7e",
               "Sandbox": "/var/run/netns/cni-a655b834-bb29-f925-034b-c0e7328d5104", "PciID": "", "SocketPath": ""},
      "veth635fe8cc": {"IPConfigs": null, "Mac": "82:6b:81:ae:57:26", "Sandbox": "", "PciID": "", "SocketPath": ""}
    },
    "DNS": [{}, {"nameservers": ["10.96.0.10"], "search": ["svc.cluster.local"], "domain": "cluster.local"}],
    "Routes": [{"dst": "10.244.0.0/16", "gw": "10.244.0.1"}, {"dst": "0.0.0.0/0", "gw": "10.244.0.1"}]
  }
}`

// TestParseCNIResult checks that the pod's interfaces come before the node's,
// and that routes and DNS are read with CNI's own field names.
func TestParseCNIResult(t *testing.T) {
	got := parseCNIResult(flannelInfo)
	want := &CNIResult{
		Interfaces: []CNIInterface{
			{Name: "eth0", Mac: "72:e1:92:65:8a:7e", Sandbox: "/var/run/netns/cni-a655b834-bb29-f925-034b-c0e7328d5104",
				IPs: []CNIIPConfig{{IP: "10.244.0.160", Gateway: "10.244.0.1"}}},
			{Name: "cni0", Mac: "26:d1:2d:45:a2:1c"},
			{Name: "veth635fe8cc", Mac: "82:6b:81:ae:57:26"},
		},
		Routes:      []CNIRoute{{Dst: "10.244.0.0/16", GW: "10.244.0.1"}, {Dst: "0.0.0.0/0", GW: "10.244.0.1"}},
		Nameservers: []string{"10.96.0.10"},
		Search:      []string{"svc.cluster.local"},
		Domain:      "cluster.local",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v\nwant %+v", got, want)
	}
}

// TestParseCNIResultNone checks that a runtime without a cniResult - or a
// pod CNI never ran for - gives none, and that garbage says so.
func TestParseCNIResultNone(t *testing.T) {
	for _, info := range []string{"", `{"pid": 900, "cniResult": null}`, `{"runtimeSpec": {}}`} {
		if got := parseCNIResult(info); got != nil {
			t.Errorf("parseCNIResult(%q) = %+v, want nil", info, got)
		}
	}
	if got := parseCNIResult("not json"); got == nil || got.Err == "" {
		t.Errorf("expected an error for unreadable info, got %+v", got)
	}
}
