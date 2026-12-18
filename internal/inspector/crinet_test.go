package inspector

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestPidsByContainerID checks that sandbox and container IDs are read off
// cgroup paths under both drivers, each kept with its lowest pid.
func TestPidsByContainerID(t *testing.T) {
	sandbox := strings.Repeat("a", 64)
	ctr := strings.Repeat("b", 64)
	procRoot := t.TempDir()
	for pid, cgroup := range map[string]string{
		"40":   "0::/kubepods.slice/kubepods-pod1.slice/cri-containerd-" + sandbox + ".scope\n",
		"7":    "0::/kubepods.slice/kubepods-pod1.slice/cri-containerd-" + sandbox + ".scope\n",
		"55":   "12:memory:/kubepods/burstable/pod1b4e/" + ctr + "\n",
		"1":    "0::/init.scope\n",
		"self": "0::/" + strings.Repeat("c", 64) + "\n", // not a pid
	} {
		if err := os.MkdirAll(filepath.Join(procRoot, pid), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(procRoot, pid, "cgroup"), []byte(cgroup), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got := pidsByContainerID(procRoot)
	if len(got) != 2 || got[sandbox] != 7 || got[ctr] != 55 {
		t.Errorf("got %v, want %s->7 and %s->55", got, sandbox, ctr)
	}
}

// TestPodPID checks that the sandbox's process is preferred, and that a pod
// without one is entered through its lowest-numbered container.
func TestPodPID(t *testing.T) {
	pod := CRIPod{ID: "s", Containers: []CRIContainer{{ID: "c1"}, {ID: "c2"}, {ID: "c3"}}}
	for _, tc := range []struct {
		pids map[string]uint32
		want uint32
	}{
		{map[string]uint32{"s": 90, "c1": 10}, 90},
		{map[string]uint32{"c1": 30, "c2": 20}, 20},
		{map[string]uint32{"other": 5}, 0},
	} {
		if got := podPID(pod, tc.pids); got != tc.want {
			t.Errorf("podPID with %v = %d, want %d", tc.pids, got, tc.want)
		}
	}
}

// TestNodeEnds checks that a pod's eth0 is paired with the node's veth by the
// two indexes, and that a namesake with only one of them matching is not.
func TestNodeEnds(t *testing.T) {
	pod := []NetDevice{
		{Index: 1, Name: "lo"},
		{Index: 2, Name: "eth0", Link: "if9", peerIndex: 9},
		{Index: 3, Name: "eth1", Link: "if8", peerIndex: 8},
	}
	host := []NetDevice{
		{Index: 8, Name: "vethother", peerIndex: 7},
		{Index: 9, Name: "veth1a2b", Master: "cni0", peerIndex: 2},
	}
	nodeEnds(pod, host, 4026531840)
	if pod[0].Peer != nil || pod[2].Peer != nil {
		t.Errorf("expected only eth0 to get a node end, got lo %+v, eth1 %+v", pod[0].Peer, pod[2].Peer)
	}
	if p := pod[1].Peer; p == nil || p.Name != "veth1a2b" || p.Index != 9 || p.Master != "cni0" || p.NetNS != 4026531840 {
		t.Errorf("eth0's node end = %+v, want veth1a2b (9) on cni0", p)
	}
}

// TestAttachPodNetworksUnprivileged checks that an agent which cannot see pid
// 1's namespace says so and reads no pod's.
func TestAttachPodNetworksUnprivileged(t *testing.T) {
	pods := []CRIPod{{ID: "s"}}
	if note := attachPodNetworks(t.TempDir(), pods); note == "" {
		t.Error("expected a note when pid 1's network namespace cannot be read")
	}
	if pods[0].Network != nil {
		t.Errorf("expected no network, got %+v", pods[0].Network)
	}
}
