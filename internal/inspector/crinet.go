package inspector

import (
	"os"
	"path/filepath"
	"strconv"

	"golang.org/x/sys/unix"
)

// PodNetwork is a pod sandbox's network namespace and the interfaces in it, as
// the CNI plugins left them when the runtime set the sandbox up.
type PodNetwork struct {
	NetNS     uint64
	NetNSName string // its name in the node's /run/netns, cni-<uuid> for most runtimes
	PID       uint32 // the pod's process whose namespace was entered
	// HostNetwork says the pod shares the node's namespace; Devices is empty.
	HostNetwork bool
	// Devices are in the pod's namespace. A veth's Peer is its end on the
	// node, when that is in the node's namespace.
	Devices []NetDevice
	Err     string
}

// attachPodNetworks reads each pod's network namespace, entering it through a
// process of the pod: its sandbox's (the pause process) when there is one,
// else its lowest-numbered container's - CRI-O can run pods without a pause
// process. A pod with no process running gets no Network. Returns why none
// could be read.
func attachPodNetworks(procRoot string, pods []CRIPod) string {
	hostNS, ok := nsInode(filepath.Join(procRoot, "1"), "net")
	if !ok {
		return "The agent cannot see pid 1's network namespace, so pods' interfaces are not shown."
	}
	var host []NetDevice
	var hostErr error
	if err := runInNS(filepath.Join(procRoot, "1", "ns", "net"), unix.CLONE_NEWNET, func() {
		host, hostErr = readNetDevices()
	}); err != nil || hostErr != nil {
		host = nil // the pods' interfaces still show, without their node ends
	}

	nodeRoot := filepath.Join(procRoot, "1", "root")
	if _, err := os.Stat(nodeRoot + "/"); err != nil {
		nodeRoot = "/"
	}
	names := netNSNames(nodeRoot)
	pids := pidsByContainerID(procRoot)
	read := map[uint64]*PodNetwork{} // a namespace two pods share is read once

	for i := range pods {
		p := &pods[i]
		pid := podPID(*p, pids)
		if pid == 0 {
			continue
		}
		procDir := filepath.Join(procRoot, strconv.FormatUint(uint64(pid), 10))
		ns, ok := nsInode(procDir, "net")
		if !ok {
			p.Network = &PodNetwork{PID: pid, Err: "The pod's process exited before its network namespace was read."}
			continue
		}
		if done := read[ns]; done != nil {
			n := *done
			p.Network = &n
			continue
		}
		n := &PodNetwork{NetNS: ns, NetNSName: names[ns], PID: pid, HostNetwork: ns == hostNS}
		read[ns] = n
		p.Network = n
		if n.HostNetwork {
			continue
		}
		var readErr error
		if err := runInNS(filepath.Join(procDir, "ns", "net"), unix.CLONE_NEWNET, func() {
			n.Devices, readErr = readNetDevices()
		}); err != nil {
			n.Err = "The pod's network namespace could not be entered: " + err.Error()
			continue
		}
		if readErr != nil {
			n.Err = readErr.Error()
			continue
		}
		nodeEnds(n.Devices, host, hostNS)
	}
	return ""
}

// podPID is the process whose network namespace is the pod's: its sandbox's,
// else its lowest-numbered container's; 0 when none is running.
func podPID(p CRIPod, pids map[string]uint32) uint32 {
	if pid := pids[p.ID]; pid != 0 {
		return pid
	}
	var pid uint32
	for _, c := range p.Containers {
		if cp := pids[c.ID]; cp != 0 && (pid == 0 || cp < pid) {
			pid = cp
		}
	}
	return pid
}

// nodeEnds sets Peer on each of a pod's veths to its end in the node's
// namespace: the device whose index is the pod end's link and whose link is
// the pod end's index, as resolvePeers matches them from the other side.
func nodeEnds(pod, host []NetDevice, hostNS uint64) {
	for i := range pod {
		d := &pod[i]
		if d.peerIndex == 0 {
			continue
		}
		for _, h := range host {
			if h.Index == d.peerIndex && h.peerIndex == d.Index {
				d.Peer = &NetPeer{Name: h.Name, Index: h.Index, Addrs: h.Addrs, Master: h.Master, NetNS: hostNS, PID: 1}
				break
			}
		}
	}
}

// pidsByContainerID maps each container ID found in a process's cgroup path
// to the lowest pid carrying it. Runtimes name a container's cgroup after its
// ID - cri-containerd-<id>.scope, crio-<id>.scope, or a bare <id> under the
// cgroupfs driver - and a pod sandbox's after the sandbox ID.
func pidsByContainerID(procRoot string) map[string]uint32 {
	out := map[string]uint32{}
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return out
	}
	for _, e := range entries {
		pid, err := strconv.ParseUint(e.Name(), 10, 32)
		if err != nil {
			continue
		}
		b, err := os.ReadFile(filepath.Join(procRoot, e.Name(), "cgroup"))
		if err != nil {
			continue
		}
		for _, id := range containerIDRe.FindAll(b, -1) {
			if p, seen := out[string(id)]; !seen || uint32(pid) < p {
				out[string(id)] = uint32(pid)
			}
		}
	}
	return out
}
