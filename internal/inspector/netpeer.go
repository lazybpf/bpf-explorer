package inspector

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// netNS is one network namespace some process is in, by the lowest pid in it.
type netNS struct {
	inode uint64
	pid   uint32
}

// resolvePeers fills in Peer for each device whose veth peer is in another
// namespace, entering every namespace a process is in and dumping its links
// there. The pod's end is the device whose index is the host end's link and
// whose link is the host end's index - the pair of indexes ip prints as
// "veth1234@if2" on one side and "eth0@if6" on the other. That is not proof:
// a namespace nested in a pod could hold a pair with the same two numbers,
// and the first namespace by pid wins. Returns why some were left unresolved.
func resolvePeers(procRoot string, devs []NetDevice, hostNS uint64) string {
	missing := func() int {
		n := 0
		for _, d := range devs {
			if d.peerIndex != 0 && d.Peer == nil {
				n++
			}
		}
		return n
	}
	if missing() == 0 {
		return ""
	}
	nodeRoot := filepath.Join(procRoot, "1", "root")
	if _, err := os.Stat(nodeRoot + "/"); err != nil {
		nodeRoot = "/"
	}
	names := netNSNames(nodeRoot)
	for _, ns := range otherNetNS(procRoot, hostNS) {
		procDir := filepath.Join(procRoot, strconv.FormatUint(uint64(ns.pid), 10))
		var inner []NetDevice
		var readErr error
		err := runInNS(filepath.Join(procDir, "ns", "net"), unix.CLONE_NEWNET, func() {
			inner, readErr = readNetDevices()
		})
		if err != nil || readErr != nil {
			continue // the process may have exited; its devices are counted below
		}
		var owner *NetPeer // the namespace's process and pod, read once
		for i := range devs {
			h := &devs[i]
			if h.peerIndex == 0 || h.Peer != nil {
				continue
			}
			for _, p := range inner {
				if p.Index != h.peerIndex || p.peerIndex != h.Index {
					continue
				}
				if owner == nil {
					owner = &NetPeer{NetNS: ns.inode, NetNSName: names[ns.inode], PID: ns.pid, Comm: readComm(procDir)}
					owner.Pod, owner.PodNamespace, owner.PodUID = podOf(procDir, nodeRoot)
				}
				peer := *owner
				peer.Name, peer.Index, peer.Addrs, peer.Master = p.Name, p.Index, p.Addrs, p.Master
				h.Peer = &peer
				break
			}
		}
		if missing() == 0 {
			return ""
		}
	}
	n := missing()
	return fmt.Sprintf("%d interface%s in another network namespace could not be followed there.", n, plural(n))
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

// netNSDir is where `ip netns add` - and the container runtimes, which name
// each pod sandbox's namespace cni-<uuid> - bind mount a namespace to keep it
// and give it a name.
const netNSDir = "/run/netns"

// netNSNames maps the namespaces bind mounted in the node's /run/netns to
// their names, by inode: stat'ing the mount point gives the namespace's own.
// Read through pid 1's root, so it follows the node's mounts, not the agent's.
func netNSNames(nodeRoot string) map[uint64]string {
	dir := filepath.Join(nodeRoot, netNSDir)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	out := map[uint64]string{}
	for _, e := range entries {
		var st unix.Stat_t
		if unix.Stat(filepath.Join(dir, e.Name()), &st) != nil {
			continue
		}
		// An entry nothing is mounted on - the empty file a failed ip netns
		// add leaves - has a tmpfs inode, which no namespace's will equal. A
		// namespace mounted under two names keeps the first, as ReadDir sorts.
		if _, taken := out[st.Ino]; !taken {
			out[st.Ino] = e.Name()
		}
	}
	return out
}

// otherNetNS lists the network namespaces processes are in, other than the
// node's, each with its lowest pid, in pid order. Reading another user's
// /proc/<pid>/ns/net takes the same access as entering it, so an unprivileged
// agent finds only its own user's.
func otherNetNS(procRoot string, hostNS uint64) []netNS {
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return nil
	}
	lowest := map[uint64]uint32{}
	for _, e := range entries {
		pid, err := strconv.ParseUint(e.Name(), 10, 32)
		if err != nil {
			continue
		}
		inode, ok := nsInode(filepath.Join(procRoot, e.Name()), "net")
		if !ok || inode == hostNS {
			continue
		}
		if p, seen := lowest[inode]; !seen || uint32(pid) < p {
			lowest[inode] = uint32(pid)
		}
	}
	out := make([]netNS, 0, len(lowest))
	for inode, pid := range lowest {
		out = append(out, netNS{inode: inode, pid: pid})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].pid < out[j].pid })
	return out
}

// containerIDRe is a container id as runtimes put it in a cgroup path:
// cri-containerd-<id>.scope, crio-<id>.scope, docker-<id>.scope, or a bare
// /<id> under the cgroupfs driver.
var containerIDRe = regexp.MustCompile(`[0-9a-f]{64}`)

// podUIDRe is the pod uid in a kubepods cgroup path: dashed under cgroupfs
// (pod1b4e...-...), underscored under systemd, which keeps '-' for nesting.
// A static pod's uid is the hash of its manifest, 32 hex digits without
// dashes.
var podUIDRe = regexp.MustCompile(`pod([0-9a-f]{8}[-_][0-9a-f]{4}[-_][0-9a-f]{4}[-_][0-9a-f]{4}[-_][0-9a-f]{12}|[0-9a-f]{32})`)

// runtimeBundles are where container runtimes keep each container's OCI
// config, by container id: containerd's (and k3s's own containerd's) task
// bundles in the k8s.io namespace, and CRI-O's userdata.
var runtimeBundles = []string{
	"/run/containerd/io.containerd.runtime.v2.task/k8s.io/%s/config.json",
	"/run/k3s/containerd/io.containerd.runtime.v2.task/k8s.io/%s/config.json",
	"/run/containers/storage/overlay-containers/%s/userdata/config.json",
}

// podOf names the pod a process belongs to: its uid from its cgroup path, and
// its name and namespace from the annotations the CRI runtime wrote into its
// container's OCI config - containerd's io.kubernetes.cri.sandbox-*, CRI-O's
// io.kubernetes.pod.*. Both are on the sandbox and on every container in it.
// Empty for a process outside kubepods, and the name for a runtime not known.
func podOf(procDir, nodeRoot string) (name, namespace, uid string) {
	path := kubepodsCgroup(procDir)
	if path == "" {
		return "", "", ""
	}
	if m := podUIDRe.FindStringSubmatch(path); m != nil {
		uid = strings.ReplaceAll(m[1], "_", "-")
	}
	ids := containerIDRe.FindAllString(path, -1)
	if len(ids) == 0 {
		return "", "", uid
	}
	id := ids[len(ids)-1]
	for _, bundle := range runtimeBundles {
		b, err := os.ReadFile(filepath.Join(nodeRoot, fmt.Sprintf(bundle, id)))
		if err != nil {
			continue
		}
		var spec struct {
			Annotations map[string]string `json:"annotations"`
		}
		if json.Unmarshal(b, &spec) != nil {
			continue
		}
		a := spec.Annotations
		for _, keys := range [][2]string{
			{"io.kubernetes.cri.sandbox-name", "io.kubernetes.cri.sandbox-namespace"},
			{"io.kubernetes.pod.name", "io.kubernetes.pod.namespace"},
		} {
			if a[keys[0]] != "" {
				return a[keys[0]], a[keys[1]], uid
			}
		}
	}
	return "", "", uid
}

// kubepodsCgroup is the process's cgroup path when it is a pod's: the v2
// line, or under v1 the first controller whose path is under kubepods.
func kubepodsCgroup(procDir string) string {
	b, err := os.ReadFile(filepath.Join(procDir, "cgroup"))
	if err != nil {
		return ""
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		// hierarchy-id:controllers:path
		parts := strings.SplitN(sc.Text(), ":", 3)
		if len(parts) == 3 && strings.Contains(parts[2], "kubepods") {
			return parts[2]
		}
	}
	return ""
}
