package inspector

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"golang.org/x/sys/unix"
)

// fakeProc writes a /proc entry: a net namespace link and a cgroup file.
func fakeProc(t *testing.T, procRoot, pid string, netns, cgroup string) {
	t.Helper()
	dir := filepath.Join(procRoot, pid)
	if err := os.MkdirAll(filepath.Join(dir, "ns"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(netns, filepath.Join(dir, "ns", "net")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "cgroup"), []byte(cgroup), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestOtherNetNS checks each namespace is listed once, by its lowest pid, and
// the node's own is left out.
func TestOtherNetNS(t *testing.T) {
	proc := t.TempDir()
	fakeProc(t, proc, "1", "net:[100]", "")
	fakeProc(t, proc, "52", "net:[200]", "")
	fakeProc(t, proc, "7", "net:[200]", "")
	fakeProc(t, proc, "30", "net:[300]", "")
	fakeProc(t, proc, "31", "net:[100]", "")
	if err := os.MkdirAll(filepath.Join(proc, "self"), 0o755); err != nil {
		t.Fatal(err)
	}
	got := otherNetNS(proc, 100)
	want := []netNS{{inode: 200, pid: 7}, {inode: 300, pid: 30}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("otherNetNS = %+v, want %+v", got, want)
	}
}

// TestPodOf names a pod from containerd's sandbox annotations under the
// systemd driver, and from CRI-O's under cgroupfs; a pod whose runtime is
// not known keeps its uid, and a process outside kubepods is no pod's.
func TestPodOf(t *testing.T) {
	proc, root := t.TempDir(), t.TempDir()
	const sandbox = "d2e9df4829355af5e34cf3a49d87cd288359b115e6a1e88f97f3a914ce92cec6"
	const crio = "0187825793497ba02c9bcdbd8df66ab90f60db358eb660b68aa6750f59a40969"
	write := func(path, body string) {
		t.Helper()
		path = filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("run/containerd/io.containerd.runtime.v2.task/k8s.io/"+sandbox+"/config.json",
		`{"annotations":{"io.kubernetes.cri.container-type":"sandbox","io.kubernetes.cri.sandbox-name":"nginx","io.kubernetes.cri.sandbox-namespace":"default"}}`)
	write("run/containers/storage/overlay-containers/"+crio+"/userdata/config.json",
		`{"annotations":{"io.kubernetes.pod.name":"coredns-1","io.kubernetes.pod.namespace":"kube-system"}}`)

	fakeProc(t, proc, "10", "net:[1]",
		"0::/kubepods.slice/kubepods-besteffort.slice/kubepods-besteffort-poda19a4927_9a19_4073_a022_b84df1ad02fd.slice/cri-containerd-"+sandbox+".scope\n")
	fakeProc(t, proc, "11", "net:[1]",
		"12:pids:/kubepods/burstable/pod1b4e0c3a-9a19-4073-a022-b84df1ad02fd/"+crio+"\n")
	fakeProc(t, proc, "12", "net:[1]",
		"0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-podf9c3ac21aaf10b2d8c85707e0240ccee.slice/cri-containerd-"+crio[:63]+"0.scope\n")
	fakeProc(t, proc, "13", "net:[1]", "0::/user.slice/user-1000.slice/session-1.scope\n")

	for _, tc := range []struct {
		pid                  string
		name, namespace, uid string
	}{
		{"10", "nginx", "default", "a19a4927-9a19-4073-a022-b84df1ad02fd"},
		{"11", "coredns-1", "kube-system", "1b4e0c3a-9a19-4073-a022-b84df1ad02fd"},
		{"12", "", "", "f9c3ac21aaf10b2d8c85707e0240ccee"},
		{"13", "", "", ""},
	} {
		name, namespace, uid := podOf(filepath.Join(proc, tc.pid), root)
		if name != tc.name || namespace != tc.namespace || uid != tc.uid {
			t.Errorf("podOf(%s) = %q, %q, %q; want %q, %q, %q", tc.pid, name, namespace, uid, tc.name, tc.namespace, tc.uid)
		}
	}
}

// TestNetNSNames maps /run/netns entries to their names by inode. Plain files
// stand in for the nsfs mounts: stat gives a mount point's namespace inode the
// same way it gives a file its own. A second name for the same inode - a hard
// link here, a second bind mount on a node - keeps the first.
func TestNetNSNames(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, netNSDir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	want := map[uint64]string{}
	for _, name := range []string{"cni-2ee0cb5e-7edd-6005-c081-5572db4994b2", "cni-97566ffd-f63d-9dac-5a40-7d936c4ad73e"} {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, nil, 0o444); err != nil {
			t.Fatal(err)
		}
		var st unix.Stat_t
		if err := unix.Stat(path, &st); err != nil {
			t.Fatal(err)
		}
		want[st.Ino] = name
	}
	if err := os.Link(filepath.Join(dir, "cni-97566ffd-f63d-9dac-5a40-7d936c4ad73e"), filepath.Join(dir, "zz-same")); err != nil {
		t.Fatal(err)
	}
	if got := netNSNames(root); !reflect.DeepEqual(got, want) {
		t.Errorf("netNSNames = %v, want %v", got, want)
	}
	if got := netNSNames(t.TempDir()); len(got) != 0 {
		t.Errorf("expected no names without a /run/netns, got %v", got)
	}
}
