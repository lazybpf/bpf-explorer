package inspector

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"
)

func writeFile(t *testing.T, path, contents string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(contents), 0o644); err != nil {
		t.Fatal(err)
	}
}

// TestListCNIConfigs reads a node root laid out under a fake /proc/1/root: a
// flannel chain whose lease comes from subnet.env, a plugin the agent does not
// know (no range), a file that is not JSON, and a file the runtime would skip.
func TestListCNIConfigs(t *testing.T) {
	procRoot := t.TempDir()
	node := filepath.Join(procRoot, "1", "root")
	dir := filepath.Join(node, "etc", "cni", "net.d")
	writeFile(t, filepath.Join(dir, "10-flannel.conflist"), `{
  "name": "cbr0", "cniVersion": "1.0.0",
  "plugins": [
    {"type": "flannel", "delegate": {"hairpinMode": true, "isDefaultGateway": true}},
    {"type": "portmap", "capabilities": {"portMappings": true}}
  ]}`)
	writeFile(t, filepath.Join(dir, "05-cilium.conf"), `{"cniVersion": "0.3.1", "name": "cilium", "type": "cilium-cni"}`)
	writeFile(t, filepath.Join(dir, "20-broken.conflist"), `{"name":`)
	writeFile(t, filepath.Join(dir, ".kubernetes-cni-keep"), "")
	writeFile(t, filepath.Join(node, "run", "flannel", "subnet.env"),
		"FLANNEL_NETWORK=10.244.0.0/16\nFLANNEL_SUBNET=10.244.0.1/24\nFLANNEL_IPV6_SUBNET=fd00:10:244::1/64\nFLANNEL_MTU=1450\nFLANNEL_IPMASQ=true\n")

	got := listCNIConfigs(procRoot, "/nonexistent")
	if got.Note != "" || got.Dir != "/etc/cni/net.d" {
		t.Fatalf("dir %q note %q", got.Dir, got.Note)
	}
	var files []string
	for _, c := range got.Configs {
		files = append(files, c.File)
	}
	if want := []string{"05-cilium.conf", "10-flannel.conflist", "20-broken.conflist"}; !reflect.DeepEqual(files, want) {
		t.Fatalf("files %v, want %v (lexical, as the runtime loads them)", files, want)
	}

	cilium, flannel, broken := got.Configs[0], got.Configs[1], got.Configs[2]
	if !reflect.DeepEqual(cilium.Plugins, []string{"cilium-cni"}) || cilium.PodCIDRs != nil || cilium.Err != "" {
		t.Errorf("cilium = %+v, want one plugin and no range", cilium)
	}
	if flannel.Network != "cbr0" || !reflect.DeepEqual(flannel.Plugins, []string{"flannel", "portmap"}) {
		t.Errorf("flannel = %+v", flannel)
	}
	if want := []string{"10.244.0.0/24", "fd00:10:244::/64"}; !reflect.DeepEqual(flannel.PodCIDRs, want) {
		t.Errorf("flannel pod CIDRs %v, want %v", flannel.PodCIDRs, want)
	}
	if flannel.PodCIDRSource != "/run/flannel/subnet.env" || flannel.Err != "" {
		t.Errorf("flannel source %q err %q", flannel.PodCIDRSource, flannel.Err)
	}
	if broken.Err == "" {
		t.Error("expected an unparsable config to carry its error")
	}
	if want := "{\n  \"cniVersion\": \"0.3.1\",\n  \"name\": \"cilium\",\n  \"type\": \"cilium-cni\"\n}"; cilium.Content != want || cilium.Truncated {
		t.Errorf("cilium content %q, want it indented", cilium.Content)
	}
	if broken.Content != `{"name":` {
		t.Errorf("broken content %q, want the file as written", broken.Content)
	}
}

// TestCNIContentTruncated cuts a large file at the cap, and keeps the string
// valid UTF-8 when the cut, or the file itself, splits a character.
func TestCNIContentTruncated(t *testing.T) {
	got, truncated := cniContent([]byte(strings.Repeat("é", maxCNIContent)))
	if !truncated || len(got) > maxCNIContent+len("\uFFFD") || !utf8.ValidString(got) {
		t.Errorf("got %d bytes truncated=%v valid=%v", len(got), truncated, utf8.ValidString(got))
	}
	if got, truncated := cniContent([]byte("a\xffb")); got != "a\uFFFDb" || truncated {
		t.Errorf("got %q truncated=%v, want invalid bytes replaced", got, truncated)
	}
}

// TestListCNIConfigsFlannelSubnetFile follows a "subnetFile" override, and
// reports a missing lease as an error on the config rather than a range.
func TestListCNIConfigsFlannelSubnetFile(t *testing.T) {
	procRoot := t.TempDir()
	node := filepath.Join(procRoot, "1", "root")
	writeFile(t, filepath.Join(node, "etc", "cni", "net.d", "10-flannel.conf"),
		`{"name": "cbr0", "type": "flannel", "subnetFile": "/run/flannel/other.env"}`)

	got := listCNIConfigs(procRoot, "/nonexistent").Configs[0]
	if got.PodCIDRSource != "/run/flannel/other.env" || got.PodCIDRs != nil || !strings.Contains(got.Err, "other.env") {
		t.Errorf("got %+v, want the override named and its absence reported", got)
	}
}

// TestListCNIConfigsFallsBack reads the agent's own root, and says so, when pid
// 1's is out of reach; a missing config dir is no configs, not an error.
func TestListCNIConfigsFallsBack(t *testing.T) {
	own := t.TempDir()
	writeFile(t, filepath.Join(own, "etc", "cni", "net.d", "10-flannel.conflist"), `{"name": "cbr0", "plugins": [{"type": "flannel"}]}`)
	got := listCNIConfigs(t.TempDir(), own)
	if got.Note == "" || len(got.Configs) != 1 {
		t.Errorf("got %+v, want the agent's own config and a note", got)
	}

	empty := listCNIConfigs(t.TempDir(), t.TempDir())
	if len(empty.Configs) != 0 || !strings.Contains(empty.Note, "its own") {
		t.Errorf("got %+v, want no configs and only the fallback note", empty)
	}
}
