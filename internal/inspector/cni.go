package inspector

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// cniConfDir is where kubelet's runtime (containerd's and CRI-O's default
// conf_dir) looks for CNI network configs.
const cniConfDir = "/etc/cni/net.d"

// flannelSubnetFile is where flannel writes its lease, and where its CNI plugin
// reads it unless the config names another file with "subnetFile".
const flannelSubnetFile = "/run/flannel/subnet.env"

// CNIConfig is one network config file and the pod range its chain allocates
// from, when a plugin in it is one we know how to ask.
type CNIConfig struct {
	File          string
	Network       string
	Plugins       []string
	PodCIDRs      []string // networks, e.g. "10.244.0.0/24"; nil when unknown
	PodCIDRSource string   // the node path PodCIDRs came from
	Err           string
	// Content is the file as read, indented when it is JSON and cut at
	// maxCNIContent; Truncated says it was cut.
	Content   string
	Truncated bool
}

// maxCNIContent caps how much of a config file is carried for display. Real
// configs are a few KB; the cap keeps a stray large file in the dir from
// swelling every response.
const maxCNIContent = 64 << 10

// CNIConfigs is the node's CNI config directory as the runtime would load it.
type CNIConfigs struct {
	Dir     string
	Configs []CNIConfig
	Note    string
}

// ListCNIConfigs reads the node's CNI configs. The agent's container has its
// own /etc, so they are read through pid 1's root, the way the OS image is.
func (i *Inspector) ListCNIConfigs() CNIConfigs {
	return listCNIConfigs("/proc", "/")
}

func listCNIConfigs(procRoot, root string) CNIConfigs {
	out := CNIConfigs{Dir: cniConfDir}
	// Stat'ing through /proc/1/root takes the same access as reading under it,
	// so this tells whether the node's root is reachable at all. A missing
	// config dir under a reachable root is an answer, not a reason to fall back.
	nodeRoot := filepath.Join(procRoot, "1", "root")
	if _, err := os.Stat(nodeRoot + "/"); err != nil {
		nodeRoot = root
		out.Note = "The agent cannot read pid 1's root, so these are read from its own."
	}
	entries, err := os.ReadDir(filepath.Join(nodeRoot, cniConfDir))
	if err != nil {
		if !os.IsNotExist(err) {
			out.Note = err.Error()
		}
		return out
	}
	var names []string
	for _, e := range entries {
		// The extensions libcni loads; anything else in the dir is ignored by
		// the runtime too.
		switch filepath.Ext(e.Name()) {
		case ".conf", ".conflist", ".json":
			if !e.IsDir() {
				names = append(names, e.Name())
			}
		}
	}
	sort.Strings(names)
	for _, name := range names {
		out.Configs = append(out.Configs, readCNIConfig(nodeRoot, name))
	}
	return out
}

// cniPlugin is the part of a plugin's config this page reads: its type and,
// for flannel, where it takes its lease from.
type cniPlugin struct {
	Type       string `json:"type"`
	SubnetFile string `json:"subnetFile"`
}

func readCNIConfig(nodeRoot, name string) CNIConfig {
	c := CNIConfig{File: name}
	b, err := os.ReadFile(filepath.Join(nodeRoot, cniConfDir, name))
	if err != nil {
		c.Err = err.Error()
		return c
	}
	c.Content, c.Truncated = cniContent(b)
	// A .conflist holds a chain under "plugins"; a .conf or .json is a single
	// plugin at the top level.
	var conf struct {
		Name    string      `json:"name"`
		Plugins []cniPlugin `json:"plugins"`
		cniPlugin
	}
	if err := json.Unmarshal(b, &conf); err != nil {
		c.Err = err.Error()
		return c
	}
	c.Network = conf.Name
	plugins := conf.Plugins
	if filepath.Ext(name) != ".conflist" {
		plugins = []cniPlugin{conf.cniPlugin}
	}
	for _, p := range plugins {
		c.Plugins = append(c.Plugins, p.Type)
	}
	for _, p := range plugins {
		if p.Type != "flannel" {
			continue
		}
		c.PodCIDRSource = flannelSubnetFile
		if p.SubnetFile != "" {
			c.PodCIDRSource = p.SubnetFile
		}
		c.PodCIDRs, err = readFlannelSubnet(filepath.Join(nodeRoot, c.PodCIDRSource))
		if err != nil {
			c.Err = err.Error()
		}
		break
	}
	return c
}

// cniContent is a config file for display: indented when it parses as JSON,
// as written when it does not (so a broken file shows why), cut at
// maxCNIContent, without trailing whitespace. Invalid UTF-8 is replaced,
// since the field is a proto string.
func cniContent(b []byte) (string, bool) {
	var buf bytes.Buffer
	if json.Indent(&buf, b, "", "  ") == nil {
		b = buf.Bytes()
	}
	// The file's final newline would be a blank line at the end of a <pre>.
	b = bytes.TrimRight(b, " \t\r\n")
	truncated := len(b) > maxCNIContent
	if truncated {
		b = b[:maxCNIContent]
	}
	return strings.ToValidUTF8(string(b), "\uFFFD"), truncated
}

// readFlannelSubnet returns the node's lease from flannel's subnet.env, as
// networks. Flannel writes it as the gateway's address with the lease's prefix
// length (FLANNEL_SUBNET=10.244.0.1/24); the plugin hands pods addresses from
// the network that names, so that is what is compared with the node spec.
func readFlannelSubnet(path string) ([]string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var cidrs []string
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		key, value, ok := strings.Cut(strings.TrimSpace(sc.Text()), "=")
		if !ok || (key != "FLANNEL_SUBNET" && key != "FLANNEL_IPV6_SUBNET") {
			continue
		}
		p, err := netip.ParsePrefix(value)
		if err != nil {
			return nil, fmt.Errorf("%s: %s: %w", path, key, err)
		}
		cidrs = append(cidrs, p.Masked().String())
	}
	if len(cidrs) == 0 {
		return nil, fmt.Errorf("%s: no FLANNEL_SUBNET", path)
	}
	return cidrs, nil
}
