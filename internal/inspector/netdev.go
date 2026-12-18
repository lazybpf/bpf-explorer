package inspector

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// NetDevice is one network interface, with the fields `ip -d link show` prints
// on its first two lines plus the device kind from its details. The spellings
// are iproute2's - flags, state, link type, XDP mode - so a row can be matched
// against its output by eye.
type NetDevice struct {
	Index uint32
	Name  string
	// Link is what ip prints after the name's '@': the device this one sits on
	// or is paired with. A peer in the same namespace is named; one in another
	// namespace - a pod's end of a veth - is "if<index>", the index being in
	// that namespace. "NONE" for a tunnel with no lower device, empty when the
	// kernel reports no link at all.
	Link string
	// LinkIndex is the index behind Link when that is a device in this list,
	// so the page can point at its row; 0 otherwise.
	LinkIndex uint32
	Flags     []string
	MTU       uint32
	Qdisc     string
	Master    string // the bridge or bond this device is enslaved to
	OperState string
	LinkType  string // "ether", "loopback", "none", ...
	Address   string
	Kind      string // "veth", "bridge", "vxlan", ...; empty for a physical device
	XDP       []XDPAttachment
	// Addrs are the device's IP addresses as `ip -br addr` prints them,
	// "10.244.0.1/24", IPv4 first. A point-to-point address is its local end
	// only, where ip adds " peer <address>".
	Addrs []string
	// VXLANID and VXLANDev are a vxlan device's VNI and the device its packets
	// leave by, as `ip -d link` prints "vxlan id 1 ... dev eth0". Zero and empty
	// for any other kind, and VXLANDev empty for a vxlan bound to no device.
	VXLANID  uint32
	VXLANDev string
	// Peer is the far end of a veth whose peer is in another network namespace
	// - a pod's eth0 - when that namespace could be entered and the end found.
	Peer *NetPeer

	// peerIndex is the raw IFLA_LINK of a device whose link is in another
	// namespace: the peer's index there. It is what Peer is matched on.
	peerIndex uint32
}

// NetPeer is the end of a veth that lives in another network namespace, and
// what that namespace belongs to.
type NetPeer struct {
	Name  string // "eth0"
	Index uint32 // its index in its own namespace
	Addrs []string
	NetNS uint64 // the namespace's inode, as /proc/<pid>/ns/net names it
	// NetNSName is the namespace's name in the node's /run/netns, as ip netns
	// list shows it - cni-<uuid> for a pod - or empty when it has none.
	NetNSName string
	// PID and Comm are the lowest-numbered process in the namespace: for a pod,
	// its sandbox's pause process.
	PID  uint32
	Comm string
	// Pod, PodNamespace and PodUID name the Kubernetes pod the process belongs
	// to, read off its cgroup and its container runtime's annotations. Empty
	// for a namespace that is no pod's, and the name for a runtime not known.
	Pod          string
	PodNamespace string
	PodUID       string
	Master       string // the bridge or bond this end is enslaved to
}

// XDPAttachment is one XDP program on a device. A device has one per mode, and
// more than one only when programs are attached in several modes at once.
type XDPAttachment struct {
	Mode   string // "xdp" (native), "xdpgeneric" or "xdpoffload", as ip names them
	ProgID uint32
}

// NetDevices is the node's interfaces, and why they may be the agent's own.
// PeersNote says why some veths have no Peer.
type NetDevices struct {
	Devices []NetDevice
	Routes  []Route
	// NetNS is the inode of the namespace the devices were read in; 0 when
	// the agent could not read even its own. NetNSHost says it is pid 1's.
	NetNS     uint64
	NetNSHost bool
	Note      string
	PeersNote string
}

// ListNetDevices lists the node's network interfaces. The agent's pod has a
// network namespace of its own - it does not run with hostNetwork - so the dump
// is taken on a thread that has joined pid 1's, as the JIT sysctls are read.
func (i *Inspector) ListNetDevices() (NetDevices, error) {
	return listNetDevices("/proc")
}

func listNetDevices(procRoot string) (NetDevices, error) {
	var out NetDevices
	var err error
	read := func() {
		if out.Devices, err = readNetDevices(); err == nil {
			out.Routes, err = readRoutes(out.Devices)
		}
	}

	self, okSelf := nsInode(filepath.Join(procRoot, "self"), "net")
	init, okInit := nsInode(filepath.Join(procRoot, "1"), "net")
	switch {
	case okSelf && okInit && self != init:
		out.NetNS, out.NetNSHost = init, true
		if nsErr := runInNS(filepath.Join(procRoot, "1", "ns", "net"), unix.CLONE_NEWNET, read); nsErr != nil {
			read()
			out.NetNS, out.NetNSHost = self, false
			out.Note = "The node's network namespace could not be entered (" + nsErr.Error() +
				"), so these are the agent's own interfaces."
		}
	case okSelf && !okInit:
		// Reading pid 1's namespace link takes the same privilege as entering
		// it, so an agent without it cannot tell whose interfaces it sees.
		read()
		out.NetNS = self
		out.Note = "The agent cannot see pid 1's network namespace, so these may be its own interfaces rather than the node's."
	default:
		read()
		if okSelf && okInit { // the agent shares pid 1's: a local run as root
			out.NetNS, out.NetNSHost = self, true
		}
	}
	if err != nil {
		return NetDevices{}, err
	}
	// Peers are looked for only from the node's own namespace: from the
	// agent's, the far end of its eth0 is the node, not a pod.
	if out.Note == "" && okInit {
		out.PeersNote = resolvePeers(procRoot, out.Devices, init)
	}
	return out, nil
}

// readNetDevices dumps the interfaces of the calling thread's network
// namespace and their addresses: RTM_GETLINK and RTM_GETADDR, which need no
// privilege.
func readNetDevices() ([]NetDevice, error) {
	b, err := syscall.NetlinkRIB(unix.RTM_GETLINK, unix.AF_UNSPEC)
	if err != nil {
		return nil, fmt.Errorf("netlink RTM_GETLINK: %w", err)
	}
	devs, err := parseLinkDump(b)
	if err != nil {
		return nil, err
	}
	if b, err = syscall.NetlinkRIB(unix.RTM_GETADDR, unix.AF_UNSPEC); err != nil {
		return nil, fmt.Errorf("netlink RTM_GETADDR: %w", err)
	}
	addrs, err := parseAddrDump(b)
	if err != nil {
		return nil, err
	}
	for i := range devs {
		devs[i].Addrs = addrs[devs[i].Index]
	}
	return devs, nil
}

// parseAddrDump turns an address dump into each interface's addresses, in
// the dump's order: the kernel walks IPv4 before IPv6, as ip -br addr shows.
func parseAddrDump(b []byte) (map[uint32][]string, error) {
	msgs, err := syscall.ParseNetlinkMessage(b)
	if err != nil {
		return nil, fmt.Errorf("parse netlink dump: %w", err)
	}
	out := map[uint32][]string{}
	for _, m := range msgs {
		if m.Header.Type == unix.NLMSG_ERROR && len(m.Data) >= 4 {
			if errno := int32(binary.NativeEndian.Uint32(m.Data)); errno != 0 {
				return nil, fmt.Errorf("netlink RTM_GETADDR: %w", syscall.Errno(-errno))
			}
		}
		if m.Header.Type != unix.RTM_NEWADDR {
			continue
		}
		// struct ifaddrmsg: family u8, prefixlen u8, flags u8, scope u8, index u32.
		if len(m.Data) < unix.SizeofIfAddrmsg {
			return nil, errors.New("netlink RTM_NEWADDR: short message")
		}
		prefixLen := int(m.Data[1])
		index := binary.NativeEndian.Uint32(m.Data[4:])
		attrs := parseAttrs(m.Data[unix.SizeofIfAddrmsg:])
		// IFA_LOCAL is the address itself; IFA_ADDRESS is the far end on a
		// point-to-point link and the same address everywhere else. IPv6
		// sends only IFA_ADDRESS. ip prints IFA_LOCAL when there is one.
		ip, ok := attrs[unix.IFA_LOCAL]
		if !ok {
			ip = attrs[unix.IFA_ADDRESS]
		}
		addr, ok := netip.AddrFromSlice(ip)
		if !ok {
			continue
		}
		out[index] = append(out[index], netip.PrefixFrom(addr, prefixLen).String())
	}
	return out, nil
}

// parseLinkDump turns a link dump into devices, then resolves the indexes the
// kernel gives for a device's link and master into names, the way ip does.
func parseLinkDump(b []byte) ([]NetDevice, error) {
	msgs, err := syscall.ParseNetlinkMessage(b)
	if err != nil {
		return nil, fmt.Errorf("parse netlink dump: %w", err)
	}
	type raw struct {
		hasLink, linkNetns bool
		link, master       uint32
		vxlanLink          uint32
	}
	var devs []NetDevice
	var raws []raw
	for _, m := range msgs {
		if m.Header.Type == unix.NLMSG_ERROR && len(m.Data) >= 4 {
			if errno := int32(binary.NativeEndian.Uint32(m.Data)); errno != 0 {
				return nil, fmt.Errorf("netlink RTM_GETLINK: %w", syscall.Errno(-errno))
			}
		}
		if m.Header.Type != unix.RTM_NEWLINK {
			continue // NLMSG_DONE, or nothing a link dump is made of
		}
		// struct ifinfomsg: family, pad, type u16, index i32, flags u32, change u32.
		if len(m.Data) < unix.SizeofIfInfomsg {
			return nil, errors.New("netlink RTM_NEWLINK: short message")
		}
		linkType := binary.NativeEndian.Uint16(m.Data[2:])
		d := NetDevice{
			Index:    binary.NativeEndian.Uint32(m.Data[4:]),
			Flags:    linkFlags(binary.NativeEndian.Uint32(m.Data[8:])),
			LinkType: arphrdName(linkType),
		}
		var r raw
		attrs := parseAttrs(m.Data[unix.SizeofIfInfomsg:])
		for typ, v := range attrs {
			switch typ {
			case unix.IFLA_IFNAME:
				d.Name = cString(v)
			case unix.IFLA_MTU:
				d.MTU = u32(v)
			case unix.IFLA_QDISC:
				d.Qdisc = cString(v)
			case unix.IFLA_OPERSTATE:
				if len(v) > 0 {
					d.OperState = operStateName(v[0])
				}
			case unix.IFLA_ADDRESS:
				d.Address = hwAddr(linkType, v)
			case unix.IFLA_LINK:
				r.hasLink, r.link = true, u32(v)
			case unix.IFLA_LINK_NETNSID:
				r.linkNetns = true
			case unix.IFLA_MASTER:
				r.master = u32(v)
			case unix.IFLA_LINKINFO:
				info := parseAttrs(v)
				d.Kind = cString(info[unix.IFLA_INFO_KIND])
				if d.Kind == "vxlan" {
					data := parseAttrs(info[unix.IFLA_INFO_DATA])
					d.VXLANID = u32(data[unix.IFLA_VXLAN_ID])
					r.vxlanLink = u32(data[unix.IFLA_VXLAN_LINK])
				}
			case unix.IFLA_XDP:
				d.XDP = xdpAttachments(parseAttrs(v))
			}
		}
		devs = append(devs, d)
		raws = append(raws, r)
	}

	names := make(map[uint32]string, len(devs))
	for _, d := range devs {
		names[d.Index] = d.Name
	}
	// ip falls back to "if<index>" for an index it cannot name.
	name := func(idx uint32) string {
		if n, ok := names[idx]; ok {
			return n
		}
		return fmt.Sprintf("if%d", idx)
	}
	for i, r := range raws {
		d := &devs[i]
		switch {
		case !r.hasLink:
		case r.link == 0:
			d.Link = "NONE"
		case r.linkNetns:
			d.Link = fmt.Sprintf("if%d", r.link)
			d.peerIndex = r.link
		default:
			d.Link = name(r.link)
			if _, ok := names[r.link]; ok {
				d.LinkIndex = r.link
			}
		}
		if r.master != 0 {
			d.Master = name(r.master)
		}
		if r.vxlanLink != 0 {
			d.VXLANDev = name(r.vxlanLink)
		}
	}
	return devs, nil
}

// nlaTypeMask strips NLA_F_NESTED and NLA_F_NET_BYTEORDER off an attribute
// type; x/sys does not export it.
const nlaTypeMask = 0x3fff

// The IFLA_XDP_ATTACHED values, enum in linux/if_link.h; x/sys does not export
// them either.
const (
	xdpAttachedNone = iota
	xdpAttachedDrv
	xdpAttachedSkb
	xdpAttachedHw
	xdpAttachedMulti
)

// parseAttrs splits a run of netlink attributes by type. The nested and
// byte-order bits are masked off the type: newer kernels set NLA_F_NESTED on
// some nests, and the payload is the same either way.
func parseAttrs(b []byte) map[uint16][]byte {
	out := map[uint16][]byte{}
	for len(b) >= unix.SizeofRtAttr {
		l := int(binary.NativeEndian.Uint16(b))
		typ := binary.NativeEndian.Uint16(b[2:]) & nlaTypeMask
		if l < unix.SizeofRtAttr || l > len(b) {
			break
		}
		out[typ] = b[unix.SizeofRtAttr:l]
		next := (l + unix.NLA_ALIGNTO - 1) &^ (unix.NLA_ALIGNTO - 1)
		if next > len(b) {
			break
		}
		b = b[next:]
	}
	return out
}

func u32(b []byte) uint32 {
	if len(b) < 4 {
		return 0
	}
	return binary.NativeEndian.Uint32(b)
}

// xdpAttachments reads IFLA_XDP the way iproute2's xdp_dump does: one program
// under IFLA_XDP_PROG_ID in the mode IFLA_XDP_ATTACHED names, or, in multi mode,
// one per mode-specific id - generic, native, offload, in that order.
func xdpAttachments(attrs map[uint16][]byte) []XDPAttachment {
	mode, ok := attrs[unix.IFLA_XDP_ATTACHED]
	if !ok || len(mode) == 0 {
		return nil
	}
	switch mode[0] {
	case xdpAttachedNone:
		return nil
	case xdpAttachedMulti:
		var out []XDPAttachment
		for _, m := range []struct {
			attr uint16
			mode string
		}{
			{unix.IFLA_XDP_SKB_PROG_ID, "xdpgeneric"},
			{unix.IFLA_XDP_DRV_PROG_ID, "xdp"},
			{unix.IFLA_XDP_HW_PROG_ID, "xdpoffload"},
		} {
			if id := u32(attrs[m.attr]); id != 0 {
				out = append(out, XDPAttachment{Mode: m.mode, ProgID: id})
			}
		}
		return out
	default:
		return []XDPAttachment{{Mode: xdpModeName(mode[0]), ProgID: u32(attrs[unix.IFLA_XDP_PROG_ID])}}
	}
}

func xdpModeName(mode uint8) string {
	switch mode {
	case xdpAttachedDrv:
		return "xdp"
	case xdpAttachedSkb:
		return "xdpgeneric"
	case xdpAttachedHw:
		return "xdpoffload"
	}
	return fmt.Sprintf("xdp mode %d", mode)
}

// linkFlags spells interface flags as iproute2's print_link_flags does, in its
// order: NO-CARRIER first for a device that is up without a carrier, RUNNING
// never, and any bits it has no name for as one hex number at the end.
func linkFlags(flags uint32) []string {
	var out []string
	if flags&unix.IFF_UP != 0 && flags&unix.IFF_RUNNING == 0 {
		out = append(out, "NO-CARRIER")
	}
	flags &^= unix.IFF_RUNNING
	for _, f := range []struct {
		bit  uint32
		name string
	}{
		{unix.IFF_LOOPBACK, "LOOPBACK"},
		{unix.IFF_BROADCAST, "BROADCAST"},
		{unix.IFF_POINTOPOINT, "POINTOPOINT"},
		{unix.IFF_MULTICAST, "MULTICAST"},
		{unix.IFF_NOARP, "NOARP"},
		{unix.IFF_ALLMULTI, "ALLMULTI"},
		{unix.IFF_PROMISC, "PROMISC"},
		{unix.IFF_MASTER, "MASTER"},
		{unix.IFF_SLAVE, "SLAVE"},
		{unix.IFF_DEBUG, "DEBUG"},
		{unix.IFF_DYNAMIC, "DYNAMIC"},
		{unix.IFF_AUTOMEDIA, "AUTOMEDIA"},
		{unix.IFF_PORTSEL, "PORTSEL"},
		{unix.IFF_NOTRAILERS, "NOTRAILERS"},
		{unix.IFF_UP, "UP"},
		{unix.IFF_LOWER_UP, "LOWER_UP"},
		{unix.IFF_DORMANT, "DORMANT"},
		{unix.IFF_ECHO, "ECHO"},
	} {
		if flags&f.bit != 0 {
			flags &^= f.bit
			out = append(out, f.name)
		}
	}
	if flags != 0 {
		out = append(out, fmt.Sprintf("%x", flags))
	}
	return out
}

// operStateName is RFC 2863's operational state, as ip prints it.
func operStateName(s uint8) string {
	names := []string{"UNKNOWN", "NOTPRESENT", "DOWN", "LOWERLAYERDOWN", "TESTING", "DORMANT", "UP"}
	if int(s) < len(names) {
		return names[s]
	}
	return fmt.Sprintf("%#x", s)
}

// arphrdNames are the ARPHRD_* types a node is likely to have, in iproute2's
// spelling. ip prints any other as "[<number>]", and so does arphrdName.
var arphrdNames = map[uint16]string{
	unix.ARPHRD_ETHER:      "ether",
	unix.ARPHRD_INFINIBAND: "infiniband",
	unix.ARPHRD_CAN:        "can",
	unix.ARPHRD_PPP:        "ppp",
	unix.ARPHRD_TUNNEL:     "ipip",
	unix.ARPHRD_TUNNEL6:    "tunnel6",
	unix.ARPHRD_LOOPBACK:   "loopback",
	unix.ARPHRD_SIT:        "sit",
	unix.ARPHRD_IPGRE:      "gre",
	unix.ARPHRD_IP6GRE:     "gre6",
	unix.ARPHRD_NETLINK:    "netlink",
	unix.ARPHRD_NONE:       "none",
	unix.ARPHRD_VOID:       "void",
}

func arphrdName(t uint16) string {
	if n, ok := arphrdNames[t]; ok {
		return n
	}
	return fmt.Sprintf("[%d]", t)
}

// hwAddr formats a link-layer address as iproute2's ll_addr_n2a does: an IP
// tunnel's address is the tunnel's local IP, anything else colon-separated hex.
func hwAddr(linkType uint16, b []byte) string {
	switch linkType {
	case unix.ARPHRD_TUNNEL, unix.ARPHRD_SIT, unix.ARPHRD_IPGRE:
		if len(b) == net.IPv4len {
			return net.IP(b).String()
		}
	case unix.ARPHRD_TUNNEL6, unix.ARPHRD_IP6GRE:
		if len(b) == net.IPv6len {
			return net.IP(b).String()
		}
	}
	parts := make([]string, len(b))
	for i, c := range b {
		parts[i] = fmt.Sprintf("%02x", c)
	}
	return strings.Join(parts, ":")
}
