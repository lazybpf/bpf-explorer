package inspector

import (
	"encoding/binary"
	"reflect"
	"testing"

	"golang.org/x/sys/unix"
)

// attr encodes one netlink attribute, padded to four bytes.
func attr(typ uint16, v []byte) []byte {
	l := unix.SizeofRtAttr + len(v)
	b := make([]byte, (l+3)&^3)
	binary.NativeEndian.PutUint16(b, uint16(l))
	binary.NativeEndian.PutUint16(b[2:], typ)
	copy(b[unix.SizeofRtAttr:], v)
	return b
}

func u32b(v uint32) []byte {
	return binary.NativeEndian.AppendUint32(nil, v)
}

func cat(parts ...[]byte) []byte {
	var out []byte
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// nlmsg encodes one netlink message of the given type around its payload.
func nlmsg(typ uint16, payload []byte) []byte {
	b := make([]byte, unix.SizeofNlMsghdr, unix.SizeofNlMsghdr+len(payload)+3)
	binary.NativeEndian.PutUint32(b, uint32(unix.SizeofNlMsghdr+len(payload)))
	binary.NativeEndian.PutUint16(b[4:], typ)
	b = append(b, payload...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

// newlink encodes an RTM_NEWLINK for one device.
func newlink(index uint32, arphrd uint16, flags uint32, attrs ...[]byte) []byte {
	hdr := make([]byte, unix.SizeofIfInfomsg)
	binary.NativeEndian.PutUint16(hdr[2:], arphrd)
	binary.NativeEndian.PutUint32(hdr[4:], index)
	binary.NativeEndian.PutUint32(hdr[8:], flags)
	return nlmsg(unix.RTM_NEWLINK, cat(hdr, cat(attrs...)))
}

// TestParseLinkDump covers what ip prints for the devices a Kubernetes node
// has: a veth whose peer is in a pod (if<N>), one whose peer is here (named,
// and pointed at), a bridge port's master, a tunnel with no lower device
// (NONE), and XDP in one mode and in several at once.
func TestParseLinkDump(t *testing.T) {
	up := uint32(unix.IFF_UP | unix.IFF_RUNNING | unix.IFF_LOWER_UP | unix.IFF_BROADCAST | unix.IFF_MULTICAST)
	dump := cat(
		newlink(2, unix.ARPHRD_ETHER, up,
			attr(unix.IFLA_IFNAME, []byte("eth0\x00")),
			attr(unix.IFLA_MTU, u32b(1500)),
			attr(unix.IFLA_QDISC, []byte("mq\x00")),
			attr(unix.IFLA_OPERSTATE, []byte{6}),
			attr(unix.IFLA_ADDRESS, []byte{0x00, 0x1c, 0x42, 0x7e, 0xcf, 0x6a}),
			attr(unix.IFLA_XDP, cat(
				attr(unix.IFLA_XDP_ATTACHED, []byte{xdpAttachedDrv}),
				attr(unix.IFLA_XDP_PROG_ID, u32b(42)),
			)),
		),
		newlink(3, unix.ARPHRD_ETHER, up,
			attr(unix.IFLA_IFNAME, []byte("cni0\x00")),
			// Newer kernels mark the nest; the kind is the same.
			attr(unix.IFLA_LINKINFO|unix.NLA_F_NESTED, attr(unix.IFLA_INFO_KIND, []byte("bridge\x00"))),
		),
		newlink(6, unix.ARPHRD_ETHER, up,
			attr(unix.IFLA_IFNAME, []byte("veth4b42\x00")),
			attr(unix.IFLA_LINK, u32b(2)),
			attr(unix.IFLA_LINK_NETNSID, u32b(0)),
			attr(unix.IFLA_MASTER, u32b(3)),
			attr(unix.IFLA_LINKINFO, attr(unix.IFLA_INFO_KIND, []byte("veth\x00"))),
			attr(unix.IFLA_XDP, cat(
				attr(unix.IFLA_XDP_ATTACHED, []byte{xdpAttachedMulti}),
				attr(unix.IFLA_XDP_DRV_PROG_ID, u32b(8)),
				attr(unix.IFLA_XDP_SKB_PROG_ID, u32b(7)),
			)),
		),
		newlink(7, unix.ARPHRD_ETHER, up,
			attr(unix.IFLA_IFNAME, []byte("vethpeer\x00")),
			attr(unix.IFLA_LINK, u32b(6)),
			attr(unix.IFLA_MASTER, u32b(99)),
		),
		newlink(9, unix.ARPHRD_ETHER, up,
			attr(unix.IFLA_IFNAME, []byte("flannel.1\x00")),
			attr(unix.IFLA_LINKINFO, cat(
				attr(unix.IFLA_INFO_KIND, []byte("vxlan\x00")),
				attr(unix.IFLA_INFO_DATA|unix.NLA_F_NESTED, cat(
					attr(unix.IFLA_VXLAN_ID, u32b(1)),
					attr(unix.IFLA_VXLAN_LINK, u32b(2)),
				)),
			)),
		),
		newlink(8, unix.ARPHRD_TUNNEL, unix.IFF_NOARP,
			attr(unix.IFLA_IFNAME, []byte("tunl0\x00")),
			attr(unix.IFLA_LINK, u32b(0)),
			attr(unix.IFLA_OPERSTATE, []byte{2}),
			attr(unix.IFLA_ADDRESS, []byte{0, 0, 0, 0}),
			attr(unix.IFLA_XDP, attr(unix.IFLA_XDP_ATTACHED, []byte{xdpAttachedNone})),
		),
		nlmsg(unix.NLMSG_DONE, u32b(0)),
	)

	got, err := parseLinkDump(dump)
	if err != nil {
		t.Fatalf("parseLinkDump: %v", err)
	}
	upFlags := []string{"BROADCAST", "MULTICAST", "UP", "LOWER_UP"}
	want := []NetDevice{
		{Index: 2, Name: "eth0", Flags: upFlags, MTU: 1500, Qdisc: "mq", OperState: "UP",
			LinkType: "ether", Address: "00:1c:42:7e:cf:6a",
			XDP: []XDPAttachment{{Mode: "xdp", ProgID: 42}}},
		{Index: 3, Name: "cni0", Flags: upFlags, LinkType: "ether", Kind: "bridge"},
		{Index: 6, Name: "veth4b42", Link: "if2", Flags: upFlags, Master: "cni0", LinkType: "ether", Kind: "veth",
			XDP:       []XDPAttachment{{Mode: "xdpgeneric", ProgID: 7}, {Mode: "xdp", ProgID: 8}},
			peerIndex: 2},
		{Index: 7, Name: "vethpeer", Link: "veth4b42", LinkIndex: 6, Flags: upFlags, Master: "if99", LinkType: "ether"},
		{Index: 9, Name: "flannel.1", Flags: upFlags, LinkType: "ether", Kind: "vxlan", VXLANID: 1, VXLANDev: "eth0"},
		{Index: 8, Name: "tunl0", Link: "NONE", Flags: []string{"NOARP"}, OperState: "DOWN",
			LinkType: "ipip", Address: "0.0.0.0"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("parseLinkDump:\n got %+v\nwant %+v", got, want)
	}
}

// newaddr encodes an RTM_NEWADDR for one address.
func newaddr(family, prefixLen uint8, index uint32, attrs ...[]byte) []byte {
	hdr := make([]byte, unix.SizeofIfAddrmsg)
	hdr[0], hdr[1] = family, prefixLen
	binary.NativeEndian.PutUint32(hdr[4:], index)
	return nlmsg(unix.RTM_NEWADDR, cat(hdr, cat(attrs...)))
}

// TestParseAddrDump covers what ip -br addr prints: an IPv4 address with its
// prefix, a point-to-point one by its local end, and IPv6 after IPv4.
func TestParseAddrDump(t *testing.T) {
	dump := cat(
		newaddr(unix.AF_INET, 24, 3,
			attr(unix.IFA_ADDRESS, []byte{10, 244, 0, 1}),
			attr(unix.IFA_LOCAL, []byte{10, 244, 0, 1})),
		newaddr(unix.AF_INET, 32, 9,
			attr(unix.IFA_ADDRESS, []byte{10, 0, 0, 2}),
			attr(unix.IFA_LOCAL, []byte{10, 0, 0, 1})),
		newaddr(unix.AF_INET6, 64, 3,
			attr(unix.IFA_ADDRESS, []byte{0xfe, 0x80, 14: 0xe2, 15: 0xbc})),
		nlmsg(unix.NLMSG_DONE, u32b(0)),
	)
	got, err := parseAddrDump(dump)
	if err != nil {
		t.Fatalf("parseAddrDump: %v", err)
	}
	want := map[uint32][]string{
		3: {"10.244.0.1/24", "fe80::e2bc/64"},
		9: {"10.0.0.1/32"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("parseAddrDump = %v, want %v", got, want)
	}
}

// TestParseLinkDumpError checks a failed dump is reported, not read as empty.
func TestParseLinkDumpError(t *testing.T) {
	errno := int32(-int32(unix.EPERM))
	if _, err := parseLinkDump(nlmsg(unix.NLMSG_ERROR, u32b(uint32(errno)))); err == nil {
		t.Error("expected an error for an NLMSG_ERROR carrying EPERM")
	}
}

// TestLinkFlags covers iproute2's two special cases: NO-CARRIER for a device up
// without RUNNING, and bits it has no name for printed as hex at the end.
func TestLinkFlags(t *testing.T) {
	got := linkFlags(unix.IFF_UP | unix.IFF_BROADCAST | 0x80000000)
	want := []string{"NO-CARRIER", "BROADCAST", "UP", "80000000"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("linkFlags = %v, want %v", got, want)
	}
}

// TestListNetDevicesLive dumps this machine's interfaces, which needs no
// privilege: there is always a loopback.
func TestListNetDevicesLive(t *testing.T) {
	got, err := listNetDevices("/proc")
	if err != nil {
		t.Fatalf("listNetDevices: %v", err)
	}
	for _, d := range got.Devices {
		if d.LinkType == "loopback" {
			return
		}
	}
	t.Errorf("expected a loopback device in %+v", got.Devices)
}
