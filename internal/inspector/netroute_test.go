package inspector

import (
	"encoding/binary"
	"reflect"
	"testing"

	"golang.org/x/sys/unix"
)

// newroute encodes an RTM_NEWROUTE.
func newroute(family, dstLen, table, typ uint8, flags uint32, attrs ...[]byte) []byte {
	hdr := make([]byte, unix.SizeofRtMsg)
	hdr[0], hdr[1], hdr[4], hdr[7] = family, dstLen, table, typ
	binary.NativeEndian.PutUint32(hdr[8:], flags)
	return nlmsg(unix.RTM_NEWROUTE, cat(hdr, cat(attrs...)))
}

// newneigh encodes an RTM_NEWNEIGH.
func newneigh(family uint8, index uint32, attrs ...[]byte) []byte {
	hdr := make([]byte, unix.SizeofNdMsg)
	hdr[0] = family
	binary.NativeEndian.PutUint32(hdr[4:], index)
	return nlmsg(unix.RTM_NEWNEIGH, cat(hdr, cat(attrs...)))
}

// TestParseRouteDump covers the routes a flannel node has - a default route,
// a connected one, an onlink route out the vxlan - and what is left out: the
// local table, a blackhole, and a multipath route.
func TestParseRouteDump(t *testing.T) {
	dump := cat(
		newroute(unix.AF_INET, 0, unix.RT_TABLE_MAIN, unix.RTN_UNICAST, 0,
			attr(unix.RTA_GATEWAY, []byte{10, 211, 55, 1}),
			attr(unix.RTA_OIF, u32b(2))),
		newroute(unix.AF_INET, 24, unix.RT_TABLE_MAIN, unix.RTN_UNICAST, 0,
			attr(unix.RTA_DST, []byte{10, 244, 0, 0}),
			attr(unix.RTA_OIF, u32b(5))),
		newroute(unix.AF_INET, 24, unix.RT_TABLE_MAIN, unix.RTN_UNICAST, unix.RTNH_F_ONLINK,
			attr(unix.RTA_DST, []byte{10, 244, 1, 0}),
			attr(unix.RTA_GATEWAY, []byte{10, 244, 1, 0}),
			attr(unix.RTA_OIF, u32b(4))),
		newroute(unix.AF_INET, 32, unix.RT_TABLE_LOCAL, unix.RTN_LOCAL, 0,
			attr(unix.RTA_DST, []byte{10, 244, 0, 1}),
			attr(unix.RTA_OIF, u32b(5))),
		newroute(unix.AF_INET, 26, unix.RT_TABLE_MAIN, unix.RTN_BLACKHOLE, 0,
			attr(unix.RTA_DST, []byte{192, 168, 1, 0})),
		newroute(unix.AF_INET, 8, unix.RT_TABLE_MAIN, unix.RTN_UNICAST, 0,
			attr(unix.RTA_DST, []byte{172, 0, 0, 0}),
			attr(unix.RTA_MULTIPATH, make([]byte, 8))),
		nlmsg(unix.NLMSG_DONE, u32b(0)),
	)
	got, err := parseRouteDump(dump)
	if err != nil {
		t.Fatalf("parseRouteDump: %v", err)
	}
	want := []Route{
		{Dst: "default", Gateway: "10.211.55.1", DevIndex: 2},
		{Dst: "10.244.0.0/24", DevIndex: 5},
		{Dst: "10.244.1.0/24", Gateway: "10.244.1.0", DevIndex: 4, OnLink: true},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("parseRouteDump:\n got %+v\nwant %+v", got, want)
	}
}

// TestParseRouteDumpDoneError checks a dump the kernel failed partway through,
// which it reports in NLMSG_DONE, is an error rather than an empty table.
func TestParseRouteDumpDoneError(t *testing.T) {
	errno := int32(-int32(unix.EINVAL))
	if _, err := parseRouteDump(nlmsg(unix.NLMSG_DONE, u32b(uint32(errno)))); err == nil {
		t.Error("expected an error for an NLMSG_DONE carrying EINVAL")
	}
}

// TestResolveUnderlay follows flannel's entries for another node: the route's
// gateway to a MAC in flannel.1's neighbours, that MAC to the node's IP in its
// forwarding database. A route out the uplink, and one whose gateway has no
// neighbour entry, get none.
func TestResolveUnderlay(t *testing.T) {
	mac := []byte{0x22, 0xf1, 0x4f, 0xe5, 0xd4, 0x26}
	arp, err := parseNeighDump(cat(
		newneigh(unix.AF_INET, 4, attr(unix.NDA_DST, []byte{10, 244, 1, 0}), attr(unix.NDA_LLADDR, mac)),
		newneigh(unix.AF_INET, 2, attr(unix.NDA_DST, []byte{10, 211, 55, 1}), attr(unix.NDA_LLADDR, []byte{0, 0x1c, 0x42, 0, 0, 0x18})),
		nlmsg(unix.NLMSG_DONE, u32b(0)),
	))
	if err != nil {
		t.Fatal(err)
	}
	fdb, err := parseNeighDump(cat(
		newneigh(unix.AF_BRIDGE, 4, attr(unix.NDA_LLADDR, mac), attr(unix.NDA_DST, []byte{10, 211, 55, 5})),
		newneigh(unix.AF_BRIDGE, 2, attr(unix.NDA_LLADDR, []byte{1, 0, 0x5e, 0, 0, 1})),
		nlmsg(unix.NLMSG_DONE, u32b(0)),
	))
	if err != nil {
		t.Fatal(err)
	}
	routes := []Route{
		{Dst: "default", Gateway: "10.211.55.1", DevIndex: 2},
		{Dst: "10.244.1.0/24", Gateway: "10.244.1.0", DevIndex: 4, OnLink: true},
		{Dst: "10.244.2.0/24", Gateway: "10.244.2.0", DevIndex: 4, OnLink: true},
	}
	resolveUnderlay(routes, map[uint32]bool{4: true}, arp, fdb)
	var got []string
	for _, r := range routes {
		got = append(got, r.Underlay)
	}
	if want := []string{"", "10.211.55.5", ""}; !reflect.DeepEqual(got, want) {
		t.Errorf("underlays = %q, want %q", got, want)
	}
}
