package inspector

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"

	"golang.org/x/sys/unix"
)

// Route is one route of the main table, as `ip route` (and `ip -6 route`)
// prints it: unicast only, so no blackhole or unreachable routes, and no
// multipath ones, which have no single device.
type Route struct {
	Dst      string // "10.244.1.0/24", or "default"
	Gateway  string // empty for a route straight out its device
	Dev      string
	DevIndex uint32
	OnLink   bool
	// Underlay is, for a route out a vxlan device, the IP of the host its
	// packets are tunnelled to: the gateway's MAC from the device's neighbour
	// table, then that MAC's remote from its forwarding database - the entries
	// flannel writes for each other node. Empty for any other route, or when
	// either entry is missing.
	Underlay string
}

// readRoutes dumps the calling thread's namespace's main routing table and
// resolves each vxlan route's underlay. The neighbour and forwarding dumps
// are taken only when some route goes out a vxlan device.
func readRoutes(devs []NetDevice) ([]Route, error) {
	b, err := syscall.NetlinkRIB(unix.RTM_GETROUTE, unix.AF_UNSPEC)
	if err != nil {
		return nil, fmt.Errorf("netlink RTM_GETROUTE: %w", err)
	}
	routes, err := parseRouteDump(b)
	if err != nil {
		return nil, err
	}
	names := map[uint32]string{}
	vxlan := map[uint32]bool{}
	for _, d := range devs {
		names[d.Index] = d.Name
		vxlan[d.Index] = d.Kind == "vxlan"
	}
	overlay := false
	for i := range routes {
		routes[i].Dev = names[routes[i].DevIndex]
		overlay = overlay || (vxlan[routes[i].DevIndex] && routes[i].Gateway != "")
	}
	if !overlay {
		return routes, nil
	}

	if b, err = syscall.NetlinkRIB(unix.RTM_GETNEIGH, unix.AF_UNSPEC); err != nil {
		return nil, fmt.Errorf("netlink RTM_GETNEIGH: %w", err)
	}
	arp, err := parseNeighDump(b)
	if err != nil {
		return nil, err
	}
	// The forwarding database's dump reads its request as a full ndmsg, and
	// refuses the one-byte rtgenmsg NetlinkRIB sends - with the error in the
	// NLMSG_DONE, so the dump would read as empty.
	ndm := make([]byte, unix.SizeofNdMsg)
	ndm[0] = unix.AF_BRIDGE
	if b, err = netlinkDump(unix.RTM_GETNEIGH, ndm); err != nil {
		return nil, fmt.Errorf("netlink RTM_GETNEIGH (fdb): %w", err)
	}
	fdb, err := parseNeighDump(b)
	if err != nil {
		return nil, err
	}
	resolveUnderlay(routes, vxlan, arp, fdb)
	return routes, nil
}

// resolveUnderlay fills in Underlay for routes out a vxlan device: gateway ->
// MAC through the device's neighbours, MAC -> remote through its forwarding
// entries.
func resolveUnderlay(routes []Route, vxlan map[uint32]bool, arp, fdb []neighbour) {
	type key struct {
		dev uint32
		s   string
	}
	macOf := map[key]string{}
	for _, n := range arp {
		if n.Dst != "" && n.LLAddr != "" {
			macOf[key{n.Index, n.Dst}] = n.LLAddr
		}
	}
	remoteOf := map[key]string{}
	for _, n := range fdb {
		if n.Dst != "" && n.LLAddr != "" {
			remoteOf[key{n.Index, n.LLAddr}] = n.Dst
		}
	}
	for i := range routes {
		r := &routes[i]
		if !vxlan[r.DevIndex] || r.Gateway == "" {
			continue
		}
		if mac, ok := macOf[key{r.DevIndex, r.Gateway}]; ok {
			r.Underlay = remoteOf[key{r.DevIndex, mac}]
		}
	}
}

// parseRouteDump reads the main table's unicast routes out of a route dump,
// in the kernel's order: IPv4, then IPv6.
func parseRouteDump(b []byte) ([]Route, error) {
	msgs, err := syscall.ParseNetlinkMessage(b)
	if err != nil {
		return nil, fmt.Errorf("parse netlink dump: %w", err)
	}
	var out []Route
	for _, m := range msgs {
		if err := netlinkErr(m, "RTM_GETROUTE"); err != nil {
			return nil, err
		}
		if m.Header.Type != unix.RTM_NEWROUTE {
			continue
		}
		// struct rtmsg: family, dst_len, src_len, tos, table, protocol, scope,
		// type (u8 each), flags u32.
		if len(m.Data) < unix.SizeofRtMsg {
			return nil, errors.New("netlink RTM_NEWROUTE: short message")
		}
		dstLen, table, typ := int(m.Data[1]), uint32(m.Data[4]), m.Data[7]
		flags := binary.NativeEndian.Uint32(m.Data[8:])
		attrs := parseAttrs(m.Data[unix.SizeofRtMsg:])
		if t, ok := attrs[unix.RTA_TABLE]; ok {
			table = u32(t) // the u8 in the header cannot hold a table past 255
		}
		if table != unix.RT_TABLE_MAIN || typ != unix.RTN_UNICAST {
			continue
		}
		oif, ok := attrs[unix.RTA_OIF]
		if !ok {
			continue // multipath: its devices are in RTA_MULTIPATH's nexthops
		}
		r := Route{Dst: "default", DevIndex: u32(oif), OnLink: flags&unix.RTNH_F_ONLINK != 0}
		if a, ok := netip.AddrFromSlice(attrs[unix.RTA_DST]); ok {
			r.Dst = netip.PrefixFrom(a, dstLen).String()
		}
		if a, ok := netip.AddrFromSlice(attrs[unix.RTA_GATEWAY]); ok {
			r.Gateway = a.String()
		}
		out = append(out, r)
	}
	return out, nil
}

// neighbour is one entry of a neighbour dump: an ARP or NDP entry (Dst is
// the IP, LLAddr its MAC), or a forwarding database entry (LLAddr is the MAC
// and, on a vxlan device, Dst the remote it is sent to).
type neighbour struct {
	Index  uint32
	Dst    string
	LLAddr string
}

func parseNeighDump(b []byte) ([]neighbour, error) {
	msgs, err := syscall.ParseNetlinkMessage(b)
	if err != nil {
		return nil, fmt.Errorf("parse netlink dump: %w", err)
	}
	var out []neighbour
	for _, m := range msgs {
		if err := netlinkErr(m, "RTM_GETNEIGH"); err != nil {
			return nil, err
		}
		if m.Header.Type != unix.RTM_NEWNEIGH {
			continue
		}
		// struct ndmsg: family u8, pad u8, pad u16, ifindex i32, state u16,
		// flags u8, type u8.
		if len(m.Data) < unix.SizeofNdMsg {
			return nil, errors.New("netlink RTM_NEWNEIGH: short message")
		}
		attrs := parseAttrs(m.Data[unix.SizeofNdMsg:])
		n := neighbour{Index: binary.NativeEndian.Uint32(m.Data[4:])}
		if a, ok := netip.AddrFromSlice(attrs[unix.NDA_DST]); ok {
			n.Dst = a.String()
		}
		if mac := attrs[unix.NDA_LLADDR]; len(mac) > 0 {
			n.LLAddr = net.HardwareAddr(mac).String()
		}
		out = append(out, n)
	}
	return out, nil
}

// netlinkDump is syscall.NetlinkRIB with the request's payload given: it
// sends one NLM_F_DUMP request on a route netlink socket and returns every
// message up to and including NLMSG_DONE.
func netlinkDump(typ uint16, payload []byte) ([]byte, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return nil, err
	}
	defer unix.Close(fd)
	sa := &unix.SockaddrNetlink{Family: unix.AF_NETLINK}
	if err := unix.Bind(fd, sa); err != nil {
		return nil, err
	}
	req := make([]byte, unix.SizeofNlMsghdr, unix.SizeofNlMsghdr+len(payload))
	binary.NativeEndian.PutUint32(req, uint32(unix.SizeofNlMsghdr+len(payload)))
	binary.NativeEndian.PutUint16(req[4:], typ)
	binary.NativeEndian.PutUint16(req[6:], unix.NLM_F_REQUEST|unix.NLM_F_DUMP)
	binary.NativeEndian.PutUint32(req[8:], 1) // seq
	req = append(req, payload...)
	if err := unix.Sendto(fd, req, 0, sa); err != nil {
		return nil, err
	}
	var out []byte
	buf := make([]byte, 1<<16)
	for {
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			return nil, err
		}
		if n < unix.SizeofNlMsghdr {
			return nil, errors.New("netlink: short read")
		}
		out = append(out, buf[:n]...)
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			return nil, err
		}
		for _, m := range msgs {
			if m.Header.Type == unix.NLMSG_DONE || m.Header.Type == unix.NLMSG_ERROR {
				return out, nil
			}
		}
	}
}

// netlinkErr is the error a dump ends with: an NLMSG_ERROR's, or an
// NLMSG_DONE's when the kernel failed partway. nil for any other message,
// and for the zero errno a clean end carries.
func netlinkErr(m syscall.NetlinkMessage, op string) error {
	if (m.Header.Type == unix.NLMSG_ERROR || m.Header.Type == unix.NLMSG_DONE) && len(m.Data) >= 4 {
		if errno := int32(binary.NativeEndian.Uint32(m.Data)); errno != 0 {
			return fmt.Errorf("netlink %s: %w", op, syscall.Errno(-errno))
		}
	}
	return nil
}
