// Package web serves the HTML frontend and fans out read-only gRPC calls to the
// per-node agents returned by internal/discovery.
package web

import (
	"context"
	"embed"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	pb "github.com/lazybpf/bpf-explorer/gen/bpfinspectorv1"
	"github.com/lazybpf/bpf-explorer/internal/discovery"
	"github.com/lazybpf/bpf-explorer/internal/version"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

//go:embed templates/*.html
var templatesFS embed.FS

// Handlers wires HTTP routes to gRPC fan-out over discovered agents.
type Handlers struct {
	disc          discovery.Discoverer
	pages         map[string]*template.Template
	hiddenLoaders map[uint32]bool // loader PIDs excluded from graph grouping
	tetragonAddr  string
}

// New parses templates and returns the HTTP handlers. hiddenLoaders lists loader
// PIDs to exclude when grouping the dependency graph (e.g. {1: true} for systemd).
func New(disc discovery.Discoverer, hiddenLoaders map[uint32]bool, tetragonAddress ...string) (*Handlers, error) {
	tetragonAddr := "unix:///var/run/tetragon/tetragon.sock"
	if len(tetragonAddress) > 0 && tetragonAddress[0] != "" {
		tetragonAddr = tetragonAddress[0]
	}
	funcs := template.FuncMap{
		"mapFlags": mapFlags, "progName": progName, "progLoader": progLoader,
		"mapLoaders": mapLoaders, "innerMapLoaders": innerMapLoaders,
		"progArrayLoaders": progArrayLoaders,
		"innerMapLabel":    innerMapLabel, "progLabel": progLabel,
		"hexASCII": hexASCII, "tabClass": tabClass,
		"holders": holders, "comma": comma, "memory": formatMemory, "registers": registerSheet,
		"nsHelp": namespaceHelp, "innerPIDs": innerPIDs, "cgroupHelp": cgroupHelp,
		"nodeLinkTitle": nodeLinkTitle, "loadedAt": loadedAt,
		"sysctlText": sysctlText, "availableCount": availableCount, "featureHelp": featureHelp,
		"attachedCount": attachedCount,
		"xdpCount":      xdpCount,
		"bytesIEC":      bytesIEC, "cpuTime": cpuTime, "cpuLimit": cpuLimit, "workingSet": workingSet, "processCPU": processCPU,
		"statsOn": statsOn, "statsLocked": statsLocked, "statsBy": statsBy, "statsOffIn": statsOffIn,
		"runTime": runTime, "avgRun": avgRun, "cpuPercent": cpuPercent,
		"shortID": shortID, "shortImage": shortImage, "podNetOpens": podNetOpens, "podIPs": podIPs, "cniGateways": cniGateways,
		// Exposed as a func so every page gets it without threading it through
		// each handler's pageData.
		"version": version.String,
	}
	pages := map[string]*template.Template{}
	for _, name := range []string{"index", "node", "maps", "mapdump", "programs", "progdump",
		"links", "loaders", "loader", "tracelog", "utilpid", "utilinode", "features", "net", "cni", "cri", "cgroups", "tetragon"} {
		t, err := template.New(name).Funcs(funcs).ParseFS(templatesFS,
			"templates/layout.html", "templates/partials.html", "templates/"+name+".html")
		if err != nil {
			return nil, err
		}
		pages[name] = t
	}
	return &Handlers{disc: disc, pages: pages, hiddenLoaders: hiddenLoaders, tetragonAddr: tetragonAddr}, nil
}

// Router registers the routes: all reads, but for the stats switch.
func (h *Handlers) Router() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", h.index)
	mux.HandleFunc("GET /nodes/{node}/maps", h.maps)
	mux.HandleFunc("GET /nodes/{node}/maps/{id}", h.maps)
	mux.HandleFunc("GET /nodes/{node}/programs", h.programs)
	mux.HandleFunc("GET /nodes/{node}/programs/{id}", h.programs)
	// The one route that changes anything on a node, so it refuses requests
	// another site's page makes the browser send.
	mux.Handle("POST /nodes/{node}/programs/stats", http.NewCrossOriginProtection().Handler(http.HandlerFunc(h.setStats)))
	mux.HandleFunc("GET /nodes/{node}/links", h.links)
	mux.HandleFunc("GET /nodes/{node}/tetragon", h.tetragonMoved)
	mux.HandleFunc("GET /nodes/{node}/loaders", h.loadersIndex)
	// The per-program and per-map diagrams are not loaders, but they share the
	// loader tab and its template; they keep this prefix until the URLs get a
	// proper pass. Neither collides with {group} below, which is one segment.
	mux.HandleFunc("GET /nodes/{node}/loaders/prog/{id}", h.programGraph)
	mux.HandleFunc("GET /nodes/{node}/loaders/map/{id}", h.mapGraph)
	mux.HandleFunc("GET /nodes/{node}/loaders/{group}", h.loaderGraph)
	mux.HandleFunc("GET /nodes/{node}/cgroups", h.cgroups)
	mux.HandleFunc("GET /nodes/{node}/tracelog", h.tracelog)
	mux.HandleFunc("GET /nodes/{node}/tracelog/stream", h.tracelogStream)
	// One route per utility, under a tab that is a section rather than a page.
	// The bare path redirects, so a link from before the split still lands on
	// the lookup it named. The node itself is the first of them: what the agent
	// can see of the kernel, the cgroup layout and the container runtime, which
	// is a question about the node rather than a list of what is loaded on it.
	mux.HandleFunc("GET /nodes/{node}/utils", h.utils)
	mux.HandleFunc("GET /nodes/{node}/utils/node", h.nodeDetails)
	mux.HandleFunc("GET /nodes/{node}/utils/features", h.features)
	mux.HandleFunc("GET /nodes/{node}/utils/net", h.netDevices)
	mux.HandleFunc("GET /nodes/{node}/utils/cni", h.cni)
	mux.HandleFunc("GET /nodes/{node}/utils/cri", h.cri)
	mux.HandleFunc("GET /nodes/{node}/utils/pid", h.utilPID)
	mux.HandleFunc("GET /nodes/{node}/utils/inode", h.utilInode)
	mux.HandleFunc("GET /nodes/{node}/utils/tetragon", h.tetragonPolicies)
	// That page had a tab of its own until it moved in beside the lookups, and
	// its old path is still in bookmarks and history.
	mux.HandleFunc("GET /nodes/{node}/node", h.nodeMoved)
	// The features page went out onto a tab of its own and came back.
	mux.HandleFunc("GET /nodes/{node}/features", h.featuresMoved)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok")) })
	return mux
}

// pageData is the template model shared by all pages.
type pageData struct {
	// Title is the browser tab title and Sub says whether this page sits under
	// its tab rather than being it. Both are filled in by render from the page
	// name and the data below - handlers do not set them.
	Title string
	Sub   bool
	Nodes []string
	Node  string
	Tab   string
	// Util names the utility within the utils tab the way Tab names the tab:
	// "node", "features", "net", "cni", "cri", "pid", "inode". Empty on every page outside that section.
	Util     string
	Err      string
	Maps     []*pb.MapInfo
	Programs []*pb.ProgramInfo
	// Stats is whether the node counts program runs, for the programs page's
	// toggle and stats columns; StatsErr is why the toggle just failed.
	Stats    *pb.StatsState
	StatsErr string
	// LSMWarn says the LSM programs in Programs may never run. Nil when there
	// is nothing to say; see checkLSM.
	LSMWarn          *lsmWarning
	Links            []*pb.LinkInfo
	TetragonPolicies []*pb.TetragonPolicyInfo
	// ProgFilter, MapFilter and LinkFilter narrow Programs, Maps and Links to
	// one loader group. Nil when the page is showing everything on the node;
	// the matching *Loaders slice is what it can be narrowed to, and is filled
	// in either way - the picker is how the filter is reached without coming
	// from the loaders page.
	ProgFilter  *loaderFilter
	ProgLoaders []loaderChoice
	LinkFilter  *loaderFilter
	LinkLoaders []loaderChoice
	MapFilter   *loaderFilter
	MapLoaders  []loaderChoice
	MapsByID    map[uint32]*pb.MapInfo // id -> map, for program map-ref tooltips
	// ProgramsByID indexes Programs the same way, for a program array dump's
	// slots. Only the pages that resolve a program id fill it in.
	ProgramsByID map[uint32]*pb.ProgramInfo
	Dump         *dumpView
	ProgDump     *progDumpView
	Mermaid      template.HTML // dependency diagram definition
	// GraphHeading names a diagram page's subject - a loader, a program or a
	// map - with the name it was handed kept apart from the words around it.
	GraphHeading graphHeading
	Loaders      []loaderSummary // loader roster for the loaders index page
	// NoLoader is that page's residual group - everything no live process
	// holds an fd to - kept out of Loaders so the roster, and the count in the
	// heading over it, are processes only.
	NoLoader *loaderSummary
	// NodeInfo is the node's own configuration - kernel, cgroups, container
	// runtime - for the node page under utils. Node above is the name; this is
	// the machine.
	NodeInfo *pb.DescribeNodeResponse
	// Features is what the node's kernel supports for BPF, for the features
	// page under utils: bpftool feature probe.
	Features *pb.ProbeFeaturesResponse
	// NetDevices is the node's network interfaces, for the net page under
	// utils: ip -d link show.
	NetDevices *pb.ListNetDevicesResponse
	// CNI is the node's CNI configs and pod ranges, for the cni page under utils.
	CNI *cniView
	// CRI is the node's pods and containers as its runtime lists them, for the
	// cri page under utils.
	CRI *criView
	// CgroupTree is the cgroups with BPF programs attached, for the cgroups
	// tab: bpftool cgroup tree.
	CgroupTree *cgroupTree
	// One field per utility under the utils tab, each set only by its own
	// handler: the utilities share the tab, not a model.
	PIDLookup   *pidLookup
	InodeLookup *inodeLookup
}

// tetragonPolicies shows the policies Tetragon reports as loaded on this node.
func (h *Handlers) tetragonPolicies(w http.ResponseWriter, r *http.Request) {
	node := r.PathValue("node")
	data := pageData{Node: node, Tab: "utils", Util: "tetragon"}
	data.Nodes, _ = h.nodes()
	conn, err := h.dial(node)
	if err != nil {
		data.Err = err.Error()
		h.render(w, "tetragon", data)
		return
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	res, err := pb.NewBpfInspectorClient(conn).ListTetragonPolicies(ctx, &pb.ListTetragonPoliciesRequest{Address: h.tetragonAddr})
	if err != nil {
		data.Err = err.Error()
	} else {
		data.TetragonPolicies = res.GetPolicies()
	}
	h.render(w, "tetragon", data)
}

// tetragonMoved keeps the original policy-list URL working after the page
// moved into the utilities section.
func (h *Handlers) tetragonMoved(w http.ResponseWriter, r *http.Request) {
	http.Redirect(w, r, "/nodes/"+url.PathEscape(r.PathValue("node"))+"/utils/tetragon", http.StatusFound)
}

// loaderSummary is one row of the loaders index: a loader and how many objects
// it owns, linking to its dependency diagram.
type loaderSummary struct {
	ID    string
	Label string
	Progs int
	Maps  int
	Links int
	// PID is the loader process, 0 for the no-loader group. Resources is what
	// the kernel has accounted to it, nil when it could not be read - the
	// process exited, or the agent did not answer.
	PID       uint32
	Resources *pb.ProcessResources
}

// loaderRoster turns a partition into the loaders index's two parts: a row per
// loader, and the no-loader group on its own. They are kept apart because the
// page presents them apart - the residual group is set below a rule, and the
// count in the heading is a count of loaders, which that group is not.
func loaderRoster(groups []*loaderGroupData) (loaders []loaderSummary, noLoader *loaderSummary) {
	for _, g := range groups {
		row := loaderSummary{
			ID: g.ID, Label: g.Label,
			Progs: len(g.Progs), Maps: len(g.Maps), Links: len(g.Links),
		}
		row.PID, _ = loaderPID(g.ID)
		if g.ID == unattachedGroupID {
			noLoader = &row
			continue
		}
		loaders = append(loaders, row)
	}
	return loaders, noLoader
}

// loaderFilter narrows a list page to a single loader group - the partition the
// loaders index counts - so a count there can be clicked through to the rows
// behind it. The programs, maps and links pages each take one.
type loaderFilter struct {
	Group string // group id: "sg_1234" or "sg_unattached"
	Label string // how the loaders index names the group: "agent(1000)"
	Total int    // rows on the node before filtering, for the "all loaders" way out
}

// loaderChoice is one entry in a page's loader picker: a group that has
// something to narrow to, and how many rows that is.
type loaderChoice struct {
	Group string
	Label string
	Count int
}

type dumpView struct {
	ID        uint32
	Name      string
	Entries   []*pb.MapEntry
	Truncated bool
	// OfMaps marks a map-of-maps, whose values are inner map ids rather than
	// data. Taken from the map's type, not from the entries: an outer map whose
	// slots are all empty still holds ids, it just has none right now.
	OfMaps bool
	// OfProgs is the same for a program array, whose values are the program ids
	// its programs tail-call into.
	OfProgs bool
	// Indexed marks the slot maps whose keys are array indices rather than keys
	// of their own, which is what the key column is called on them. A HashOfMaps
	// is not one: it holds inner map ids under keys of its own like any hash.
	Indexed bool
}

type progDumpView struct {
	ID        uint32
	Name      string
	Lines     []xlatedLine
	Available bool
	Note      string
}

// defaultTab is where a node opens when nothing has said which of its tabs to
// show: the most of a node one view can give - everything loaded on it, grouped
// by the process that put it there. What the node itself is waits under utils,
// where it is looked up rather than landed on.
const defaultTab = "loaders"

// index opens the first node rather than asking which. Most clusters the tool
// is pointed at have one node, and a page whose only content is a row of
// buttons that the next page carries anyway is a click asking to be skipped.
// The picker is in that next page's header, so nothing is lost by not stopping
// here. With no node to open there is something to say, and only then.
func (h *Handlers) index(w http.ResponseWriter, r *http.Request) {
	nodes, err := h.nodes()
	if len(nodes) > 0 {
		http.Redirect(w, r, "/nodes/"+url.PathEscape(nodes[0])+"/"+defaultTab, http.StatusFound)
		return
	}
	data := pageData{Tab: defaultTab, Nodes: nodes}
	// Nothing found and nothing asked are different answers, and the page's
	// advice - check the DaemonSet - fits only the first.
	if err != nil {
		data.Err = err.Error()
	}
	h.render(w, "index", data)
}

func (h *Handlers) maps(w http.ResponseWriter, r *http.Request) {
	// A map id asks for one map's contents, which get their own page: the list it
	// was opened from is still in the tab behind it, so repeating it is noise.
	idStr := r.PathValue("id")
	page := "maps"
	if idStr != "" {
		page = "mapdump"
	}

	// ?loader=<group> narrows the list to one loader, which is how a maps count
	// on the loaders index gets clicked through; the value is that page's group
	// id, the same spelling its diagram URL and the links filter use. A dump is
	// one map, so the filter means nothing there and is not read. As on the
	// links page a malformed group is rejected before any work is done for the
	// page: unlike a map id, reading it needs nothing from the node.
	var group, groupLabel string
	if idStr == "" {
		group = strings.TrimSpace(r.URL.Query().Get("loader"))
	}
	if group != "" {
		var ok bool
		if groupLabel, ok = parseLoaderGroup(group); !ok {
			http.Error(w, "bad loader group", http.StatusBadRequest)
			return
		}
	}

	node := r.PathValue("node")
	data := pageData{Node: node, Tab: "maps"}
	data.Nodes, _ = h.nodes()
	if group != "" {
		// Set before anything is fetched, so that a page that ends in an error
		// still says which loader was asked for: the heading is the only trace
		// left of the click that got here. The label and the total are filled
		// in below, once there is something to fill them in from.
		data.MapFilter = &loaderFilter{Group: group, Label: groupLabel}
	}

	conn, err := h.dial(node)
	if err != nil {
		data.Err = err.Error()
		h.render(w, page, data)
		return
	}
	defer conn.Close()
	client := pb.NewBpfInspectorClient(conn)

	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	// The list page needs every map; the dump page needs this one's name.
	list, err := client.ListMaps(ctx, &pb.ListMapsRequest{})
	if err != nil {
		data.Err = err.Error()
		h.render(w, page, data)
		return
	}
	data.Maps = list.GetMaps()

	if idStr == "" {
		// Programs let a map nothing holds an fd to still name the loader of a
		// program referencing it - a Holders column only the list has - and are
		// what maps are grouped by. Best-effort for the column, but not under a
		// filter: without the programs the only honest page is the error, not
		// every map on the node listed under one loader's name.
		progs, perr := client.ListPrograms(ctx, &pb.ListProgramsRequest{})
		if perr != nil && group != "" {
			data.Err = perr.Error()
			data.Maps = nil
			h.render(w, page, data)
			return
		}
		data.Programs = progs.GetPrograms()

		// Built from the unfiltered list, so the picker offers the same groups
		// whichever one is currently selected. Only when the programs were
		// actually read: without them every map groups as having no loader, and
		// offering that as a choice states something about the node that is
		// really just the failed fetch above. (Under a filter perr has already
		// returned.)
		var choices []loaderChoice
		if perr == nil {
			choices = mapLoaderChoices(data.Programs, data.Maps, h.hiddenLoaders)
		}

		if f := data.MapFilter; f != nil {
			filtered, label := filterMapsByLoader(data.Programs, data.Maps, h.hiddenLoaders, group)
			if label != "" {
				// The group's own spelling, with the loader's comm; the fallback
				// stands when nothing on the node is in this group any more.
				f.Label = label
			}
			f.Total = len(data.Maps)
			data.Maps = filtered
			if !hasLoaderChoice(choices, group) {
				// A group with no maps is not worth offering, but the one being
				// shown has to be in the list or the picker cannot say what is
				// selected - a stale link, or a loader that has since exited.
				choices = append(choices, loaderChoice{Group: group, Label: f.Label})
			}
		}
		data.MapLoaders = choices
		h.render(w, page, data)
		return
	}

	id, cerr := strconv.ParseUint(idStr, 10, 32)
	if cerr != nil {
		http.Error(w, "bad map id", http.StatusBadRequest)
		return
	}
	// The listing is already here, so the dump can name the maps its values
	// point at - a map-of-maps' slots - the way the programs page names the
	// maps a program references.
	data.MapsByID = mapsByID(data.Maps)
	typ := data.MapsByID[uint32(id)].GetType()
	if isProgArray(typ) {
		// A program array's slots are program ids, and this is the only page
		// under the maps tab that needs the programs: fetched for this dump
		// alone, and best-effort - a slot links by id whether or not the name
		// behind it could be read.
		progs, perr := client.ListPrograms(ctx, &pb.ListProgramsRequest{})
		if perr == nil {
			data.Programs = progs.GetPrograms()
			data.ProgramsByID = progsByID(data.Programs)
		}
	}
	dump, derr := client.DumpMap(ctx, &pb.DumpMapRequest{Id: uint32(id)})
	if derr != nil {
		data.Err = derr.Error()
	} else {
		data.Dump = &dumpView{
			ID:        uint32(id),
			Name:      mapName(data.Maps, uint32(id)),
			Entries:   dump.GetEntries(),
			Truncated: dump.GetTruncated(),
			OfMaps:    isMapOfMaps(typ),
			OfProgs:   isProgArray(typ),
			Indexed:   isIndexedSlots(typ),
		}
	}
	h.render(w, page, data)
}

func (h *Handlers) programs(w http.ResponseWriter, r *http.Request) {
	h.programList(w, r, "")
}

// programList renders the programs page, or one program's xlated listing.
// statsErr is set when the stats toggle that led here failed.
func (h *Handlers) programList(w http.ResponseWriter, r *http.Request, statsErr string) {
	// As in maps: one program's xlated listing gets its own page rather than
	// repeating the list it was opened from.
	idStr := r.PathValue("id")
	page := "programs"
	if idStr != "" {
		page = "progdump"
	}

	// ?loader=<group> narrows the list to one loader, which is how a programs
	// count on the loaders index gets clicked through; the value is that page's
	// group id, the same spelling its diagram URL and the other two filters
	// use. An xlated listing is one program, so the filter means nothing there
	// and is not read. As on the other list pages a malformed group is rejected
	// before any work is done for the page: unlike a program id, reading it
	// needs nothing from the node.
	var group, groupLabel string
	if idStr == "" {
		group = strings.TrimSpace(r.URL.Query().Get("loader"))
	}
	if group != "" {
		var ok bool
		if groupLabel, ok = parseLoaderGroup(group); !ok {
			http.Error(w, "bad loader group", http.StatusBadRequest)
			return
		}
	}

	node := r.PathValue("node")
	data := pageData{Node: node, Tab: "programs", StatsErr: statsErr}
	data.Nodes, _ = h.nodes()
	if group != "" {
		// Set before anything is fetched, so that a page that ends in an error
		// still says which loader was asked for: the heading is the only trace
		// left of the click that got here. The label and the total are filled
		// in below, once there is something to fill them in from.
		data.ProgFilter = &loaderFilter{Group: group, Label: groupLabel}
	}

	conn, err := h.dial(node)
	if err != nil {
		data.Err = err.Error()
		h.render(w, page, data)
		return
	}
	defer conn.Close()
	client := pb.NewBpfInspectorClient(conn)

	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	// Only the list shows CPU, and the sample costs the agent a second.
	list, err := client.ListPrograms(ctx, &pb.ListProgramsRequest{SampleCpu: idStr == ""})
	if err != nil {
		data.Err = err.Error()
		h.render(w, page, data)
		return
	}
	data.Programs = list.GetPrograms()
	data.Stats = list.GetStats()

	// Map metadata, for a map reference that should say which map it is - a
	// tooltip on the list's map-ref column, and on the map a dump's listing
	// loads - and for the grouping: a program nothing holds an fd to is credited
	// to the loader of the program array holding it in a tail-call slot, an edge
	// only the maps carry. Best-effort for the tooltips, but not under a filter:
	// without the maps every tail-call target groups as having no loader, and
	// the only honest page is then the error, not a list quietly missing the
	// programs that belong to the loader asked for.
	maps, merr := client.ListMaps(ctx, &pb.ListMapsRequest{})
	if merr != nil && group != "" {
		data.Err = merr.Error()
		data.Programs = nil
		h.render(w, page, data)
		return
	}
	data.Maps = maps.GetMaps()
	data.MapsByID = mapsByID(data.Maps)

	if idStr == "" {
		// Built from the unfiltered list, so the picker offers the same groups
		// whichever one is currently selected. Only when the maps were actually
		// read, as on the maps page: without them the tail-call targets all
		// group as having no loader, and offering that as a choice states
		// something about the node that is really just the failed fetch above.
		// (Under a filter merr has already returned.)
		var choices []loaderChoice
		if merr == nil {
			choices = programLoaderChoices(data.Programs, data.Maps, h.hiddenLoaders)
		}

		if f := data.ProgFilter; f != nil {
			filtered, label := filterProgramsByLoader(data.Programs, data.Maps, h.hiddenLoaders, group)
			if label != "" {
				// The group's own spelling, with the loader's comm; the fallback
				// stands when nothing on the node is in this group any more.
				f.Label = label
			}
			f.Total = len(data.Programs)
			data.Programs = filtered
			if !hasLoaderChoice(choices, group) {
				// A group with no programs is not worth offering, but the one
				// being shown has to be in the list or the picker cannot say
				// what is selected - a stale link, or a loader that has since
				// exited.
				choices = append(choices, loaderChoice{Group: group, Label: f.Label})
			}
		}
		data.ProgLoaders = choices
		// After the filter: a loader with no LSM programs has nothing to warn
		// about, whatever the node's LSMs are.
		data.LSMWarn = checkLSM(data.Programs, list.GetLsms(), list.GetLsmsNote())
		h.render(w, page, data)
		return
	}

	id, cerr := strconv.ParseUint(idStr, 10, 32)
	if cerr != nil {
		http.Error(w, "bad program id", http.StatusBadRequest)
		return
	}
	dump, derr := client.DumpProgram(ctx, &pb.DumpProgramRequest{Id: uint32(id)})
	if derr != nil {
		data.Err = derr.Error()
	} else {
		data.ProgDump = &progDumpView{
			ID:        uint32(id),
			Name:      progName(data.Programs, uint32(id)),
			Lines:     xlatedLines(dump.GetLines(), node, data.MapsByID),
			Available: dump.GetAvailable(),
			Note:      dump.GetNote(),
		}
	}
	h.render(w, page, data)
}

// links lists the BPF links on a node, like `bpftool link show`. ?loader=<group>
// narrows the list to one loader, which is how a links count on the loaders
// index gets clicked through; the value is that page's group id, so the group,
// its diagram URL and this filter all spell a loader the same way.
func (h *Handlers) links(w http.ResponseWriter, r *http.Request) {
	// A malformed group is rejected before any work is done for the page: unlike
	// a map or program id, reading it needs nothing from the node.
	group := strings.TrimSpace(r.URL.Query().Get("loader"))
	var groupLabel string
	if group != "" {
		var ok bool
		if groupLabel, ok = parseLoaderGroup(group); !ok {
			http.Error(w, "bad loader group", http.StatusBadRequest)
			return
		}
	}

	node := r.PathValue("node")
	data := pageData{Node: node, Tab: "links"}
	data.Nodes, _ = h.nodes()
	if group != "" {
		// Set before anything is fetched, so that a page that ends in an error
		// still says which loader was asked for: the heading is the only trace
		// left of the click that got here. The label and the total are filled
		// in below, once there is something to fill them in from.
		data.LinkFilter = &loaderFilter{Group: group, Label: groupLabel}
	}

	conn, err := h.dial(node)
	if err != nil {
		data.Err = err.Error()
		h.render(w, "links", data)
		return
	}
	defer conn.Close()
	client := pb.NewBpfInspectorClient(conn)

	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	list, err := client.ListLinks(ctx, &pb.ListLinksRequest{})
	if err != nil {
		data.Err = err.Error()
		h.render(w, "links", data)
		return
	}
	data.Links = list.GetLinks()

	// Program names label each link's prog in a tooltip - best-effort, except
	// under a loader filter: the programs are what the links are grouped by, so
	// without them the only honest page is the error, not every link on the node
	// listed under one loader's name.
	progs, perr := client.ListPrograms(ctx, &pb.ListProgramsRequest{})
	if perr != nil && group != "" {
		data.Err = perr.Error()
		data.Links = nil
		h.render(w, "links", data)
		return
	}
	data.Programs = progs.GetPrograms()

	// And the maps, on the same terms: a link follows its program's group, and a
	// program nothing holds an fd to is grouped by the program array holding it
	// in a tail-call slot - an edge only the maps carry.
	maps, merr := client.ListMaps(ctx, &pb.ListMapsRequest{})
	if merr != nil && group != "" {
		data.Err = merr.Error()
		data.Links = nil
		h.render(w, "links", data)
		return
	}
	data.Maps = maps.GetMaps()

	// Built from the unfiltered list, so the picker offers the same groups
	// whichever one is currently selected. Only when both fetches above
	// succeeded: without them links group as having no loader, and offering
	// that as a choice states something about the node that is really just the
	// failed fetch. (Under a filter both have already returned.)
	var choices []loaderChoice
	if perr == nil && merr == nil {
		choices = linkLoaderChoices(data.Programs, data.Links, data.Maps, h.hiddenLoaders)
	}

	if f := data.LinkFilter; f != nil {
		filtered, label := filterLinksByLoader(data.Programs, data.Links, data.Maps, h.hiddenLoaders, group)
		if label != "" {
			// The group's own spelling, with the loader's comm; the fallback
			// stands when nothing on the node is in this group any more.
			f.Label = label
		}
		f.Total = len(data.Links)
		data.Links = filtered
		if !hasLoaderChoice(choices, group) {
			// A group with no links is not worth offering, but the one being
			// shown has to be in the list or the picker cannot say what is
			// selected - a stale link, or a loader that has since exited.
			choices = append(choices, loaderChoice{Group: group, Label: f.Label})
		}
	}
	data.LinkLoaders = choices
	h.render(w, "links", data)
}

// loadersIndex lists the loaders on a node, each linking to its own diagram.
func (h *Handlers) loadersIndex(w http.ResponseWriter, r *http.Request) {
	node := r.PathValue("node")
	data := pageData{Node: node, Tab: "loaders"}
	data.Nodes, _ = h.nodes()

	progs, maps, links, err := h.fetchGraph(r, node)
	if err != nil {
		data.Err = err.Error()
		h.render(w, "loaders", data)
		return
	}
	groups, _ := groupByLoader(progs, maps, links, h.hiddenLoaders)
	data.Loaders, data.NoLoader = loaderRoster(groups)
	h.addLoaderResources(r, node, data.Loaders)
	h.render(w, "loaders", data)
}

// addLoaderResources fills in each loader's memory and CPU, in one call for the
// whole roster. Best-effort: the roster has already answered, and a row the
// agent says nothing about just shows dashes.
func (h *Handlers) addLoaderResources(r *http.Request, node string, loaders []loaderSummary) {
	pids := make([]uint32, 0, len(loaders))
	for _, l := range loaders {
		if l.PID != 0 {
			pids = append(pids, l.PID)
		}
	}
	if len(pids) == 0 {
		return
	}
	conn, err := h.dial(node)
	if err != nil {
		return
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	resp, err := pb.NewBpfInspectorClient(conn).GetProcessResources(ctx, &pb.GetProcessResourcesRequest{Pids: pids})
	if err != nil {
		return
	}
	for i := range loaders {
		loaders[i].Resources = resp.GetResources()[loaders[i].PID]
	}
}

// loaderGraph renders the dependency diagram for a single loader.
func (h *Handlers) loaderGraph(w http.ResponseWriter, r *http.Request) {
	node := r.PathValue("node")
	data := pageData{Node: node, Tab: "loaders"}
	data.Nodes, _ = h.nodes()

	progs, maps, links, err := h.fetchGraph(r, node)
	if err != nil {
		data.Err = err.Error()
		h.render(w, "loader", data)
		return
	}
	groups, mapByID := groupByLoader(progs, maps, links, h.hiddenLoaders)
	want := r.PathValue("group")
	for _, g := range groups {
		if g.ID == want {
			data.GraphHeading = loaderGroupHeading(g.Label)
			data.Mermaid = buildGroupMermaid(g, mapByID, node)
			h.render(w, "loader", data)
			return
		}
	}
	data.Err = "unknown loader group: " + want
	h.render(w, "loader", data)
}

// programGraph renders a diagram focused on a single program: its attaching
// links and the maps it references. It reuses the loader diagram page.
func (h *Handlers) programGraph(w http.ResponseWriter, r *http.Request) {
	node := r.PathValue("node")
	data := pageData{Node: node, Tab: "loaders"}
	data.Nodes, _ = h.nodes()

	id, cerr := strconv.ParseUint(r.PathValue("id"), 10, 32)
	if cerr != nil {
		http.Error(w, "bad program id", http.StatusBadRequest)
		return
	}

	progs, maps, links, err := h.fetchGraph(r, node)
	if err != nil {
		data.Err = err.Error()
		h.render(w, "loader", data)
		return
	}
	prog := findProg(progs, uint32(id))
	if prog == nil {
		data.Err = fmt.Sprintf("program %d not found", id)
		h.render(w, "loader", data)
		return
	}

	mapByID := map[uint32]*pb.MapInfo{}
	for _, m := range maps {
		mapByID[m.GetId()] = m
	}
	// What this program actually calls, which only its own instructions say: a
	// program array names every program in it and this one references the whole
	// table, so without this the page can say no more than "any of these".
	// Best-effort - the dump needs privilege the agent may not have, and an
	// index computed at runtime names no slot - and the table's own edges stay
	// underneath whatever it turns up.
	calls := h.fetchTailCalls(r, node, uint32(id))

	// Same shape as the diagram's own node label, and as the map page's heading.
	data.GraphHeading = progHeading(prog)
	data.Mermaid = buildGroupMermaid(programGroupData(prog, progs, links, calls), mapByID, node)
	h.render(w, "loader", data)
}

// mapGraph renders a diagram focused on a single map: the programs referencing
// it, the links attaching those programs, and the maps a map-of-maps slot joins
// it to. It reuses the loader diagram page.
func (h *Handlers) mapGraph(w http.ResponseWriter, r *http.Request) {
	node := r.PathValue("node")
	data := pageData{Node: node, Tab: "loaders"}
	data.Nodes, _ = h.nodes()

	id, cerr := strconv.ParseUint(r.PathValue("id"), 10, 32)
	if cerr != nil {
		http.Error(w, "bad map id", http.StatusBadRequest)
		return
	}

	progs, maps, links, err := h.fetchGraph(r, node)
	if err != nil {
		data.Err = err.Error()
		h.render(w, "loader", data)
		return
	}
	mapByID := map[uint32]*pb.MapInfo{}
	for _, m := range maps {
		mapByID[m.GetId()] = m
	}
	m, ok := mapByID[uint32(id)]
	if !ok {
		data.Err = fmt.Sprintf("map %d not found", id)
		h.render(w, "loader", data)
		return
	}
	data.GraphHeading = mapHeading(m.GetId(), m)
	data.Mermaid = buildGroupMermaid(mapGroupData(uint32(id), progs, maps, links), mapByID, node)
	h.render(w, "loader", data)
}

// fetchTailCalls asks the node where one program tail-calls. Best-effort: the
// diagram is worth drawing without it, so every failure - no agent, no
// privilege for an xlated dump, a program that went away - returns no calls
// rather than an error. It is a dump of one program, so it stays on the pages
// about one program; a diagram of a whole loader would be one of these per
// program on it.
func (h *Handlers) fetchTailCalls(r *http.Request, node string, id uint32) []*pb.TailCall {
	conn, err := h.dial(node)
	if err != nil {
		return nil
	}
	defer conn.Close()

	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	dump, err := pb.NewBpfInspectorClient(conn).DumpProgram(ctx, &pb.DumpProgramRequest{Id: id})
	if err != nil {
		return nil
	}
	return dump.GetTailCalls()
}

// fetchGraph dials the node's agent and returns its programs/maps/links.
// Programs are required; maps and links are best-effort.
func (h *Handlers) fetchGraph(r *http.Request, node string) ([]*pb.ProgramInfo, []*pb.MapInfo, []*pb.LinkInfo, error) {
	conn, err := h.dial(node)
	if err != nil {
		return nil, nil, nil, err
	}
	defer conn.Close()
	client := pb.NewBpfInspectorClient(conn)

	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	progs, err := client.ListPrograms(ctx, &pb.ListProgramsRequest{})
	if err != nil {
		return nil, nil, nil, err
	}
	var maps []*pb.MapInfo
	if ml, merr := client.ListMaps(ctx, &pb.ListMapsRequest{}); merr == nil {
		maps = ml.GetMaps()
	}
	var links []*pb.LinkInfo
	if ll, lerr := client.ListLinks(ctx, &pb.ListLinksRequest{}); lerr == nil {
		links = ll.GetLinks()
	}
	return progs.GetPrograms(), maps, links, nil
}

func findProg(progs []*pb.ProgramInfo, id uint32) *pb.ProgramInfo {
	for _, p := range progs {
		if p.GetId() == id {
			return p
		}
	}
	return nil
}

// nodes returns the sorted node names of discovered agents. The sort is this
// function's: the Kubernetes discoverer returns one endpoint per agent pod in
// whatever order the API listed the pods, which is by pod name - a generated
// suffix - and so is neither node order nor stable between calls. The picker
// would reshuffle on every page load, and "the first node" the index opens
// would be a different one each time.
func (h *Handlers) nodes() ([]string, error) {
	eps, err := h.disc.Endpoints()
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(eps))
	for _, e := range eps {
		names = append(names, e.Node)
	}
	sort.Strings(names)
	return names, nil
}

// dial opens a gRPC connection to the agent on the named node. Transport is
// plaintext within the cluster (see the mTLS follow-up in README.md).
func (h *Handlers) dial(node string) (*grpc.ClientConn, error) {
	eps, err := h.disc.Endpoints()
	if err != nil {
		return nil, err
	}
	for _, e := range eps {
		if e.Node == node {
			return grpc.NewClient(e.Addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
		}
	}
	return nil, &nodeNotFoundError{node}
}

func (h *Handlers) render(w http.ResponseWriter, page string, data pageData) {
	t, ok := h.pages[page]
	if !ok {
		http.Error(w, "unknown page", http.StatusInternalServerError)
		return
	}
	data.Title = pageTitle(page, data)
	data.Sub = subPages[page]
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := t.ExecuteTemplate(w, "layout", data); err != nil {
		log.Printf("render %s: %v", page, err)
	}
}

// subPages sit under a tab rather than being it: one map's contents, one
// program's instructions, one diagram. Their tab is the way back up, so it must
// not be painted as the page you are on.
var subPages = map[string]bool{"mapdump": true, "progdump": true, "loader": true}

// nodeLinkTitle names where a node button in the picker goes. Every tab is a
// view of something on the node - "maps on node-a" - except the node page under
// utils, which is the node itself; that wording would turn it into "utils on
// node-a" and lose what the button actually opens.
func nodeLinkTitle(tab, util, node string) string {
	if tab == "utils" && util == "node" {
		return node + " itself: kernel, cgroups, container runtime"
	}
	return tab + " on " + node
}

// tabClass marks one entry in the tab bar. The tab whose page you are on is
// "active" - inverse video, you are here. The tab a sub-page hangs under is
// "parent": marked, because that is the section you are in, but not inverse,
// because clicking it goes somewhere (up). Everything else is unmarked.
func tabClass(tab string, sub bool, name string) string {
	if tab != name {
		return ""
	}
	if sub {
		return "parent"
	}
	return "active"
}

// pageTitle builds the browser tab title, most specific part first: every action
// link opens its own tab, so a row of tabs all reading "bpf-explorer" cannot be
// navigated. Truncation eats the tail, which is why the object comes before the
// node and the node before the app name. Falls back to naming the view when the
// object is unknown - an error page - and to the bare app name on the index.
func pageTitle(page string, data pageData) string {
	// The list pages are named by their own tab: maps, programs, links, loaders,
	// tracelog.
	what := page
	switch page {
	case "index":
		what = ""
	case "tetragon":
		what = "tetragon policies"
	case "mapdump":
		what = "map dump"
		if d := data.Dump; d != nil {
			what = objectTitle("map", d.ID, d.Name) + " dump"
		}
	case "progdump":
		what = "prog xlated"
		if d := data.ProgDump; d != nil {
			what = objectTitle("prog", d.ID, d.Name) + " xlated"
		}
	case "loader":
		// The heading already names the subject: a loader, a program or a map.
		what = "graph"
		if h := data.GraphHeading.Text(); h != "" {
			what = h + " graph"
		}
	// Narrowed to one loader, a list page is about that loader, and a bookmark
	// or a history entry has to say which.
	case "links":
		if f := data.LinkFilter; f != nil {
			what = f.Label + " links"
		}
	case "maps":
		if f := data.MapFilter; f != nil {
			what = f.Label + " maps"
		}
	case "programs":
		if f := data.ProgFilter; f != nil {
			what = f.Label + " programs"
		}
	// A utility page is named by what was asked of it, so several of these tabs
	// can be told apart; by the utility itself when nothing has been asked yet.
	case "utilpid":
		what = "pid lookup"
		if l := data.PIDLookup; l != nil && l.PID != "" {
			what = "pid " + l.PID
		}
	case "utilinode":
		what = "inode lookup"
		if l := data.InodeLookup; l != nil && l.Inode != "" {
			what = "inode " + l.Inode
		}
	}

	parts := make([]string, 0, 3)
	if what != "" {
		parts = append(parts, what)
	}
	if data.Node != "" {
		parts = append(parts, data.Node)
	}
	return strings.Join(append(parts, "bpf-explorer"), " - ")
}

// objectTitle names one object for a tab title: "map 42: counters", or just
// "map 42" when it has no name (a .rodata section the agent could not name).
func objectTitle(kind string, id uint32, name string) string {
	if name == "" {
		return fmt.Sprintf("%s %d", kind, id)
	}
	return fmt.Sprintf("%s %d: %s", kind, id, name)
}

// isMapOfMaps reports whether a map type string - the agent's spelling of
// cilium's MapType, which is what bpftool calls array_of_maps/hash_of_maps -
// names a map whose values are inner map ids.
func isMapOfMaps(t string) bool {
	return t == "ArrayOfMaps" || t == "HashOfMaps"
}

// isProgArray reports whether a map type string names a program array, whose
// values are the program ids a tail call jumps to - what bpftool calls
// prog_array.
func isProgArray(t string) bool {
	return t == "ProgramArray"
}

// isIndexedSlots reports whether a map type string names a slot map addressed by
// array index rather than by a key of its own. Both kinds hold object ids, but
// only an array's key is a slot number: a HashOfMaps is a hash, and its keys are
// data the way any other hash's are.
func isIndexedSlots(t string) bool {
	return t == "ProgramArray" || t == "ArrayOfMaps"
}

// innerMapLabel names the map sitting in a map-of-maps slot the way every other
// object with an id is named here - a loader is comm(pid), so an inner map is
// name(id) rather than prose. A map the listing has no name for, or no row for
// at all (one created between the listing and the dump), keeps the shape with
// "map" standing in for the name: the id is what the slot holds either way, and
// a column of two spellings reads worse than a column of one.
func innerMapLabel(m *pb.MapInfo, id uint32) string {
	name := m.GetName()
	if name == "" {
		name = "map"
	}
	return fmt.Sprintf("%s(%d)", name, id)
}

// progLabel names the program sitting in a program array slot the way
// innerMapLabel names an inner map: name(id), with "prog" standing in when the
// listing has no name for it, or no row for it at all - a program loaded
// between the listing and the dump, or one the programs could not be read for.
func progLabel(p *pb.ProgramInfo, id uint32) string {
	name := p.GetName()
	if name == "" {
		name = "prog"
	}
	return fmt.Sprintf("%s(%d)", name, id)
}

func mapName(maps []*pb.MapInfo, id uint32) string {
	for _, m := range maps {
		if m.GetId() == id {
			return m.GetName()
		}
	}
	return ""
}

func progName(progs []*pb.ProgramInfo, id uint32) string {
	for _, p := range progs {
		if p.GetId() == id {
			return p.GetName()
		}
	}
	return ""
}

// progLoader returns "comm(pid)" for the loader of program id — its smallest
// holder PID, matching how the dependency graph picks a program's loader group.
// Returns "" when the program is unknown or has no holder (pinned/link-held).
func progLoader(progs []*pb.ProgramInfo, id uint32) string {
	for _, p := range progs {
		if p.GetId() != id {
			continue
		}
		best := loaderRef(p)
		if best == nil {
			return ""
		}
		return fmt.Sprintf("%s(%d)", best.GetComm(), best.GetPid())
	}
	return ""
}

// loaderRef picks the process treated as a program's loader: its smallest holder
// PID, the same choice the dependency graph makes. Returns nil when nothing
// holds an fd to the program.
func loaderRef(p *pb.ProgramInfo) *pb.ProcessRef {
	var best *pb.ProcessRef
	for _, r := range p.GetPids() {
		if best == nil || r.GetPid() < best.GetPid() {
			best = r
		}
	}
	return best
}

// mapLoaders infers the loaders of a map that nothing holds an fd to, from the
// programs referencing it: a loader closes a map's fd once the program is
// loaded (always so for .rodata/.bss, which loaders never keep), leaving the map
// alive on the program's kernel reference alone. Each entry reads
// "comm(pid) via prog <ids>", one per distinct loader, in program-id order.
//
// The referencing program is credited the way its own row credits it, so a map
// reached only through a tail-call target still names the loader at the end of
// the chain rather than falling through to "-": the maps are needed for that
// step and for nothing else here.
func mapLoaders(progs []*pb.ProgramInfo, maps []*pb.MapInfo, id uint32) []string {
	type loader struct {
		ref   *pb.ProcessRef
		progs []string
	}
	byPID := map[uint32]*loader{}
	var order []uint32

	for _, p := range progs {
		if !refsMap(p, id) {
			continue
		}
		ref := progLoaderRef(p, progs, maps)
		if ref == nil {
			continue // the referencing program has no loader either
		}
		l, ok := byPID[ref.GetPid()]
		if !ok {
			l = &loader{ref: ref}
			byPID[ref.GetPid()] = l
			order = append(order, ref.GetPid())
		}
		l.progs = append(l.progs, strconv.FormatUint(uint64(p.GetId()), 10))
	}

	out := make([]string, 0, len(order))
	for _, pid := range order {
		l := byPID[pid]
		out = append(out, fmt.Sprintf("%s(%d) via prog %s",
			l.ref.GetComm(), l.ref.GetPid(), strings.Join(l.progs, ", ")))
	}
	return out
}

// innerMapLoaders infers the loaders of an inner map - one sitting in a slot of
// an ArrayOfMaps/HashOfMaps - from the outer maps holding it. This is the last
// resort of the three, and the only route that reaches such a map at all: the
// loader inserts the inner map into the outer one and closes its fd, leaving
// nothing in /proc to hold it, no pin, and no program naming it in map_ids. The
// kernel keeps it alive on the outer map's slot alone, which is why `bpftool map
// show` prints no pids for it either.
//
// Each entry reads "comm(pid) via map <ids>", one per distinct loader, in
// outer-map-id order.
func innerMapLoaders(progs []*pb.ProgramInfo, maps []*pb.MapInfo, id uint32) []string {
	type loader struct {
		ref   *pb.ProcessRef
		outer []string
	}
	byPID := map[uint32]*loader{}
	var order []uint32

	for _, outer := range maps {
		if !holdsInner(outer, id) {
			continue
		}
		ref := outerLoaderRef(progs, outer)
		if ref == nil {
			continue // the outer map has no loader to inherit either
		}
		l, ok := byPID[ref.GetPid()]
		if !ok {
			l = &loader{ref: ref}
			byPID[ref.GetPid()] = l
			order = append(order, ref.GetPid())
		}
		l.outer = append(l.outer, strconv.FormatUint(uint64(outer.GetId()), 10))
	}

	out := make([]string, 0, len(order))
	for _, pid := range order {
		l := byPID[pid]
		out = append(out, fmt.Sprintf("%s(%d) via map %s",
			l.ref.GetComm(), l.ref.GetPid(), strings.Join(l.outer, ", ")))
	}
	return out
}

// progArrayLoaders infers the loaders of a program nothing holds an fd to, from
// the program arrays holding it in a slot. It is to a tail-call target what
// innerMapLoaders is to an inner map, and the only route that reaches one: the
// loader inserts the program into the tail-call table and closes its fd, and no
// link attaches it either - only the entry program of the chain keeps one. The
// kernel holds it on the array's slot alone, which is why `bpftool prog show`
// prints no pids for it either.
//
// Each entry reads "comm(pid) via map <ids>", one per distinct loader, in
// map-id order - the same spelling the maps page uses for an inner map.
func progArrayLoaders(progs []*pb.ProgramInfo, maps []*pb.MapInfo, id uint32) []string {
	type loader struct {
		ref    *pb.ProcessRef
		arrays []string
	}
	byPID := map[uint32]*loader{}
	var order []uint32

	for _, m := range maps {
		if !holdsProg(m, id) {
			continue
		}
		ref := outerLoaderRef(progs, m)
		if ref == nil {
			continue // the array has no loader to inherit either
		}
		l, ok := byPID[ref.GetPid()]
		if !ok {
			l = &loader{ref: ref}
			byPID[ref.GetPid()] = l
			order = append(order, ref.GetPid())
		}
		l.arrays = append(l.arrays, strconv.FormatUint(uint64(m.GetId()), 10))
	}

	out := make([]string, 0, len(order))
	for _, pid := range order {
		l := byPID[pid]
		out = append(out, fmt.Sprintf("%s(%d) via map %s",
			l.ref.GetComm(), l.ref.GetPid(), strings.Join(l.arrays, ", ")))
	}
	return out
}

// progLoaderRef picks the process a program is credited to: its own lowest
// holder, or - when nothing holds an fd to it - the loader of a program array
// holding it in a tail-call slot. One step of inheritance, the same two routes
// progGroups partitions by and progArrayLoaders spells out in the program's own
// Holders cell, so a map credited "via prog" never names a loader that
// program's row does not.
func progLoaderRef(p *pb.ProgramInfo, progs []*pb.ProgramInfo, maps []*pb.MapInfo) *pb.ProcessRef {
	if ref := loaderRef(p); ref != nil {
		return ref
	}
	var best *pb.ProcessRef
	for _, m := range maps {
		if !holdsProg(m, p.GetId()) {
			continue
		}
		if ref := outerLoaderRef(progs, m); ref != nil && (best == nil || ref.GetPid() < best.GetPid()) {
			best = ref
		}
	}
	return best
}

// holdsProg reports whether m has program id in one of its slots.
func holdsProg(m *pb.MapInfo, id uint32) bool {
	for _, pid := range m.GetProgIds() {
		if pid == id {
			return true
		}
	}
	return false
}

// outerLoaderRef picks the process a map holding other objects is credited to,
// so what sits in its slots can inherit it: the map's own lowest holder, or
// failing that the loader of a program referencing the map. Both routes are
// already what the Holders column shows for the map's own row, so an inner map
// or a tail-call target never names a loader that row does not.
func outerLoaderRef(progs []*pb.ProgramInfo, m *pb.MapInfo) *pb.ProcessRef {
	var best *pb.ProcessRef
	for _, r := range m.GetPids() {
		if best == nil || r.GetPid() < best.GetPid() {
			best = r
		}
	}
	if best != nil {
		return best
	}
	for _, p := range progs {
		if !refsMap(p, m.GetId()) {
			continue
		}
		if ref := loaderRef(p); ref != nil && (best == nil || ref.GetPid() < best.GetPid()) {
			best = ref
		}
	}
	return best
}

// holdsInner reports whether outer has id in one of its slots.
func holdsInner(outer *pb.MapInfo, id uint32) bool {
	for _, mid := range outer.GetInnerMapIds() {
		if mid == id {
			return true
		}
	}
	return false
}

func refsMap(p *pb.ProgramInfo, id uint32) bool {
	for _, mid := range p.GetMapIds() {
		if mid == id {
			return true
		}
	}
	return false
}

// refsAnyMap is that test over a set of maps, for a diagram built around more
// than one of them.
func refsAnyMap(p *pb.ProgramInfo, ids []uint32) bool {
	for _, id := range ids {
		if refsMap(p, id) {
			return true
		}
	}
	return false
}

type nodeNotFoundError struct{ node string }

func (e *nodeNotFoundError) Error() string { return "no agent for node " + e.node }
