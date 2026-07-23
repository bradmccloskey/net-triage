//go:build darwin

package collect

import (
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/bradmccloskey/net-triage/internal/parse"
	"github.com/bradmccloskey/net-triage/internal/report"
)

const tcpUnavailableNote = "macOS restricts TCP counters for non-admin users on this version"

func run(name string, args ...string) string {
	out, _ := exec.Command(name, args...).Output()
	return strings.TrimRight(string(out), "\n")
}

// ---------------------------------------------------------------------------
// device (port of collect_device)
// ---------------------------------------------------------------------------

func Device(r *report.Report) {
	osName := strings.TrimSpace(run("sw_vers", "-productName") + " " + run("sw_vers", "-productVersion"))
	r.Device.OS = report.Str(osName)
	r.Device.Build = report.Str(run("sw_vers", "-buildVersion"))
	r.Device.Hostname = report.Str(run("hostname", "-s"))
	r.Device.Username = report.Str(os.Getenv("USER"))

	if m := regexp.MustCompile(`sec = ([0-9]+)`).FindStringSubmatch(run("sysctl", "-n", "kern.boottime")); m != nil {
		if sec, err := strconv.ParseInt(m[1], 10, 64); err == nil {
			h, _ := strconv.ParseFloat(fmt.Sprintf("%.1f", time.Since(time.Unix(sec, 0)).Hours()), 64)
			r.Device.UptimeH = report.Num(h)
		}
	}
	r.Device.CPU = report.Str(run("sysctl", "-n", "machdep.cpu.brand_string"))
	loadFields := strings.Fields(run("sysctl", "-n", "vm.loadavg")) // "{ 1.23 1.45 1.60 }"
	if len(loadFields) >= 2 {
		if load1, err := strconv.ParseFloat(loadFields[1], 64); err == nil {
			pct := float64(int(100*load1/float64(runtime.NumCPU()) + 0.5))
			r.Device.CPULoadPct = report.Num(pct)
		}
	}
	if memBytes, err := strconv.ParseFloat(run("sysctl", "-n", "hw.memsize"), 64); err == nil {
		r.Device.MemTotalGB = report.Num(round1(memBytes / (1 << 30)))
	}
	pageSize, _ := strconv.ParseFloat(run("sysctl", "-n", "hw.pagesize"), 64)
	vmstat := run("vm_stat")
	free := vmstatPages(vmstat, "Pages free")
	inactive := vmstatPages(vmstat, "Pages inactive")
	if pageSize > 0 {
		r.Device.MemFreeGB = report.Num(round1((free + inactive) * pageSize / (1 << 30)))
	}
}

func vmstatPages(out, label string) float64 {
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, label) {
			flds := strings.Fields(line)
			v, _ := strconv.ParseFloat(strings.TrimSuffix(flds[len(flds)-1], "."), 64)
			return v
		}
	}
	return 0
}

// ---------------------------------------------------------------------------
// interface + Wi-Fi (port of collect_interface / finish_wifi)
// ---------------------------------------------------------------------------

func isVPNIface(name string) bool {
	return strings.HasPrefix(name, "utun") || strings.HasPrefix(name, "ipsec") || strings.HasPrefix(name, "ppp")
}

// Iface fills interface info and starts the slow system_profiler Wi-Fi sample
// in the background; call the returned join func before computing verdicts.
func Iface(r *report.Report) (join func()) {
	join = func() {}
	rget := run("route", "-n", "get", "default")
	ifName, gw := "", ""
	for _, line := range strings.Split(rget, "\n") {
		f := strings.Fields(line)
		if len(f) == 2 && f[0] == "interface:" {
			ifName = f[1]
		}
		if len(f) == 2 && f[0] == "gateway:" {
			gw = f[1]
		}
	}
	if ifName == "" {
		addErr(r, "interface", "no default route found")
		return
	}
	r.Interface.Active.Name = report.Str(ifName)
	r.Interface.Active.Gateway = report.Str(gw)
	r.Interface.Active.IP = report.Str(run("ipconfig", "getifaddr", ifName))
	mtuS, media := ifconfigInfo(ifName)
	if mtu, err := strconv.ParseFloat(mtuS, 64); err == nil {
		r.Interface.Active.MTU = report.Num(mtu)
	}
	r.Interface.Active.Media = report.Str(media)

	wifiDev := wifiDevice()
	r.Interface.Active.IsWiFi = wifiDev != "" && ifName == wifiDev
	r.Interface.Active.IsVPN = isVPNIface(ifName)

	// physical underlay when a tunnel owns the default route
	if r.Interface.Active.IsVPN {
		for _, line := range strings.Split(run("netstat", "-rn", "-f", "inet"), "\n") {
			f := strings.Fields(line)
			if len(f) < 3 || f[0] != "default" {
				continue
			}
			physIf := f[len(f)-1]
			if isVPNIface(physIf) {
				continue
			}
			r.Interface.Physical.Name = report.Str(physIf)
			r.Interface.Physical.Gateway = report.Str(f[1])
			r.Interface.Physical.IsWiFi = physIf == wifiDev
			r.Interface.Physical.IP = report.Str(run("ipconfig", "getifaddr", physIf))
			_, pMedia := ifconfigInfo(physIf)
			r.Interface.Physical.Media = report.Str(pMedia)
			break
		}
	}

	// all active interfaces
	var active []string
	cur := ""
	for _, line := range strings.Split(run("ifconfig", "-a"), "\n") {
		if len(line) > 0 && line[0] >= 'a' && line[0] <= 'z' {
			cur = strings.SplitN(line, ":", 2)[0]
		}
		if strings.Contains(line, "status: active") && cur != "" {
			active = append(active, cur)
		}
	}
	r.Interface.AllActive = report.Str(strings.Join(active, " "))

	// Wi-Fi physics: system_profiler is slow — sample in the background
	// (Phase 0 backgrounded it the same way)
	if wifiDev != "" {
		r.Interface.WiFi.Device = report.Str(wifiDev)
		ch := make(chan string, 1)
		go func() {
			out, _ := exec.Command("system_profiler", "SPAirPortDataType", "-detailLevel", "basic").Output()
			ch <- string(out)
		}()
		join = func() {
			select {
			case out := <-ch:
				finishWiFi(r, wifiDev, out)
			case <-time.After(20 * time.Second):
				addErr(r, "wifi", "system_profiler timed out")
			}
		}
	}
	return
}

func ifconfigInfo(ifName string) (mtu, media string) {
	for _, line := range strings.Split(run("ifconfig", ifName), "\n") {
		if i := strings.Index(line, "media: "); i >= 0 {
			media = line[i+len("media: "):]
		}
		flds := strings.Fields(line)
		for i, f := range flds {
			if f == "mtu" && i+1 < len(flds) {
				mtu = flds[i+1]
			}
		}
	}
	return
}

func wifiDevice() string {
	lines := strings.Split(run("networksetup", "-listallhardwareports"), "\n")
	for i, line := range lines {
		if (strings.Contains(line, "Hardware Port: Wi-Fi") || strings.Contains(line, "Hardware Port: AirPort")) && i+1 < len(lines) {
			f := strings.Fields(lines[i+1])
			if len(f) >= 2 {
				return f[1]
			}
		}
	}
	return ""
}

func finishWiFi(r *report.Report, wifiDev, profilerOut string) {
	a := parse.AirportInfo(profilerOut, wifiDev)
	if a.RSSI == "" && a.SSID == "" {
		return
	}
	ssid := a.SSID
	// SSID redacted on macOS 15+? try networksetup as fallback
	if ssid == "<redacted>" || ssid == "" {
		ns := run("networksetup", "-getairportnetwork", wifiDev)
		if i := strings.Index(ns, ": "); i >= 0 {
			ssid = ns[i+2:]
		}
	}
	if ssid == "<redacted>" {
		ssid = "(redacted by macOS)"
	}
	r.Interface.WiFi.SSID = report.Str(ssid)
	r.Interface.WiFi.PHY = report.Str(a.PHY)
	r.Interface.WiFi.Channel = report.Str(a.Channel)
	r.Interface.WiFi.Band = report.Str(a.Band)
	r.Interface.WiFi.Security = report.Str(a.Security)
	if v, err := strconv.ParseFloat(a.RSSI, 64); err == nil {
		r.Interface.WiFi.RSSIdBm = report.Num(v)
	}
	if v, err := strconv.ParseFloat(a.Noise, 64); err == nil {
		r.Interface.WiFi.NoiseDBm = report.Num(v)
	}
	if v, err := strconv.ParseFloat(a.TxRate, 64); err == nil {
		r.Interface.WiFi.TxRate = report.Num(v)
	}
}

// ---------------------------------------------------------------------------
// ipstack (port of collect_ipstack)
// ---------------------------------------------------------------------------

var reNameserver = regexp.MustCompile(`nameserver\[[0-9]+\] : ([0-9.]+)`)
var reV4Only = regexp.MustCompile(`^[0-9.]+$`)

func IPStack(r *report.Report) {
	seen := map[string]bool{}
	for _, m := range reNameserver.FindAllStringSubmatch(run("scutil", "--dns"), -1) {
		ip := m[1]
		if !reV4Only.MatchString(ip) || seen[ip] {
			continue
		}
		seen[ip] = true
		r.IPStack.DNSServers = append(r.IPStack.DNSServers, ip)
		if len(r.IPStack.DNSServers) == 3 {
			break
		}
	}

	pxy := run("scutil", "--proxy")
	if pxy == "" {
		pxy = run("scutil", "--proxies")
	}
	pval := func(key string) string {
		for _, line := range strings.Split(pxy, "\n") {
			f := strings.Fields(line)
			if len(f) >= 3 && f[0] == key {
				return f[2]
			}
		}
		return ""
	}
	r.IPStack.Proxy.HTTPEnabled = pval("HTTPEnable") == "1"
	r.IPStack.Proxy.HTTPSEnabled = pval("HTTPSEnable") == "1"
	server := pval("HTTPSProxy")
	if server == "" {
		server = pval("HTTPProxy")
	}
	r.IPStack.Proxy.Server = report.Str(server)
	r.IPStack.Proxy.PACEnabled = pval("ProxyAutoConfigEnable") == "1"
	r.IPStack.Proxy.PACURL = report.Str(pval("ProxyAutoConfigURLString"))

	// VPN context: configured services + tunnel interfaces present
	var svcs strings.Builder
	reQuoted := regexp.MustCompile(`"([^"]+)"`)
	for i, line := range strings.Split(run("scutil", "--nc", "list"), "\n") {
		if i == 0 {
			continue
		}
		status := ""
		if strings.Contains(line, "(Connected)") {
			status = "Connected"
		} else if strings.Contains(line, "(Disconnected)") {
			status = "Disconnected"
		}
		if m := reQuoted.FindStringSubmatch(line); m != nil {
			fmt.Fprintf(&svcs, "%s [%s]; ", m[1], status)
		}
	}
	r.IPStack.VPNServices = report.Str(strings.TrimSpace(svcs.String()))

	var tunnels []string
	for _, ifn := range strings.Fields(run("ifconfig", "-l")) {
		if isVPNIface(ifn) {
			tunnels = append(tunnels, ifn)
		}
	}
	r.IPStack.VPNTunnels = report.Str(strings.Join(tunnels, " "))
}

// ---------------------------------------------------------------------------
// ICMP + trace + TCP counters (exec, as Phase 0 did)
// ---------------------------------------------------------------------------

func pingHost(ip string, count int) parse.PingStats {
	cap := count/2 + 8
	out, _ := exec.Command("ping", "-c", strconv.Itoa(count), "-i", "0.2", "-t", strconv.Itoa(cap), ip).Output()
	return parse.Ping(string(out))
}

var rePingTime = regexp.MustCompile(`time=([0-9.]+)`)

func pingOnce(ip string, timeout time.Duration) (float64, bool) {
	secs := int(timeout.Seconds())
	if secs < 1 {
		secs = 1
	}
	out, _ := exec.Command("ping", "-c", "1", "-t", strconv.Itoa(secs), ip).Output()
	if m := rePingTime.FindStringSubmatch(string(out)); m != nil {
		if v, err := strconv.ParseFloat(m[1], 64); err == nil {
			return v, true
		}
	}
	return 0, false
}

func tracePath(ip string) []parse.TraceHop {
	out, _ := exec.Command("traceroute", "-n", "-q", "3", "-w", "1", "-m", "12", ip).Output()
	return parse.Traceroute(string(out))
}

func tcpSnapshot() parse.TCPCounters {
	return parse.NetstatTCP(run("netstat", "-s", "-p", "tcp"))
}
