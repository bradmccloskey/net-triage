//go:build windows

// Windows collectors. Context (device/adapters/routes/proxy) comes from ONE
// PowerShell -NoProfile call emitting JSON — same sources the Phase-0 Windows
// script used, but locale-proof. ICMP is native IcmpSendEcho (no admin, no
// localized ping.exe parsing). ⚠ Compiles + reviewed, but NOT yet validated
// on a real Windows machine.
package collect

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/bradmccloskey/net-triage/internal/parse"
	"github.com/bradmccloskey/net-triage/internal/report"
)

const tcpUnavailableNote = "TCP counters unavailable (netstat -s parse failed)"

func run(name string, args ...string) string {
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, _ := cmd.Output()
	return strings.TrimRight(string(out), "\r\n")
}

// ---------------------------------------------------------------------------
// one-shot PowerShell context blob
// ---------------------------------------------------------------------------

const psContextScript = `$ErrorActionPreference='SilentlyContinue'
$os  = Get-CimInstance Win32_OperatingSystem
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
[pscustomobject]@{
  os       = $os  | Select-Object Caption,BuildNumber,TotalVisibleMemorySize,FreePhysicalMemory,@{n='UpHours';e={[math]::Round(((Get-Date)-$_.LastBootUpTime).TotalHours,1)}}
  cpu      = $cpu | Select-Object Name,LoadPercentage
  routes   = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' | Sort-Object RouteMetric | Select-Object ifIndex,NextHop)
  adapters = @(Get-NetAdapter | Select-Object ifIndex,Name,InterfaceDescription,Status,LinkSpeed,PhysicalMediaType)
  ips      = @(Get-NetIPAddress -AddressFamily IPv4 | Select-Object ifIndex,IPAddress)
  mtus     = @(Get-NetIPInterface -AddressFamily IPv4 | Select-Object ifIndex,NlMtu)
  dns      = @(Get-DnsClientServerAddress -AddressFamily IPv4 | Select-Object InterfaceIndex,ServerAddresses)
  proxy    = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' | Select-Object ProxyEnable,ProxyServer,AutoConfigURL
} | ConvertTo-Json -Depth 4`

type winContext struct {
	OS struct {
		Caption                 string   `json:"Caption"`
		BuildNumber             string   `json:"BuildNumber"`
		TotalVisibleMemorySize  float64  `json:"TotalVisibleMemorySize"` // KB
		FreePhysicalMemory      float64  `json:"FreePhysicalMemory"`     // KB
		UpHours                 *float64 `json:"UpHours"`
	} `json:"os"`
	CPU struct {
		Name           string   `json:"Name"`
		LoadPercentage *float64 `json:"LoadPercentage"`
	} `json:"cpu"`
	Routes []struct {
		IfIndex int    `json:"ifIndex"`
		NextHop string `json:"NextHop"`
	} `json:"routes"`
	Adapters []struct {
		IfIndex               int    `json:"ifIndex"`
		Name                  string `json:"Name"`
		InterfaceDescription  string `json:"InterfaceDescription"`
		Status                string `json:"Status"`
		LinkSpeed             string `json:"LinkSpeed"`
		PhysicalMediaType     string `json:"PhysicalMediaType"`
	} `json:"adapters"`
	IPs []struct {
		IfIndex   int    `json:"ifIndex"`
		IPAddress string `json:"IPAddress"`
	} `json:"ips"`
	MTUs []struct {
		IfIndex int     `json:"ifIndex"`
		NlMtu   float64 `json:"NlMtu"`
	} `json:"mtus"`
	DNS []struct {
		InterfaceIndex  int      `json:"InterfaceIndex"`
		ServerAddresses []string `json:"ServerAddresses"`
	} `json:"dns"`
	Proxy struct {
		ProxyEnable   *float64 `json:"ProxyEnable"`
		ProxyServer   string   `json:"ProxyServer"`
		AutoConfigURL string   `json:"AutoConfigURL"`
	} `json:"proxy"`
}

var winCtx *winContext

var reVPNDesc = regexp.MustCompile(`(?i)anyconnect|cisco secure client|globalprotect|pangp|zscaler|warp|wireguard|tap-|openvpn|pulse|juniper|fortissl|forticlient|checkpoint|sonicwall`)

func loadWinContext(r *report.Report) *winContext {
	if winCtx != nil {
		return winCtx
	}
	out := run("powershell", "-NoProfile", "-NonInteractive", "-Command", psContextScript)
	var c winContext
	if err := json.Unmarshal([]byte(out), &c); err != nil {
		addErr(r, "context", "powershell context collection failed: "+truncate(err.Error(), 120))
		winCtx = &winContext{}
		return winCtx
	}
	winCtx = &c
	return winCtx
}

// ---------------------------------------------------------------------------
// device
// ---------------------------------------------------------------------------

func Device(r *report.Report) {
	c := loadWinContext(r)
	r.Device.OS = report.Str(c.OS.Caption)
	r.Device.Build = report.Str(c.OS.BuildNumber)
	host, _ := os.Hostname()
	r.Device.Hostname = report.Str(host)
	r.Device.Username = report.Str(os.Getenv("USERNAME"))
	r.Device.UptimeH = c.OS.UpHours
	r.Device.CPU = report.Str(c.CPU.Name)
	r.Device.CPULoadPct = c.CPU.LoadPercentage
	if c.OS.TotalVisibleMemorySize > 0 {
		r.Device.MemTotalGB = report.Num(round1(c.OS.TotalVisibleMemorySize / (1 << 20)))
		r.Device.MemFreeGB = report.Num(round1(c.OS.FreePhysicalMemory / (1 << 20)))
	}
}

// ---------------------------------------------------------------------------
// interface + Wi-Fi
// ---------------------------------------------------------------------------

func Iface(r *report.Report) (join func()) {
	join = func() {}
	c := loadWinContext(r)
	if len(c.Routes) == 0 {
		addErr(r, "interface", "no default route found")
		return
	}
	type adapterInfo struct {
		name, desc, link, media string
		isWiFi, isVPN           bool
		ip                      string
		mtu                     *float64
	}
	byIndex := func(idx int) *adapterInfo {
		a := &adapterInfo{}
		for _, ad := range c.Adapters {
			if ad.IfIndex == idx {
				a.name, a.desc, a.link = ad.Name, ad.InterfaceDescription, ad.LinkSpeed
				a.isWiFi = strings.Contains(ad.PhysicalMediaType, "802.11")
				a.isVPN = reVPNDesc.MatchString(ad.InterfaceDescription)
			}
		}
		for _, ip := range c.IPs {
			if ip.IfIndex == idx && a.ip == "" {
				a.ip = ip.IPAddress
			}
		}
		for _, m := range c.MTUs {
			if m.IfIndex == idx {
				v := m.NlMtu
				a.mtu = &v
			}
		}
		return a
	}

	act := byIndex(c.Routes[0].IfIndex)
	r.Interface.Active.Name = report.Str(act.name)
	r.Interface.Active.IP = report.Str(act.ip)
	r.Interface.Active.Gateway = report.Str(c.Routes[0].NextHop)
	r.Interface.Active.Media = report.Str(act.link)
	r.Interface.Active.MTU = act.mtu
	r.Interface.Active.IsWiFi = act.isWiFi
	r.Interface.Active.IsVPN = act.isVPN

	if act.isVPN {
		for _, rt := range c.Routes[1:] {
			p := byIndex(rt.IfIndex)
			if p.isVPN || p.name == "" {
				continue
			}
			r.Interface.Physical.Name = report.Str(p.name)
			r.Interface.Physical.IP = report.Str(p.ip)
			r.Interface.Physical.Gateway = report.Str(rt.NextHop)
			r.Interface.Physical.Media = report.Str(p.link)
			r.Interface.Physical.IsWiFi = p.isWiFi
			break
		}
	}

	var up []string
	for _, ad := range c.Adapters {
		if ad.Status == "Up" {
			up = append(up, ad.Name)
		}
	}
	r.Interface.AllActive = report.Str(strings.Join(up, " "))

	// Wi-Fi details via netsh (backgrounded like the mac system_profiler leg)
	ch := make(chan string, 1)
	go func() { ch <- run("netsh", "wlan", "show", "interfaces") }()
	join = func() {
		select {
		case out := <-ch:
			w := parse.NetshWlanInfo(out)
			if !w.Connected {
				return
			}
			wifiDev := "Wi-Fi"
			for _, ad := range c.Adapters {
				if strings.Contains(ad.PhysicalMediaType, "802.11") {
					wifiDev = ad.Name
					break
				}
			}
			r.Interface.WiFi.Device = report.Str(wifiDev)
			r.Interface.WiFi.SSID = report.Str(w.SSID)
			r.Interface.WiFi.PHY = report.Str(w.PHY)
			r.Interface.WiFi.Channel = report.Str(w.Channel)
			r.Interface.WiFi.Band = report.Str(w.Band)
			r.Interface.WiFi.Security = report.Str(w.Security)
			r.Interface.WiFi.TxRate = w.TxMbps
			if w.SignalPct != nil {
				// approximate dBm from signal quality % (Phase-0 Windows conversion)
				r.Interface.WiFi.RSSIdBm = report.Num(parse.SignalPctToDBm(*w.SignalPct))
			}
		case <-time.After(15 * time.Second):
			addErr(r, "wifi", "netsh wlan timed out")
		}
	}
	return
}

// ---------------------------------------------------------------------------
// ipstack
// ---------------------------------------------------------------------------

func IPStack(r *report.Report) {
	c := loadWinContext(r)
	seen := map[string]bool{}
	// prefer the active route's interface DNS servers first
	order := []int{}
	if len(c.Routes) > 0 {
		order = append(order, c.Routes[0].IfIndex)
	}
	for _, d := range c.DNS {
		order = append(order, d.InterfaceIndex)
	}
	for _, idx := range order {
		for _, d := range c.DNS {
			if d.InterfaceIndex != idx {
				continue
			}
			for _, s := range d.ServerAddresses {
				if !seen[s] && net.ParseIP(s) != nil && strings.Count(s, ":") == 0 {
					seen[s] = true
					r.IPStack.DNSServers = append(r.IPStack.DNSServers, s)
				}
				if len(r.IPStack.DNSServers) == 3 {
					break
				}
			}
		}
		if len(r.IPStack.DNSServers) == 3 {
			break
		}
	}

	enabled := c.Proxy.ProxyEnable != nil && *c.Proxy.ProxyEnable != 0
	r.IPStack.Proxy.HTTPEnabled = enabled
	r.IPStack.Proxy.HTTPSEnabled = enabled
	r.IPStack.Proxy.Server = report.Str(c.Proxy.ProxyServer)
	r.IPStack.Proxy.PACEnabled = c.Proxy.AutoConfigURL != ""
	r.IPStack.Proxy.PACURL = report.Str(c.Proxy.AutoConfigURL)

	var svcs strings.Builder
	var tunnels []string
	for _, ad := range c.Adapters {
		if reVPNDesc.MatchString(ad.InterfaceDescription) {
			fmt.Fprintf(&svcs, "%s [%s]; ", ad.InterfaceDescription, statusWord(ad.Status))
			tunnels = append(tunnels, ad.Name)
		}
	}
	r.IPStack.VPNServices = report.Str(strings.TrimSpace(svcs.String()))
	r.IPStack.VPNTunnels = report.Str(strings.Join(tunnels, " "))
}

func statusWord(s string) string {
	if s == "Up" {
		return "Connected"
	}
	return "Disconnected"
}

// ---------------------------------------------------------------------------
// ICMP via IcmpSendEcho (unprivileged, locale-proof)
// ---------------------------------------------------------------------------

var (
	modiphlpapi         = windows.NewLazySystemDLL("iphlpapi.dll")
	procIcmpCreateFile  = modiphlpapi.NewProc("IcmpCreateFile")
	procIcmpCloseHandle = modiphlpapi.NewProc("IcmpCloseHandle")
	procIcmpSendEcho    = modiphlpapi.NewProc("IcmpSendEcho")
)

// icmpEchoReply mirrors ICMP_ECHO_REPLY (x64 layout, 40 bytes).
type icmpEchoReply struct {
	Address       uint32
	Status        uint32
	RoundTripTime uint32
	DataSize      uint16
	Reserved      uint16
	DataPointer   uintptr
	OptionsTTL    uint8
	OptionsTOS    uint8
	OptionsFlags  uint8
	OptionsSize   uint8
	OptionsData   uintptr
}

// icmpEcho sends one echo; returns RTT ms and success.
func icmpEcho(ipv4 net.IP, timeoutMs uint32) (float64, bool) {
	handle, _, _ := procIcmpCreateFile.Call()
	if handle == uintptr(windows.InvalidHandle) || handle == 0 {
		return 0, false
	}
	defer procIcmpCloseHandle.Call(handle)

	addr := uint32(ipv4[0]) | uint32(ipv4[1])<<8 | uint32(ipv4[2])<<16 | uint32(ipv4[3])<<24
	payload := []byte("net-triage echo payload 32bytes!")
	replyBuf := make([]byte, unsafe.Sizeof(icmpEchoReply{})+uintptr(len(payload))+8)

	n, _, _ := procIcmpSendEcho.Call(handle, uintptr(addr),
		uintptr(unsafe.Pointer(&payload[0])), uintptr(len(payload)),
		0, uintptr(unsafe.Pointer(&replyBuf[0])), uintptr(len(replyBuf)),
		uintptr(timeoutMs))
	if n == 0 {
		return 0, false
	}
	reply := (*icmpEchoReply)(unsafe.Pointer(&replyBuf[0]))
	if reply.Status != 0 { // IP_SUCCESS
		return 0, false
	}
	return float64(reply.RoundTripTime), true
}

func pingHost(ip string, count int) parse.PingStats {
	var st parse.PingStats
	v4 := net.ParseIP(ip).To4()
	if v4 == nil {
		return st
	}
	var rtts []float64
	for i := 0; i < count; i++ {
		if ms, ok := icmpEcho(v4, 1000); ok {
			rtts = append(rtts, ms)
		}
		time.Sleep(200 * time.Millisecond)
	}
	sent := float64(count)
	recv := float64(len(rtts))
	loss := round1(100 * (sent - recv) / sent)
	st.Sent, st.Recv, st.Loss = &sent, &recv, &loss
	if len(rtts) > 0 {
		mn, mx, sum := rtts[0], rtts[0], 0.0
		for _, v := range rtts {
			if v < mn {
				mn = v
			}
			if v > mx {
				mx = v
			}
			sum += v
		}
		av := round1(sum / recv)
		st.Min, st.Avg, st.Max = &mn, &av, &mx
	}
	st.Jitter = parse.JitterOf(rtts)
	return st
}

func pingOnce(ip string, timeout time.Duration) (float64, bool) {
	v4 := net.ParseIP(ip).To4()
	if v4 == nil {
		return 0, false
	}
	return icmpEcho(v4, uint32(timeout.Milliseconds()))
}

// ---------------------------------------------------------------------------
// path + TCP counters
// ---------------------------------------------------------------------------

func tracePath(ip string) []parse.TraceHop {
	return parse.Tracert(run("tracert", "-d", "-h", "12", "-w", "1000", ip))
}

func tcpSnapshot() parse.TCPCounters {
	return parse.NetstatTCPWin(run("netstat", "-s"))
}
