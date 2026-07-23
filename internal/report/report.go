// Package report defines the Phase-1 JSON report shape.
//
// CONTRACT: field names follow the Phase-0 macOS edition (nettriage.sh v0.1.2)
// exactly — do not rename or remove fields, extend only. The Windows Phase-0
// script used slightly different nesting in dns/appresponse/tcpstats; Phase 1
// unifies both platforms on this (mac) shape. The collector accepts both.
package report

import "encoding/json"

type Report struct {
	Meta        Meta        `json:"meta"`
	Intake      Intake      `json:"intake"`
	Device      Device      `json:"device"`
	Interface   Interface   `json:"interface"`
	IPStack     IPStack     `json:"ipstack"`
	Pings       Pings       `json:"pings"`
	DNS         DNS         `json:"dns"`
	Path        Path        `json:"path"`
	AppResponse AppResponse `json:"appresponse"`
	Throughput  Throughput  `json:"throughput"`
	TCPStats    TCPStats    `json:"tcpstats"`
	Verdicts    Verdicts    `json:"verdicts"`
	Errors      []string    `json:"errors"`
}

type Meta struct {
	Tool      string   `json:"tool"`
	Version   string   `json:"version"`
	RunCode   string   `json:"run_code"`
	StartUTC  string   `json:"start_utc"`
	StartLoc  string   `json:"start_local"`
	PingCount int      `json:"ping_count"`
	TargetIP  *string  `json:"target_ip"`
	Duration  *float64 `json:"duration_s"`
	// Phase-1 extensions
	Platform string `json:"platform,omitempty"`
	Arch     string `json:"arch,omitempty"`
}

type Intake struct {
	TargetRaw      *string `json:"target_raw"`
	Symptom        *string `json:"symptom"`
	Description    *string `json:"description"`
	OthersAffected *string `json:"others_affected"`
}

type Device struct {
	OS         *string  `json:"os"`
	Build      *string  `json:"build"`
	Hostname   *string  `json:"hostname"`
	Username   *string  `json:"username"`
	UptimeH    *float64 `json:"uptime_hours"`
	CPU        *string  `json:"cpu"`
	CPULoadPct *float64 `json:"cpu_load_pct"`
	MemTotalGB *float64 `json:"mem_total_gb"`
	MemFreeGB  *float64 `json:"mem_free_gb"`
}

type Interface struct {
	Active    ActiveIface   `json:"active"`
	Physical  PhysicalIface `json:"physical"`
	WiFi      WiFi          `json:"wifi"`
	AllActive *string       `json:"all_active"`
}

type ActiveIface struct {
	Name    *string  `json:"name"`
	IP      *string  `json:"ip"`
	Gateway *string  `json:"gateway"`
	Media   *string  `json:"media"`
	MTU     *float64 `json:"mtu"`
	IsWiFi  bool     `json:"is_wifi"`
	IsVPN   bool     `json:"is_vpn"`
}

type PhysicalIface struct {
	Name    *string `json:"name"`
	IP      *string `json:"ip"`
	Gateway *string `json:"gateway"`
	Media   *string `json:"media"`
	IsWiFi  bool    `json:"is_wifi"`
}

type WiFi struct {
	Device   *string  `json:"device"`
	SSID     *string  `json:"ssid"`
	PHY      *string  `json:"phy"`
	Channel  *string  `json:"channel"`
	Band     *string  `json:"band"`
	RSSIdBm  *float64 `json:"rssi_dbm"`
	NoiseDBm *float64 `json:"noise_dbm"`
	TxRate   *float64 `json:"tx_rate"`
	Security *string  `json:"security"`
}

type IPStack struct {
	DNSServers  []string `json:"dns_servers"`
	Proxy       Proxy    `json:"proxy"`
	VPNServices *string  `json:"vpn_services"`
	VPNTunnels  *string  `json:"vpn_tunnels"`
}

type Proxy struct {
	HTTPEnabled  bool    `json:"http_enabled"`
	HTTPSEnabled bool    `json:"https_enabled"`
	Server       *string `json:"server"`
	PACEnabled   bool    `json:"pac_enabled"`
	PACURL       *string `json:"pac_url"`
}

// Pings preserves the Phase-0 key set and order. Only keys that were
// attempted appear in the JSON.
type Pings struct {
	Gateway         *PingEntry `json:"gateway,omitempty"`
	GatewayPhysical *PingEntry `json:"gateway_physical,omitempty"`
	DNS1            *PingEntry `json:"dns1,omitempty"`
	DNS2            *PingEntry `json:"dns2,omitempty"`
	Target          *PingEntry `json:"target,omitempty"`
	Internet8888    *PingEntry `json:"internet_8888,omitempty"`
	Internet1111    *PingEntry `json:"internet_1111,omitempty"`
}

// PingEntry has three Phase-0 shapes: {ip, same_as}, {ip, untestable:true},
// or full stats. MarshalJSON reproduces exactly one of them.
type PingEntry struct {
	IP         *string
	SameAs     string // non-empty -> dedupe reference shape
	Untestable bool
	Measured   bool // true -> full-stats shape (even if individual stats are null)
	Sent       *float64
	Received   *float64
	LossPct    *float64
	MinMs      *float64
	AvgMs      *float64
	MaxMs      *float64
	JitterMs   *float64
}

func (p PingEntry) MarshalJSON() ([]byte, error) {
	if p.SameAs != "" {
		return json.Marshal(struct {
			IP     *string `json:"ip"`
			SameAs string  `json:"same_as"`
		}{p.IP, p.SameAs})
	}
	if p.Untestable {
		return json.Marshal(struct {
			IP         *string `json:"ip"`
			Untestable bool    `json:"untestable"`
		}{p.IP, true})
	}
	return json.Marshal(struct {
		IP       *string  `json:"ip"`
		Sent     *float64 `json:"sent"`
		Received *float64 `json:"received"`
		LossPct  *float64 `json:"loss_pct"`
		MinMs    *float64 `json:"min_ms"`
		AvgMs    *float64 `json:"avg_ms"`
		MaxMs    *float64 `json:"max_ms"`
		JitterMs *float64 `json:"jitter_ms"`
	}{p.IP, p.Sent, p.Received, p.LossPct, p.MinMs, p.AvgMs, p.MaxMs, p.JitterMs})
}

type DNS struct {
	TargetSkipped bool        `json:"target_skipped"`
	Lookups       []DNSLookup `json:"lookups"`
}

type DNSLookup struct {
	Slot   string   `json:"slot"` // "target" | "control"
	Server *string  `json:"server"`
	Ms     *float64 `json:"ms"`
	OK     bool     `json:"ok"`
	Answer *string  `json:"answer"`
}

type Path struct {
	ReachedTarget bool  `json:"reached_target"`
	Hops          []Hop `json:"hops"`
}

type Hop struct {
	Hop      *float64 `json:"hop"`
	IP       *string  `json:"ip"`
	Sent     *float64 `json:"sent"`
	Received *float64 `json:"received"`
	LossPct  *float64 `json:"loss_pct"`
	AvgMs    *float64 `json:"avg_ms"`
}

type AppResponse struct {
	Target  *AppTiming `json:"target"`
	Control *AppTiming `json:"control"`
}

type AppTiming struct {
	TCPMs      *float64 `json:"tcp_ms"`
	TLSMs      *float64 `json:"tls_ms"`
	TTFBMs     *float64 `json:"ttfb_ms"`
	TotalMs    *float64 `json:"total_ms"`
	HTTPStatus *float64 `json:"http_status"`
}

// Throughput marshals as {"skipped": true} when Skipped, else the full object.
type Throughput struct {
	Skipped          bool
	Endpoint         *string
	DownloadMbps     *float64
	UploadMbps       *float64
	IdleGwMs         *float64
	LoadedGwMs       *float64
	IdleInetMs       *float64
	LoadedInetMs     *float64
	BufferbloatGrade *string
	Error            *string
}

func (t Throughput) MarshalJSON() ([]byte, error) {
	if t.Skipped {
		return []byte(`{ "skipped": true }`), nil
	}
	return json.Marshal(struct {
		Endpoint         *string  `json:"endpoint"`
		DownloadMbps     *float64 `json:"download_mbps"`
		UploadMbps       *float64 `json:"upload_mbps"`
		IdleGwMs         *float64 `json:"idle_gw_ms"`
		LoadedGwMs       *float64 `json:"loaded_gw_ms"`
		IdleInetMs       *float64 `json:"idle_inet_ms"`
		LoadedInetMs     *float64 `json:"loaded_inet_ms"`
		BufferbloatGrade *string  `json:"bufferbloat_grade"`
		Error            *string  `json:"error"`
	}{t.Endpoint, t.DownloadMbps, t.UploadMbps, t.IdleGwMs, t.LoadedGwMs,
		t.IdleInetMs, t.LoadedInetMs, t.BufferbloatGrade, t.Error})
}

// TCPStats keeps the Phase-0 mac pipe-string deltas ("sent|retrans|bad_conn|resets|retrans_pct").
type TCPStats struct {
	Available  bool
	IdleDelta  string
	LoadDelta  string
	TotalDelta string
	Note       string
}

func (t TCPStats) MarshalJSON() ([]byte, error) {
	if !t.Available {
		return json.Marshal(struct {
			Available bool   `json:"available"`
			Note      string `json:"note"`
		}{false, t.Note})
	}
	return json.Marshal(struct {
		Available  bool   `json:"available"`
		IdleDelta  string `json:"idle_delta"`
		LoadDelta  string `json:"load_delta"`
		TotalDelta string `json:"total_delta"`
		Format     string `json:"format"`
	}{true, t.IdleDelta, t.LoadDelta, t.TotalDelta, "sent|retrans|bad_conn|resets|retrans_pct"})
}

type Verdicts struct {
	Headline string        `json:"headline"`
	Items    []VerdictItem `json:"items"`
}

type VerdictItem struct {
	Layer    string `json:"layer"`
	Status   string `json:"status"` // PASS WARN FAIL INFO UNTESTED
	Evidence string `json:"evidence"`
}

// Helpers for pointer fields: empty string / unset numeric -> null in JSON,
// mirroring Phase-0 jstr/jnum.
func Str(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func Num(f float64) *float64 { return &f }
