package verdict

import (
	"strings"
	"testing"

	"github.com/bradmccloskey/net-triage/internal/report"
)

// Synthetic fixture builders (Phase-0 replay-fixture pattern — no real runs).

func np(v float64) *float64 { return &v }
func sp(s string) *string   { return &s }

func pingOK(ip string, loss, avg, jitter float64) *report.PingEntry {
	return &report.PingEntry{IP: sp(ip), Measured: true,
		Sent: np(20), Received: np(20 * (100 - loss) / 100), LossPct: np(loss),
		MinMs: np(avg - 1), AvgMs: np(avg), MaxMs: np(avg + 1), JitterMs: np(jitter)}
}

func pingDead(ip string) *report.PingEntry {
	return &report.PingEntry{IP: sp(ip), Measured: true, Sent: np(20), Received: np(0), LossPct: np(100)}
}

// baseReport: healthy wired capture that yields an all-clean verdict set.
func baseReport() *report.Report {
	r := &report.Report{}
	r.Interface.Active = report.ActiveIface{Name: sp("en0"), Media: sp("1000baseT <full-duplex>")}
	r.Pings.Gateway = pingOK("192.168.1.1", 0, 1.2, 0.3)
	r.Pings.DNS1 = &report.PingEntry{IP: sp("192.168.1.1"), SameAs: "gateway"}
	r.Pings.Internet1111 = pingOK("1.1.1.1", 0, 12.5, 1.1)
	r.Pings.Target = pingOK("203.0.113.10", 0, 30, 2.0)
	r.DNS.Lookups = []report.DNSLookup{
		{Slot: "target", Server: sp("192.168.1.1"), Ms: np(25), OK: true, Answer: sp("203.0.113.10")},
		{Slot: "control", Server: sp("192.168.1.1"), Ms: np(18), OK: true, Answer: sp("198.51.100.5")},
	}
	r.Path.ReachedTarget = true
	r.Path.Hops = []report.Hop{
		{Hop: np(1), IP: sp("192.168.1.1"), LossPct: np(0), AvgMs: np(1.2)},
		{Hop: np(2), IP: sp("203.0.113.10"), LossPct: np(0), AvgMs: np(30)},
	}
	r.AppResponse.Target = &report.AppTiming{TCPMs: np(35), TLSMs: np(60), TTFBMs: np(120), TotalMs: np(300), HTTPStatus: np(200)}
	r.Throughput = report.Throughput{
		DownloadMbps: np(480), UploadMbps: np(35),
		IdleInetMs: np(12.5), LoadedInetMs: np(15), BufferbloatGrade: sp("A"),
	}
	r.TCPStats = report.TCPStats{Available: true, IdleDelta: "5000|10|0|2|0.20", LoadDelta: "90000|500|0|1|0.56", TotalDelta: "95000|510|0|3|0.54"}
	return r
}

func find(v report.Verdicts, layer string) *report.VerdictItem {
	for i := range v.Items {
		if v.Items[i].Layer == layer {
			return &v.Items[i]
		}
	}
	return nil
}

func expect(t *testing.T, v report.Verdicts, layer, status, evidenceFrag string) {
	t.Helper()
	it := find(v, layer)
	if it == nil {
		t.Fatalf("no %q verdict in %+v", layer, v.Items)
	}
	if it.Status != status {
		t.Errorf("%s status = %s, want %s (%s)", layer, it.Status, status, it.Evidence)
	}
	if !strings.Contains(it.Evidence, evidenceFrag) {
		t.Errorf("%s evidence = %q, want fragment %q", layer, it.Evidence, evidenceFrag)
	}
}

func TestCleanRun(t *testing.T) {
	v := Compute(baseReport())
	expect(t, v, "access_layer", "PASS", "gateway clean")
	expect(t, v, "dns", "PASS", "resolution ok")
	expect(t, v, "wan_path", "PASS", "path clean over 2 hops")
	expect(t, v, "app_response", "PASS", "connect 35 ms")
	expect(t, v, "throughput", "PASS", "download 480 Mbps")
	if v.Headline != CleanHeadline {
		t.Errorf("headline = %q", v.Headline)
	}
	for _, bad := range []string{"wifi", "local_link", "middlebox", "server_side", "bufferbloat", "tcp_health", "vpn", "device"} {
		if find(v, bad) != nil {
			t.Errorf("unexpected %q verdict on clean wired run", bad)
		}
	}
}

func TestWifiRules(t *testing.T) {
	r := baseReport()
	r.Interface.Active = report.ActiveIface{Name: sp("en1"), IsWiFi: true}
	r.Interface.WiFi = report.WiFi{Device: sp("en1"), SSID: sp("HomeNet"), Channel: sp("37"), Band: sp("6GHz"), RSSIdBm: np(-75), TxRate: np(400)}
	v := Compute(r)
	expect(t, v, "wifi", "WARN", "weak Wi-Fi signal -75 dBm (ch 37 6GHz)")
	if !strings.HasPrefix(v.Headline, "MOST LIKELY: WIFI") {
		t.Errorf("headline = %q", v.Headline)
	}

	r.Interface.WiFi.RSSIdBm = np(-58)
	v = Compute(r)
	expect(t, v, "wifi", "PASS", "Wi-Fi signal -58 dBm, ch 37 6GHz, TX 400 Mbps")

	// associated but not the active path (wired dock)
	r2 := baseReport()
	r2.Interface.WiFi = report.WiFi{Device: sp("en1"), RSSIdBm: np(-58)}
	v = Compute(r2)
	expect(t, v, "wifi", "INFO", "not the active path")
}

func TestWifiUnderlayJudged(t *testing.T) {
	// VPN tunnel active, Wi-Fi underlay: wifi is judged, gateway_physical wins.
	r := baseReport()
	r.Interface.Active = report.ActiveIface{Name: sp("utun4"), IsVPN: true}
	r.Interface.Physical = report.PhysicalIface{Name: sp("en1"), Gateway: sp("192.168.1.1"), IsWiFi: true}
	r.Interface.WiFi = report.WiFi{Device: sp("en1"), Channel: sp("44"), Band: sp("5GHz"), RSSIdBm: np(-60), TxRate: np(800)}
	r.Pings.Gateway = &report.PingEntry{IP: sp("10.8.0.1"), Untestable: true}
	r.Pings.GatewayPhysical = pingOK("192.168.1.1", 4.5, 3.0, 1.0)
	r.IPStack.VPNServices = sp("Corp VPN [Connected];")
	v := Compute(r)
	expect(t, v, "wifi", "PASS", "-60 dBm")
	// wifi underlay + loss <= 5 -> WARN not FAIL
	expect(t, v, "access_layer", "WARN", "physical gateway ping loss 4.5% (avg 3 ms)")
	expect(t, v, "vpn", "INFO", "Corp VPN [Connected]")
	expect(t, v, "wan_path", "PASS", "path clean")
}

func TestWiredLinkRate(t *testing.T) {
	r := baseReport()
	r.Interface.Active.Media = sp("100baseTX <full-duplex> (100baseTX <full-duplex>)")
	v := Compute(r)
	expect(t, v, "local_link", "WARN", "wired link negotiated only 100baseTX - check cable/port/duplex")

	r.Interface.Active.Media = sp("1000baseT <full-duplex> (1000baseT <full-duplex>)")
	if find(Compute(r), "local_link") != nil {
		t.Error("gigabit link should not warn")
	}
}

func TestAccessLayerRules(t *testing.T) {
	// wired loss -> FAIL
	r := baseReport()
	r.Pings.Gateway = pingOK("192.168.1.1", 2.0, 1.5, 0.4)
	v := Compute(r)
	expect(t, v, "access_layer", "FAIL", "gateway ping loss 2% (avg 1.5 ms)")
	if !strings.HasPrefix(v.Headline, "MOST LIKELY: ACCESS LAYER") {
		t.Errorf("headline = %q", v.Headline)
	}

	// wired high avg -> first hop dirty WARN
	r = baseReport()
	r.Pings.Gateway = pingOK("192.168.1.1", 0, 15, 2)
	expect(t, Compute(r), "access_layer", "WARN", "first hop dirty")

	// wifi jitter > 10 -> WARN even at low avg
	r = baseReport()
	r.Interface.Active.IsWiFi = true
	r.Pings.Gateway = pingOK("192.168.1.1", 0, 4, 12)
	expect(t, Compute(r), "access_layer", "WARN", "jitter 12 ms")

	// silent gateway, downstream fine -> INFO
	r = baseReport()
	r.Pings.Gateway = pingDead("192.168.1.1")
	expect(t, Compute(r), "access_layer", "INFO", "does not answer ICMP")

	// silent gateway, nothing downstream -> FAIL
	r = baseReport()
	r.Pings.Gateway = pingDead("192.168.1.1")
	r.Pings.Internet1111 = pingDead("1.1.1.1")
	r.Pings.Target = nil
	r.Pings.DNS1 = nil
	expect(t, Compute(r), "access_layer", "FAIL", "unresponsive AND nothing downstream")

	// tunnel with no pingable gateway at all -> INFO note
	r = baseReport()
	r.Pings.Gateway = &report.PingEntry{IP: sp("link#22"), Untestable: true}
	expect(t, Compute(r), "access_layer", "INFO", "tunnel/on-link adapter")
}

func TestDNSRules(t *testing.T) {
	mk := func(tgtMs, ctlMs float64, tgtOK, ctlOK bool) *report.Report {
		r := baseReport()
		var tp, cp *float64
		if tgtOK {
			tp = np(tgtMs)
		}
		if ctlOK {
			cp = np(ctlMs)
		}
		r.DNS.Lookups = []report.DNSLookup{
			{Slot: "target", Server: sp("10.0.0.53"), Ms: tp, OK: tgtOK},
			{Slot: "control", Server: sp("10.0.0.53"), Ms: cp, OK: ctlOK},
		}
		return r
	}
	expect(t, Compute(mk(25, 20, true, true)), "dns", "PASS", "resolution ok (fastest 25 ms)")
	expect(t, Compute(mk(0, 20, false, true)), "dns", "FAIL", "target name did not resolve")
	expect(t, Compute(mk(300, 350, true, true)), "dns", "FAIL", "DNS path problem")
	expect(t, Compute(mk(300, 20, true, true)), "dns", "WARN", "target-side DNS/CDN")

	// IP-literal target
	r := baseReport()
	r.DNS.TargetSkipped = true
	r.DNS.Lookups = []report.DNSLookup{{Slot: "control", Server: sp("10.0.0.53"), Ms: np(30), OK: true}}
	expect(t, Compute(r), "dns", "PASS", "target was IP literal - no lookup needed")
	r.DNS.Lookups = []report.DNSLookup{{Slot: "control", Server: sp("10.0.0.53"), Ms: np(400), OK: true}}
	expect(t, Compute(r), "dns", "WARN", "resolver slow (control name >200 ms")
	r.DNS.Lookups = []report.DNSLookup{{Slot: "control", Server: sp("10.0.0.53"), OK: false}}
	expect(t, Compute(r), "dns", "FAIL", "control name did not resolve")
}

func TestPathRules(t *testing.T) {
	// loss persisting to destination -> FAIL
	r := baseReport()
	r.Path.Hops = []report.Hop{
		{Hop: np(1), IP: sp("192.168.1.1"), LossPct: np(0), AvgMs: np(1)},
		{Hop: np(4), IP: sp("100.64.0.1"), LossPct: np(40), AvgMs: np(20)},
		{Hop: np(5), IP: sp("203.0.113.10"), LossPct: np(35), AvgMs: np(45)},
	}
	v := Compute(r)
	expect(t, v, "wan_path", "FAIL", "loss starts at hop 4 (100.64.0.1) and persists")

	// mid-path loss, clean destination -> ICMP rate-limit INFO
	r.Path.Hops[2] = report.Hop{Hop: np(5), IP: sp("203.0.113.10"), LossPct: np(0), AvgMs: np(31)}
	expect(t, Compute(r), "wan_path", "INFO", "ICMP rate-limiting, ignore")

	// not reached, no VPN -> filtered INFO
	r = baseReport()
	r.Path.ReachedTarget = false
	r.Path.Hops = r.Path.Hops[:1]
	expect(t, Compute(r), "wan_path", "INFO", "filtered")

	// not reached on VPN -> tunnel INFO
	r.Interface.Active.IsVPN = true
	expect(t, Compute(r), "wan_path", "INFO", "inside the VPN tunnel")

	// no hops at all -> no verdict
	r = baseReport()
	r.Path.Hops = nil
	if find(Compute(r), "wan_path") != nil {
		t.Error("no hops should give no wan_path verdict")
	}
}

func TestAppResponseRules(t *testing.T) {
	// fast network, slow server -> the killer discriminator
	r := baseReport()
	r.AppResponse.Target = &report.AppTiming{TCPMs: np(40), TLSMs: np(80), TTFBMs: np(4100), TotalMs: np(4500), HTTPStatus: np(200)}
	v := Compute(r)
	expect(t, v, "server_side", "FAIL", "connect+TLS 120 ms) but server took 4100 ms to first byte - SERVER/APP SIDE, not network")
	if !strings.HasPrefix(v.Headline, "MOST LIKELY: SERVER SIDE") {
		t.Errorf("headline = %q", v.Headline)
	}

	// slow connect on fast ping path -> middlebox
	r = baseReport()
	r.AppResponse.Target = &report.AppTiming{TCPMs: np(800), TLSMs: np(100), TTFBMs: np(300), TotalMs: np(1300), HTTPStatus: np(200)}
	r.Pings.Target = pingOK("203.0.113.10", 0, 25, 1)
	expect(t, Compute(r), "middlebox", "WARN", "TCP connect 800 ms vs ping 25 ms")

	// auth challenge annotated
	r = baseReport()
	r.AppResponse.Target.HTTPStatus = np(403)
	expect(t, Compute(r), "app_response", "PASS", "(auth challenge - expected without login)")

	// unreachable, no proxy -> FAIL
	r = baseReport()
	r.AppResponse.Target = nil
	expect(t, Compute(r), "app_response", "FAIL", "could not reach target on port at all")

	// unreachable with proxy configured -> WARN
	r.IPStack.Proxy.PACEnabled = true
	expect(t, Compute(r), "app_response", "WARN", "proxy configured")
}

func TestThroughputAndBufferbloat(t *testing.T) {
	r := baseReport()
	r.Throughput.DownloadMbps = np(4.2)
	expect(t, Compute(r), "throughput", "WARN", "download only 4.2 Mbps")

	r = baseReport()
	r.Throughput.DownloadMbps = nil
	r.Throughput.UploadMbps = nil
	r.Throughput.Error = sp("download: connection refused")
	expect(t, Compute(r), "throughput", "UNTESTED", "throughput test unavailable")

	r = baseReport()
	r.Throughput.BufferbloatGrade = sp("F")
	r.Throughput.IdleInetMs = np(12)
	r.Throughput.LoadedInetMs = np(190)
	expect(t, Compute(r), "bufferbloat", "FAIL", "grade F (idle 12 ms -> loaded 190 ms)")

	r.Throughput.BufferbloatGrade = sp("C")
	expect(t, Compute(r), "bufferbloat", "WARN", "grade C")

	// skipped section -> no verdicts
	r = baseReport()
	r.Throughput = report.Throughput{Skipped: true}
	v := Compute(r)
	if find(v, "throughput") != nil || find(v, "bufferbloat") != nil {
		t.Error("skipped throughput should give no verdicts")
	}
}

func TestTCPHealthRules(t *testing.T) {
	r := baseReport()
	r.TCPStats.IdleDelta = "5000|150|0|2|3.00"
	expect(t, Compute(r), "tcp_health", "WARN", "TCP retransmits 3% outside the speed test")

	r = baseReport()
	r.TCPStats.LoadDelta = "90000|4500|0|1|5.00"
	expect(t, Compute(r), "tcp_health", "INFO", "normal TCP under load, not a fault")

	// unavailable counters -> no verdict
	r = baseReport()
	r.TCPStats = report.TCPStats{Available: false, Note: "restricted"}
	if find(Compute(r), "tcp_health") != nil {
		t.Error("unavailable tcpstats should give no verdict")
	}
}

func TestDeviceAndHeadlinePriority(t *testing.T) {
	r := baseReport()
	r.Device.CPULoadPct = np(92)
	expect(t, Compute(r), "device", "WARN", "CPU load ~92%")

	// priority: server_side beats wifi beats device
	r.Interface.Active = report.ActiveIface{Name: sp("en1"), IsWiFi: true}
	r.Interface.WiFi = report.WiFi{Device: sp("en1"), Channel: sp("1"), Band: sp("2.4GHz"), RSSIdBm: np(-80)}
	r.AppResponse.Target = &report.AppTiming{TCPMs: np(40), TLSMs: np(80), TTFBMs: np(4100), TotalMs: np(4500), HTTPStatus: np(200)}
	v := Compute(r)
	if !strings.HasPrefix(v.Headline, "MOST LIKELY: SERVER SIDE") {
		t.Errorf("headline should prioritize server_side, got %q", v.Headline)
	}
}
