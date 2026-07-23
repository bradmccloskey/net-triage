// Package verdict is a line-for-line port of the Phase-0 verdict engine
// (nettriage.sh compute_verdicts/compute_headline, which mirror the Windows
// edition v0.1.2). Deterministic rules over the report — no network, no AI.
//
// Known divergences from Phase 0 (see STATUS.md):
//   - evidence numbers print with minimal digits ("25" not "25.0") — cosmetic
//   - missing values inside evidence print "-" where the shell printed ""
//   - the Windows-only "failed TCP connects system-wide" INFO rule and the
//     "system stack reached target via proxy" INFO rule are not ported yet
//     (their inputs aren't collected on this schema).
package verdict

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/bradmccloskey/net-triage/internal/parse"
	"github.com/bradmccloskey/net-triage/internal/report"
)

const CleanHeadline = "Network looked CLEAN during this capture. If it still feels slow, the cause is likely intermittent or app-side - re-run this at the moment of pain."

// headline priority: first FAIL/WARN in this layer order wins.
var headlinePriority = []string{
	"server_side", "access_layer", "local_link", "wan_path", "dns", "middlebox",
	"bufferbloat", "wifi", "throughput", "tcp_health", "device", "app_response", "vpn",
}

var reWinLinkSlow = regexp.MustCompile(`(?i)^(10|100)\s*Mbps`)

func fn(p *float64) string { return parse.Fmt(p) } // nil -> "-"

func sv(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// measured reports whether a ping entry carries its own stats
// (Phase-0: PING_RES[$k] non-empty — not a same_as/untestable note).
func measured(e *report.PingEntry) bool {
	return e != nil && e.SameAs == "" && !e.Untestable && e.Measured
}

// Compute returns the verdict items and headline for a report.
func Compute(r *report.Report) report.Verdicts {
	var v []report.VerdictItem
	add := func(layer, status, evidence string) {
		v = append(v, report.VerdictItem{Layer: layer, Status: status, Evidence: evidence})
	}

	// --- downstream reachability (used to judge silent gateways fairly) ---
	downstreamOk := false
	for _, e := range []*report.PingEntry{r.Pings.DNS1, r.Pings.DNS2, r.Pings.Internet8888, r.Pings.Internet1111, r.Pings.Target} {
		if measured(e) && e.LossPct != nil && *e.LossPct < 100 {
			downstreamOk = true
			break
		}
	}

	isWifi := r.Interface.Active.IsWiFi
	hasPhys := sv(r.Interface.Physical.Name) != ""
	if hasPhys {
		isWifi = r.Interface.Physical.IsWiFi // underlay wins
	}

	// --- wifi (only judged when it is the active path or the underlay) ---
	w := r.Interface.WiFi
	if w.RSSIdBm != nil {
		wifiDev := sv(w.Device)
		if wifiDev != "" && (sv(r.Interface.Active.Name) == wifiDev || sv(r.Interface.Physical.Name) == wifiDev) {
			if *w.RSSIdBm < -70 {
				add("wifi", "WARN", fmt.Sprintf("weak Wi-Fi signal %s dBm (ch %s %s)", fn(w.RSSIdBm), sv(w.Channel), sv(w.Band)))
			} else {
				add("wifi", "PASS", fmt.Sprintf("Wi-Fi signal %s dBm, ch %s %s, TX %s Mbps", fn(w.RSSIdBm), sv(w.Channel), sv(w.Band), fn(w.TxRate)))
			}
		} else {
			add("wifi", "INFO", fmt.Sprintf("Wi-Fi associated (%s dBm) but not the active path (wired/tunnel in use)", fn(w.RSSIdBm)))
		}
	}

	// --- wired link rate (active or underlay, non-wifi, non-vpn) ---
	media := sv(r.Interface.Active.Media)
	ifVPN := r.Interface.Active.IsVPN
	if hasPhys {
		media = sv(r.Interface.Physical.Media)
		ifVPN = false
	}
	if !isWifi && !ifVPN && media != "" {
		// mac media strings ("... (100baseTX ...)"), plus the Windows edition's
		// link-speed rule ("10 Mbps"/"100 Mbps")
		if strings.Contains(media, "(10base") || strings.Contains(media, "(100base") {
			first := strings.SplitN(media, " ", 2)[0]
			add("local_link", "WARN", fmt.Sprintf("wired link negotiated only %s - check cable/port/duplex", first))
		} else if reWinLinkSlow.MatchString(media) {
			add("local_link", "WARN", fmt.Sprintf("wired link negotiated only %s - check cable/port/duplex", media))
		}
	}

	// --- access layer: prefer the physical underlay gateway ---
	var gwEval *report.PingEntry
	gwLabel := "gateway"
	if measured(r.Pings.GatewayPhysical) {
		gwEval = r.Pings.GatewayPhysical
		gwLabel = "physical gateway"
	} else if measured(r.Pings.Gateway) {
		gwEval = r.Pings.Gateway
	}
	if r.Pings.Gateway != nil && r.Pings.Gateway.Untestable && gwEval == nil {
		add("access_layer", "INFO", "active interface is a tunnel/on-link adapter - no gateway to ping; judging by downstream reachability")
	}
	if gwEval != nil {
		gavg, gloss, gjit := gwEval.AvgMs, gwEval.LossPct, gwEval.JitterMs
		if gavg != nil {
			switch {
			case gloss != nil && *gloss > 0:
				sev := "FAIL"
				if isWifi && *gloss <= 5 {
					sev = "WARN"
				}
				add("access_layer", sev, fmt.Sprintf("%s ping loss %s%% (avg %s ms)", gwLabel, fn(gloss), fn(gavg)))
			case (!isWifi && *gavg > 10) || (gjit != nil && *gjit > 10):
				add("access_layer", "WARN", fmt.Sprintf("first hop dirty: %s avg %s ms, jitter %s ms", gwLabel, fn(gavg), fn(gjit)))
			default:
				add("access_layer", "PASS", fmt.Sprintf("%s clean: 0%% loss, avg %s ms, jitter %s ms", gwLabel, fn(gavg), fn(gjit)))
			}
		} else {
			if downstreamOk {
				add("access_layer", "INFO", fmt.Sprintf("%s does not answer ICMP (common) - forwarding fine, downstream reachable", gwLabel))
			} else {
				add("access_layer", "FAIL", fmt.Sprintf("%s unresponsive AND nothing downstream reachable - local network/link problem", gwLabel))
			}
		}
	}

	// --- dns ---
	var tgtRows, tgtOk, tgtSlow, ctlRows, ctlOk, ctlSlow int
	var bestT, bestC *float64
	for _, l := range r.DNS.Lookups {
		if l.Slot == "target" {
			tgtRows++
			if l.OK {
				tgtOk++
				if bestT == nil || (l.Ms != nil && *l.Ms < *bestT) {
					bestT = l.Ms
				}
				if l.Ms != nil && *l.Ms > 200 {
					tgtSlow++
				}
			}
		} else {
			ctlRows++
			if l.OK {
				ctlOk++
				if bestC == nil || (l.Ms != nil && *l.Ms < *bestC) {
					bestC = l.Ms
				}
				if l.Ms != nil && *l.Ms > 200 {
					ctlSlow++
				}
			}
		}
	}
	if r.DNS.TargetSkipped {
		switch {
		case ctlRows > 0 && ctlOk == 0:
			add("dns", "FAIL", "control name did not resolve on any configured server (target was IP literal)")
		case ctlSlow > 0:
			add("dns", "WARN", "resolver slow (control name >200 ms; target was IP literal)")
		case ctlOk > 0:
			add("dns", "PASS", fmt.Sprintf("resolver ok (control %s ms; target was IP literal - no lookup needed)", fn(bestC)))
		}
	} else if tgtRows > 0 {
		switch {
		case tgtOk == 0:
			add("dns", "FAIL", "target name did not resolve on any configured server")
		case tgtSlow > 0 && ctlSlow > 0:
			add("dns", "FAIL", "resolver slow for target AND control (>200 ms) - DNS path problem")
		case tgtSlow > 0:
			add("dns", "WARN", "target resolves slowly but control is fine - target-side DNS/CDN")
		default:
			add("dns", "PASS", fmt.Sprintf("resolution ok (fastest %s ms)", fn(bestT)))
		}
	}

	// --- path ---
	if len(r.Path.Hops) > 0 {
		last := r.Path.Hops[len(r.Path.Hops)-1]
		lastClean := last.AvgMs != nil && last.LossPct != nil && *last.LossPct <= 10
		var firstBad *report.Hop
		for i := range r.Path.Hops {
			h := &r.Path.Hops[i]
			if h.LossPct != nil && *h.LossPct >= 20 && sv(h.IP) != "" {
				firstBad = h
				break
			}
		}
		switch {
		case firstBad != nil && !lastClean && r.Path.ReachedTarget:
			add("wan_path", "FAIL", fmt.Sprintf("loss starts at hop %s (%s) and persists to destination", fn(firstBad.Hop), sv(firstBad.IP)))
		case firstBad != nil && lastClean:
			add("wan_path", "INFO", fmt.Sprintf("hop %s shows loss but destination is clean - ICMP rate-limiting, ignore", fn(firstBad.Hop)))
		case !r.Path.ReachedTarget:
			if r.Interface.Active.IsVPN {
				add("wan_path", "INFO", "trace runs inside the VPN tunnel - intermediate hops hidden (normal on VPN); TCP tests carry the verdict")
			} else {
				add("wan_path", "INFO", "trace did not reach target (filtered) - using TCP tests instead")
			}
		default:
			add("wan_path", "PASS", fmt.Sprintf("path clean over %d hops", len(r.Path.Hops)))
		}
	}

	// --- app response (the big discriminator) ---
	proxyConf := r.IPStack.Proxy.HTTPEnabled || r.IPStack.Proxy.HTTPSEnabled || r.IPStack.Proxy.PACEnabled
	if m := r.AppResponse.Target; m != nil {
		connTLS := 0.0
		if m.TCPMs != nil {
			connTLS += *m.TCPMs
		}
		if m.TLSMs != nil {
			connTLS += *m.TLSMs
		}
		var tping *float64
		if measured(r.Pings.Target) {
			tping = r.Pings.Target.AvgMs
		}
		switch {
		case connTLS > 0 && connTLS < 300 && m.TTFBMs != nil && *m.TTFBMs > 2000:
			add("server_side", "FAIL", fmt.Sprintf("network fast to target (connect+TLS %.0f ms) but server took %s ms to first byte - SERVER/APP SIDE, not network", connTLS, fn(m.TTFBMs)))
		case m.TCPMs != nil && *m.TCPMs > 500 && tping != nil && *tping < 100:
			add("middlebox", "WARN", fmt.Sprintf("TCP connect %s ms vs ping %s ms - inspection/firewall delay likely", fn(m.TCPMs), fn(tping)))
		default:
			authNote := ""
			if m.HTTPStatus != nil && (*m.HTTPStatus == 401 || *m.HTTPStatus == 403) {
				authNote = " (auth challenge - expected without login)"
			}
			code := "-"
			if m.HTTPStatus != nil {
				code = strconv.Itoa(int(*m.HTTPStatus))
			}
			add("app_response", "PASS", fmt.Sprintf("target: connect %s ms, TLS %s ms, TTFB %s ms (HTTP %s)%s", fn(m.TCPMs), fn(m.TLSMs), fn(m.TTFBMs), code, authNote))
		}
	} else {
		if proxyConf {
			add("app_response", "WARN", "could not reach target directly; proxy configured - proxy-path issue or target down")
		} else {
			add("app_response", "FAIL", "could not reach target on port at all")
		}
	}

	// --- throughput / bufferbloat ---
	t := r.Throughput
	if !t.Skipped {
		if t.DownloadMbps != nil {
			if *t.DownloadMbps < 10 {
				add("throughput", "WARN", fmt.Sprintf("download only %s Mbps (public path)", fn(t.DownloadMbps)))
			} else {
				add("throughput", "PASS", fmt.Sprintf("download %s Mbps / upload %s Mbps", fn(t.DownloadMbps), fn(t.UploadMbps)))
			}
		} else if t.Error != nil {
			add("throughput", "UNTESTED", fmt.Sprintf("throughput test unavailable: %s", *t.Error))
		}
		grade := sv(t.BufferbloatGrade)
		if grade == "D" || grade == "F" {
			add("bufferbloat", "FAIL", fmt.Sprintf("latency under load grade %s (idle %s ms -> loaded %s ms) - saturated link/bufferbloat", grade, fn(t.IdleInetMs), fn(t.LoadedInetMs)))
		} else if grade == "C" {
			add("bufferbloat", "WARN", fmt.Sprintf("latency under load grade C (idle %s ms -> loaded %s ms)", fn(t.IdleInetMs), fn(t.LoadedInetMs)))
		}
	}

	// --- tcp retrans: judge the idle window only; retransmits during our own
	// deliberate speed-test saturation are normal TCP behavior ---
	if r.TCPStats.Available && r.TCPStats.IdleDelta != "" {
		if p := deltaPct(r.TCPStats.IdleDelta); p != nil && *p > 2 {
			add("tcp_health", "WARN", fmt.Sprintf("TCP retransmits %s%% outside the speed test - loss is hitting real traffic", fn(p)))
		}
		if p := deltaPct(r.TCPStats.LoadDelta); p != nil && *p > 2 {
			add("tcp_health", "INFO", fmt.Sprintf("retransmits %s%% during the deliberate speed-test saturation - normal TCP under load, not a fault", fn(p)))
		}
	}

	// --- context notes ---
	if strings.Contains(sv(r.IPStack.VPNServices), "[Connected]") || r.Interface.Active.IsVPN {
		add("vpn", "INFO", fmt.Sprintf("VPN active: %s tunnels: %s - measurements include tunnel overhead",
			parse.FmtS(sv(r.IPStack.VPNServices)), parse.FmtS(sv(r.IPStack.VPNTunnels))))
	}
	if r.Device.CPULoadPct != nil && *r.Device.CPULoadPct > 85 {
		add("device", "WARN", fmt.Sprintf("CPU load ~%s%% during capture - local resource pressure can feel like network slowness", fn(r.Device.CPULoadPct)))
	}

	return report.Verdicts{Headline: headline(v), Items: v}
}

// deltaPct pulls field 5 (retrans_pct) out of a "sent|re|bad|rst|pct" delta.
func deltaPct(delta string) *float64 {
	parts := strings.Split(delta, "|")
	if len(parts) < 5 || parts[4] == "" {
		return nil
	}
	v, err := strconv.ParseFloat(parts[4], 64)
	if err != nil {
		return nil
	}
	return &v
}

func headline(items []report.VerdictItem) string {
	for _, layer := range headlinePriority {
		for _, it := range items {
			if it.Layer == layer && (it.Status == "FAIL" || it.Status == "WARN") {
				name := strings.ToUpper(strings.ReplaceAll(layer, "_", " "))
				return fmt.Sprintf("MOST LIKELY: %s - %s", name, it.Evidence)
			}
		}
	}
	return CleanHeadline
}
