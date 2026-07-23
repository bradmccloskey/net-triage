package main

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/bradmccloskey/net-triage/internal/parse"
	"github.com/bradmccloskey/net-triage/internal/report"
)

func marshalReport(r *report.Report) ([]byte, error) {
	return json.MarshalIndent(r, "", "  ")
}

// renderTxt ports Phase-0 write_txt: the human-readable report.
func renderTxt(r *report.Report, jsonPath string) string {
	var b strings.Builder
	w := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	fp := parse.Fmt
	fs := parse.FmtS

	w("=====================================================================")
	w(" net-triage report v%s   %s UTC", r.Meta.Version, r.Meta.StartUTC)
	w(" run code: %s   machine: %s   user: %s", r.Meta.RunCode, strVal(r.Device.Hostname), strVal(r.Device.Username))
	w(" target: %s  ->  %s", strVal(r.Intake.TargetRaw), fs(strVal(r.Meta.TargetIP)))
	w("=====================================================================")
	w("")
	w(">>> %s", r.Verdicts.Headline)
	w("")
	w("--- Verdicts ------------------------------------------------------")
	for _, it := range r.Verdicts.Items {
		w("  [%-8s] %-14s %s", it.Status, it.Layer, it.Evidence)
	}
	w("")
	w("--- User report ----------------------------------------------------")
	w("  symptom: %s   others affected: %s", strVal(r.Intake.Symptom), strVal(r.Intake.OthersAffected))
	w("  description: %s", strVal(r.Intake.Description))
	w("")
	w("--- Environment ----------------------------------------------------")
	w("  %s (%s) | up %sh | CPU ~%s%% | mem free %s/%s GB | %s",
		strVal(r.Device.OS), strVal(r.Device.Build), fp(r.Device.UptimeH), fp(r.Device.CPULoadPct),
		fp(r.Device.MemFreeGB), fp(r.Device.MemTotalGB), strVal(r.Device.CPU))
	vpnTag := ""
	if r.Interface.Active.IsVPN {
		vpnTag = "  [VPN TUNNEL]"
	}
	w("  iface: %s (%s)%s", strVal(r.Interface.Active.Name), fs(strVal(r.Interface.Active.Media)), vpnTag)
	w("  ip: %s  gw: %s  dns: %s  mtu: %s", fs(strVal(r.Interface.Active.IP)), fs(strVal(r.Interface.Active.Gateway)),
		strings.Join(r.IPStack.DNSServers, " "), fp(r.Interface.Active.MTU))
	if pn := strVal(r.Interface.Physical.Name); pn != "" {
		w("  underlay: %s (%s)  gw: %s", pn, fs(strVal(r.Interface.Physical.Media)), fs(strVal(r.Interface.Physical.Gateway)))
	}
	if wf := r.Interface.WiFi; wf.RSSIdBm != nil {
		w("  wifi(%s): SSID %s | %s dBm (noise %s) | ch %s %s | %s | TX %s Mbps | %s",
			strVal(wf.Device), fs(strVal(wf.SSID)), fp(wf.RSSIdBm), fp(wf.NoiseDBm),
			strVal(wf.Channel), strVal(wf.Band), strVal(wf.PHY), fp(wf.TxRate), strVal(wf.Security))
	}
	if r.IPStack.Proxy.HTTPEnabled || r.IPStack.Proxy.PACEnabled {
		w("  proxy: http=%s pac=%s", fs(strVal(r.IPStack.Proxy.Server)), fs(strVal(r.IPStack.Proxy.PACURL)))
	}
	if vs := strVal(r.IPStack.VPNServices); vs != "" {
		w("  vpn services: %s", vs)
	}
	w("")
	w("--- Pings (n=%d) --------------------------------", r.Meta.PingCount)
	pingRow := func(key string, e *report.PingEntry) {
		if e == nil {
			return
		}
		switch {
		case e.SameAs != "":
			w("  %-16s %-16s -> same as %s", key, strVal(e.IP), e.SameAs)
		case e.Untestable:
			w("  %-16s %-16s not testable (tunnel/on-link) - physical gateway used instead", key, fmtOr(e.IP))
		default:
			w("  %-16s %-16s loss %5s%%  avg %7s ms  jitter %6s ms", key, strVal(e.IP), fp(e.LossPct), fp(e.AvgMs), fp(e.JitterMs))
		}
	}
	pingRow("gateway", r.Pings.Gateway)
	pingRow("gateway_physical", r.Pings.GatewayPhysical)
	pingRow("dns1", r.Pings.DNS1)
	pingRow("dns2", r.Pings.DNS2)
	pingRow("target", r.Pings.Target)
	pingRow("internet_8888", r.Pings.Internet8888)
	pingRow("internet_1111", r.Pings.Internet1111)
	w("")
	w("--- DNS ------------------------------------------------------------")
	if r.DNS.TargetSkipped {
		w("  target: target is an IP literal - name resolution not applicable")
	}
	for _, l := range r.DNS.Lookups {
		okTxt := "FAIL"
		if l.OK {
			okTxt = "ok"
		}
		w("  %-8s via %-16s %7s ms  [%s]  %s", l.Slot, strVal(l.Server), fp(l.Ms), okTxt, strVal(l.Answer))
	}
	w("")
	w("--- Path to target -------------------------------------------------")
	if len(r.Path.Hops) > 0 {
		for _, h := range r.Path.Hops {
			w("  %3s  %-18s loss %5s%%  avg %7s ms", fp(h.Hop), fmtOr(h.IP), fp(h.LossPct), fp(h.AvgMs))
		}
	} else {
		w("  (no target IP - skipped)")
	}
	w("")
	w("--- App response (median of samples) -------------------------------")
	appRow := func(label string, m *report.AppTiming) {
		if m != nil {
			code := "-"
			if m.HTTPStatus != nil {
				code = fmt.Sprintf("%.0f", *m.HTTPStatus)
			}
			w("  %-8s TCP %s ms | TLS %s ms | TTFB %s ms | HTTP %s", label, fp(m.TCPMs), fp(m.TLSMs), fp(m.TTFBMs), code)
		} else if label == "target" {
			w("  target   all samples failed (see JSON errors)")
		}
	}
	appRow("target", r.AppResponse.Target)
	appRow("control", r.AppResponse.Control)
	w("")
	t := r.Throughput
	if t.Skipped {
		w("--- Throughput: skipped (--skip-throughput)")
	} else {
		w("--- Throughput (public HTTP: %s) ------------", strVal(t.Endpoint))
		w("  down %s Mbps | up %s Mbps", fp(t.DownloadMbps), fp(t.UploadMbps))
		w("  latency idle->loaded: gw %s->%s ms | inet %s->%s ms | grade %s",
			fp(t.IdleGwMs), fp(t.LoadedGwMs), fp(t.IdleInetMs), fp(t.LoadedInetMs), fs(strVal(t.BufferbloatGrade)))
		if t.Error != nil {
			w("  note: %s", *t.Error)
		}
	}
	w("")
	if r.TCPStats.Available {
		w("--- TCP during capture: idle-window %s%% | speed-test window %s%% (sent|retrans|bad|resets: %s)",
			deltaField(r.TCPStats.IdleDelta, 4), deltaField(r.TCPStats.LoadDelta, 4), r.TCPStats.TotalDelta)
	} else {
		w("--- TCP counters: unavailable (%s)", r.TCPStats.Note)
	}
	if len(r.Errors) > 0 {
		w("")
		w("--- Collection errors (partial data is normal)")
		for _, e := range r.Errors {
			w("  ! %s", e)
		}
	}
	w("")
	w("Captured in %ss. Full data: %s", parse.Fmt(r.Meta.Duration), jsonPath)
	return b.String()
}

func deltaField(delta string, idx int) string {
	parts := strings.Split(delta, "|")
	if idx >= len(parts) || parts[idx] == "" {
		return "-"
	}
	return parts[idx]
}
