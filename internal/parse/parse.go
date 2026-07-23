// Package parse holds pure parsers ported from the Phase-0 scripts
// (nettriage.sh awk parsers; netsh/tracert from the Windows edition).
// All are unit-tested against synthetic fixtures — no network access here.
package parse

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// ---------------------------------------------------------------------------
// ping (BSD/Linux "ping -c N" output)
// ---------------------------------------------------------------------------

type PingStats struct {
	Sent, Recv, Loss, Min, Avg, Max, Jitter *float64
}

var (
	reLoss    = regexp.MustCompile(`([0-9.]+)% packet loss`)
	reRTT     = regexp.MustCompile(`= ([0-9.]+)/([0-9.]+)/([0-9.]+)`)
	reTime    = regexp.MustCompile(`time=([0-9.]+)`)
	reTxRecv  = regexp.MustCompile(`([0-9]+) packets transmitted, ([0-9]+)(?: packets)? received`)
)

func f(s string) *float64 {
	v, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return nil
	}
	return &v
}

// Ping ports parse_ping_output: summary line + per-reply jitter
// (mean absolute successive difference, 1 decimal).
func Ping(out string) PingStats {
	var st PingStats
	var rtts []float64
	for _, line := range strings.Split(out, "\n") {
		if m := reTxRecv.FindStringSubmatch(line); m != nil {
			st.Sent, st.Recv = f(m[1]), f(m[2])
			if lm := reLoss.FindStringSubmatch(line); lm != nil {
				st.Loss = f(lm[1])
			}
		}
		if (strings.Contains(line, "round-trip") || strings.Contains(line, "rtt")) &&
			strings.Contains(line, "min/avg/max") {
			if m := reRTT.FindStringSubmatch(line); m != nil {
				st.Min, st.Avg, st.Max = f(m[1]), f(m[2]), f(m[3])
			}
		}
		if m := reTime.FindStringSubmatch(line); m != nil {
			if v := f(m[1]); v != nil {
				rtts = append(rtts, *v)
			}
		}
	}
	st.Jitter = JitterOf(rtts)
	return st
}

// JitterOf is the Phase-0 jitter: mean |successive difference|, rounded to 1
// decimal; 0.0 for a single sample, nil for none.
func JitterOf(rtts []float64) *float64 {
	if len(rtts) == 0 {
		return nil
	}
	if len(rtts) == 1 {
		z := 0.0
		return &z
	}
	sum := 0.0
	for i := 1; i < len(rtts); i++ {
		d := rtts[i] - rtts[i-1]
		if d < 0 {
			d = -d
		}
		sum += d
	}
	j := round1(sum / float64(len(rtts)-1))
	return &j
}

func round1(v float64) float64 {
	s, _ := strconv.ParseFloat(fmt.Sprintf("%.1f", v), 64)
	return s
}

// ---------------------------------------------------------------------------
// traceroute (macOS "traceroute -n -q 3" output)
// ---------------------------------------------------------------------------

type TraceHop struct {
	Hop     int
	IP      string // empty when the hop never answered
	Sent    int
	Recv    int
	LossPct float64
	AvgMs   *float64
}

var reHopLine = regexp.MustCompile(`^\s*([0-9]+)\s+(.*)$`)
var reIPish = regexp.MustCompile(`^[0-9]+(\.[0-9]+)?(\.[0-9]+\.[0-9]+)?$`)
var reNum = regexp.MustCompile(`^[0-9.]+$`)

// Traceroute ports parse_traceroute field-by-field.
func Traceroute(out string) []TraceHop {
	var hops []TraceHop
	for _, line := range strings.Split(out, "\n") {
		m := reHopLine.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		hop, err := strconv.Atoi(m[1])
		if err != nil {
			continue
		}
		fields := strings.Fields(m[2])
		h := TraceHop{Hop: hop}
		var sum float64
		var n, stars int
		for i := 0; i < len(fields); i++ {
			fld := fields[i]
			switch {
			case fld == "*":
				stars++
				h.Sent++
			case reIPish.MatchString(fld) && strings.Contains(fld, ".") && h.IP == "":
				h.IP = fld
			case reNum.MatchString(fld) && i+1 < len(fields) && fields[i+1] == "ms":
				if v, err := strconv.ParseFloat(fld, 64); err == nil {
					sum += v
					n++
					h.Sent++
				}
			}
		}
		h.Recv = h.Sent - stars
		h.LossPct = 100.0
		if h.Sent > 0 {
			h.LossPct = round1(100.0 * float64(stars) / float64(h.Sent))
		}
		if n > 0 {
			avg := round1(sum / float64(n))
			h.AvgMs = &avg
		}
		hops = append(hops, h)
	}
	return hops
}

// ---------------------------------------------------------------------------
// system_profiler SPAirPortDataType (macOS Wi-Fi physics)
// ---------------------------------------------------------------------------

type Airport struct {
	SSID, PHY, Channel, Band, RSSI, Noise, TxRate, Security string
}

var (
	reIfaceBlock = regexp.MustCompile(`^        ([a-z0-9]+):$`)
	reSigNoise   = regexp.MustCompile(`(-[0-9]+) dBm / (-[0-9]+) dBm`)
	reChannel    = regexp.MustCompile(`Channel: ([0-9]+)`)
	reBand       = regexp.MustCompile(`\(([0-9]+GHz)`)
)

// AirportInfo ports parse_airport: state machine over the indented
// system_profiler output for one interface's Current Network Information.
func AirportInfo(out, ifname string) Airport {
	var a Airport
	cur := ""
	innet := false
	for _, line := range strings.Split(out, "\n") {
		if m := reIfaceBlock.FindStringSubmatch(line); m != nil {
			cur = m[1]
			innet = false
			continue
		}
		if cur == ifname && strings.Contains(line, "Current Network Information:") {
			innet = true
			continue
		}
		if !innet {
			continue
		}
		if a.SSID == "" && len(line) > 12 && strings.HasPrefix(line, "            ") && line[12] != ' ' {
			a.SSID = strings.TrimSuffix(strings.TrimSpace(line), ":")
			continue
		}
		switch {
		case strings.Contains(line, "PHY Mode:"):
			flds := strings.Fields(line)
			a.PHY = flds[len(flds)-1]
		case strings.Contains(line, "Channel:"):
			if m := reChannel.FindStringSubmatch(line); m != nil {
				a.Channel = m[1]
			}
			if m := reBand.FindStringSubmatch(line); m != nil {
				a.Band = m[1]
			}
		case strings.Contains(line, "Signal / Noise:"):
			if m := reSigNoise.FindStringSubmatch(line); m != nil {
				a.RSSI, a.Noise = m[1], m[2]
			}
		case strings.Contains(line, "Transmit Rate:"):
			flds := strings.Fields(line)
			a.TxRate = flds[len(flds)-1]
		case strings.Contains(line, "Security:"):
			a.Security = strings.TrimPrefix(strings.TrimSpace(line), "Security: ")
		}
	}
	return a
}

// ---------------------------------------------------------------------------
// netstat -s -p tcp (macOS TCP counters)
// ---------------------------------------------------------------------------

type TCPCounters struct {
	Sent, Retrans, BadConn, Resets string // empty = unavailable
}

var (
	rePktSent = regexp.MustCompile(`^\s*([0-9]+) packets? sent$`)
	reRetrans = regexp.MustCompile(`^\s*([0-9]+) data packets? \(.*\) retransmitted$`)
	reBadConn = regexp.MustCompile(`^\s*([0-9]+) bad connection attempts?$`)
	reResets  = regexp.MustCompile(`^\s*([0-9]+) resets? sent`)
)

// NetstatTCP ports parse_netstat_tcp: first match per counter wins.
func NetstatTCP(out string) TCPCounters {
	var c TCPCounters
	for _, line := range strings.Split(out, "\n") {
		if c.Sent == "" {
			if m := rePktSent.FindStringSubmatch(line); m != nil {
				c.Sent = m[1]
				continue
			}
		}
		if c.Retrans == "" {
			if m := reRetrans.FindStringSubmatch(line); m != nil {
				c.Retrans = m[1]
				continue
			}
		}
		if c.BadConn == "" {
			if m := reBadConn.FindStringSubmatch(line); m != nil {
				c.BadConn = m[1]
				continue
			}
		}
		if c.Resets == "" {
			if m := reResets.FindStringSubmatch(line); m != nil {
				c.Resets = m[1]
			}
		}
	}
	return c
}

// NetstatTCPWin parses Windows `netstat -s` (English): first match per
// counter wins, so the IPv4 section is the one reported.
func NetstatTCPWin(out string) TCPCounters {
	var c TCPCounters
	get := func(line string) string {
		i := strings.Index(line, "=")
		if i < 0 {
			return ""
		}
		return strings.TrimSpace(line[i+1:])
	}
	for _, line := range strings.Split(out, "\n") {
		t := strings.TrimSpace(line)
		switch {
		case c.Sent == "" && strings.HasPrefix(t, "Segments Sent"):
			c.Sent = get(t)
		case c.Retrans == "" && strings.HasPrefix(t, "Segments Retransmitted"):
			c.Retrans = get(t)
		case c.BadConn == "" && strings.HasPrefix(t, "Failed Connection Attempts"):
			c.BadConn = get(t)
		case c.Resets == "" && strings.HasPrefix(t, "Reset Connections"):
			c.Resets = get(t)
		}
	}
	return c
}

// TCPDelta ports tcp_delta: two snapshots -> "sent|re|bad|rst|pct" or "".
func TCPDelta(a, b TCPCounters) string {
	ai := counterInts(a)
	bi := counterInts(b)
	if ai == nil || bi == nil {
		return ""
	}
	ds, dr, dbad, drst := bi[0]-ai[0], bi[1]-ai[1], bi[2]-ai[2], bi[3]-ai[3]
	pct := ""
	if ds > 0 {
		pct = fmt.Sprintf("%.2f", 100*float64(dr)/float64(ds))
	}
	return fmt.Sprintf("%d|%d|%d|%d|%s", ds, dr, dbad, drst, pct)
}

func counterInts(c TCPCounters) []int64 {
	out := make([]int64, 4)
	for i, s := range []string{c.Sent, c.Retrans, c.BadConn, c.Resets} {
		if s == "" {
			if i == 0 {
				return nil // no sent counter -> unavailable (mirrors A[1]=="")
			}
			out[i] = 0
			continue
		}
		v, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			return nil
		}
		out[i] = v
	}
	return out
}

// GradeBufferbloat ports grade_bufferbloat: loaded/idle ratio -> A..F, "?" when idle<=0.
func GradeBufferbloat(idle, loaded float64) string {
	if idle <= 0 {
		return "?"
	}
	r := loaded / idle
	switch {
	case r < 1.5:
		return "A"
	case r < 3:
		return "B"
	case r < 5:
		return "C"
	case r < 10:
		return "D"
	default:
		return "F"
	}
}

// ---------------------------------------------------------------------------
// netsh wlan show interfaces (Windows Wi-Fi)
// ---------------------------------------------------------------------------

type NetshWlan struct {
	SSID, PHY, Channel, Band, Security string
	SignalPct                          *float64 // "Signal : 62%"
	RxMbps, TxMbps                     *float64
	Connected                          bool
}

// NetshWlanInfo parses `netsh wlan show interfaces` (English output).
func NetshWlanInfo(out string) NetshWlan {
	var w NetshWlan
	get := func(line string) string {
		i := strings.Index(line, ":")
		if i < 0 {
			return ""
		}
		return strings.TrimSpace(line[i+1:])
	}
	for _, line := range strings.Split(out, "\n") {
		t := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(t, "State"):
			w.Connected = strings.Contains(get(t), "connected") && !strings.Contains(get(t), "disconnected")
		case strings.HasPrefix(t, "SSID") && !strings.HasPrefix(t, "SSID BSSID"):
			if w.SSID == "" {
				w.SSID = get(t)
			}
		case strings.HasPrefix(t, "Radio type"):
			w.PHY = get(t)
		case strings.HasPrefix(t, "Band"):
			w.Band = strings.ReplaceAll(get(t), " ", "")
		case strings.HasPrefix(t, "Channel"):
			w.Channel = get(t)
		case strings.HasPrefix(t, "Receive rate"):
			w.RxMbps = f(get(t))
		case strings.HasPrefix(t, "Transmit rate"):
			w.TxMbps = f(get(t))
		case strings.HasPrefix(t, "Signal"):
			w.SignalPct = f(strings.TrimSuffix(get(t), "%"))
		case strings.HasPrefix(t, "Authentication"):
			w.Security = get(t)
		}
	}
	return w
}

// SignalPctToDBm converts Windows signal quality % to approximate dBm
// (quality = 2*(dBm+100), the conversion the Phase-0 Windows edition used).
func SignalPctToDBm(pct float64) float64 {
	if pct > 100 {
		pct = 100
	}
	return pct/2 - 100
}

// ---------------------------------------------------------------------------
// tracert (Windows, `tracert -d`) — best-effort English parse
// ---------------------------------------------------------------------------

var reTracertProbe = regexp.MustCompile(`(<?)([0-9]+) ms|(\*)`)

// Tracert parses `tracert -d` hop lines into the same TraceHop shape.
func Tracert(out string) []TraceHop {
	var hops []TraceHop
	for _, line := range strings.Split(out, "\n") {
		m := reHopLine.FindStringSubmatch(strings.TrimRight(line, "\r"))
		if m == nil {
			continue
		}
		hop, err := strconv.Atoi(m[1])
		if err != nil || hop > 64 {
			continue
		}
		rest := m[2]
		h := TraceHop{Hop: hop}
		var sum float64
		var n, stars int
		for _, pm := range reTracertProbe.FindAllStringSubmatch(rest, 3) {
			if pm[3] == "*" {
				stars++
				h.Sent++
				continue
			}
			v, _ := strconv.ParseFloat(pm[2], 64)
			if pm[1] == "<" {
				v = v / 2 // "<1 ms" -> 0.5
			}
			sum += v
			n++
			h.Sent++
		}
		if h.Sent == 0 {
			continue // header noise
		}
		flds := strings.Fields(rest)
		last := flds[len(flds)-1]
		if reIPv4ish(last) {
			h.IP = last
		}
		h.Recv = h.Sent - stars
		h.LossPct = round1(100.0 * float64(stars) / float64(h.Sent))
		if n > 0 {
			avg := round1(sum / float64(n))
			h.AvgMs = &avg
		}
		hops = append(hops, h)
	}
	return hops
}

var reV4 = regexp.MustCompile(`^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$`)

func reIPv4ish(s string) bool { return reV4.MatchString(s) }

// ---------------------------------------------------------------------------
// shared numeric formatting for evidence strings ("13.145" not "13.145000")
// ---------------------------------------------------------------------------

// Fnum formats a float with minimal digits, Phase-0-style raw look.
func Fnum(v float64) string { return strconv.FormatFloat(v, 'f', -1, 64) }

// Fmt mirrors Phase-0 fmt(): "-" for missing values.
func Fmt(p *float64) string {
	if p == nil {
		return "-"
	}
	return Fnum(*p)
}

// FmtS mirrors Phase-0 fmt() for strings.
func FmtS(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
