// Package collect gathers every report section. Cross-platform probes
// (DNS timing, TCP/TLS/TTFB, throughput) are native Go; OS context and ICMP
// use per-platform files (_darwin.go / _windows.go), mirroring Phase 0.
package collect

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/bradmccloskey/net-triage/internal/parse"
	"github.com/bradmccloskey/net-triage/internal/report"
	"github.com/bradmccloskey/net-triage/internal/target"
)

const (
	ControlHost    = "www.microsoft.com"
	ThroughputBase = "https://speed.cloudflare.com"
)

// Progress is called with sub-step messages (set by main for console output).
var Progress = func(string) {}

var errMu sync.Mutex

func addErr(r *report.Report, section, msg string) {
	errMu.Lock()
	defer errMu.Unlock()
	r.Errors = append(r.Errors, section+": "+msg)
}

func round1(v float64) float64 {
	s, _ := strconv.ParseFloat(fmt.Sprintf("%.1f", v), 64)
	return s
}

// ---------------------------------------------------------------------------
// ping suite (port of run_pings): resolve target, dedupe, ping concurrently
// ---------------------------------------------------------------------------

func Pings(r *report.Report, targetHost string, count int) {
	// resolve target first (system resolver, 3s, v4)
	targetIP := ""
	if target.IsIPLiteral(targetHost) {
		targetIP = targetHost
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if ips, err := net.DefaultResolver.LookupIP(ctx, "ip4", targetHost); err == nil && len(ips) > 0 {
			targetIP = ips[0].String()
		}
	}
	r.Meta.TargetIP = report.Str(targetIP)

	gw := sv(r.Interface.Active.Gateway)
	physGw := sv(r.Interface.Physical.Gateway)

	type job struct{ key, ip string }
	var jobs []job
	if gw != "" && target.IsPingableGw(gw) {
		jobs = append(jobs, job{"gateway", gw})
	}
	if physGw != "" && target.IsPingableGw(physGw) && physGw != gw {
		jobs = append(jobs, job{"gateway_physical", physGw})
	}
	dns := r.IPStack.DNSServers
	if len(dns) > 0 {
		jobs = append(jobs, job{"dns1", dns[0]})
	}
	if len(dns) > 1 {
		jobs = append(jobs, job{"dns2", dns[1]})
	}
	jobs = append(jobs, job{"internet_8888", "8.8.8.8"}, job{"internet_1111", "1.1.1.1"})
	if targetIP != "" {
		jobs = append(jobs, job{"target", targetIP})
	}

	seen := map[string]string{} // ip -> first key
	var wg sync.WaitGroup
	var mu sync.Mutex
	results := map[string]*report.PingEntry{}
	for _, j := range jobs {
		if firstKey, dup := seen[j.ip]; dup {
			results[j.key] = &report.PingEntry{IP: report.Str(j.ip), SameAs: firstKey}
			continue
		}
		seen[j.ip] = j.key
		Progress(fmt.Sprintf("pinging %s (%s)...", j.key, j.ip))
		wg.Add(1)
		go func(j job) {
			defer wg.Done()
			st := pingHost(j.ip, count)
			e := &report.PingEntry{IP: report.Str(j.ip), Measured: true,
				Sent: st.Sent, Received: st.Recv, LossPct: st.Loss,
				MinMs: st.Min, AvgMs: st.Avg, MaxMs: st.Max, JitterMs: st.Jitter}
			mu.Lock()
			results[j.key] = e
			mu.Unlock()
		}(j)
	}
	wg.Wait()

	if gw == "" || !target.IsPingableGw(gw) {
		results["gateway"] = &report.PingEntry{IP: report.Str(gw), Untestable: true}
	}
	setPings(&r.Pings, results)
}

func setPings(p *report.Pings, m map[string]*report.PingEntry) {
	p.Gateway = m["gateway"]
	p.GatewayPhysical = m["gateway_physical"]
	p.DNS1 = m["dns1"]
	p.DNS2 = m["dns2"]
	p.Target = m["target"]
	p.Internet8888 = m["internet_8888"]
	p.Internet1111 = m["internet_1111"]
}

func sv(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// ---------------------------------------------------------------------------
// DNS timing (port of run_dns_timing) — native per-server queries
// ---------------------------------------------------------------------------

func DNSTiming(r *report.Report, targetHost, controlHost string) {
	if target.IsIPLiteral(targetHost) {
		r.DNS.TargetSkipped = true
	}
	for _, name := range []string{targetHost, controlHost} {
		slot := "control"
		if name == targetHost {
			slot = "target"
		}
		if slot == "target" && r.DNS.TargetSkipped {
			continue
		}
		for _, srv := range r.IPStack.DNSServers {
			ms, answer, ok := queryA(srv, name, 2*time.Second)
			l := report.DNSLookup{Slot: slot, Server: report.Str(srv), OK: ok, Answer: report.Str(answer)}
			if ms >= 0 {
				l.Ms = report.Num(ms)
			}
			r.DNS.Lookups = append(r.DNS.Lookups, l)
		}
	}
}

// queryA resolves name as an A record against one specific server.
// Returns wall-clock ms (rounded), first v4 answer, and success.
func queryA(server, name string, timeout time.Duration) (float64, string, bool) {
	res := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, net.JoinHostPort(server, "53"))
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	t0 := time.Now()
	ips, err := res.LookupIP(ctx, "ip4", name)
	ms := round1(float64(time.Since(t0).Microseconds()) / 1000)
	if err != nil || len(ips) == 0 {
		return ms, "", false
	}
	return ms, ips[0].String(), true
}

// ---------------------------------------------------------------------------
// path trace (target only; Phase 0 also traced 1.1.1.1 but never used it)
// ---------------------------------------------------------------------------

func Trace(r *report.Report) {
	tip := sv(r.Meta.TargetIP)
	if tip == "" {
		return
	}
	Progress(fmt.Sprintf("tracing path to target (%s)...", tip))
	hops := tracePath(tip)
	for _, h := range hops {
		hop := float64(h.Hop)
		sent := float64(h.Sent)
		recv := float64(h.Recv)
		loss := h.LossPct
		r.Path.Hops = append(r.Path.Hops, report.Hop{
			Hop: &hop, IP: report.Str(h.IP), Sent: &sent, Received: &recv,
			LossPct: &loss, AvgMs: h.AvgMs,
		})
		if h.IP == tip {
			r.Path.ReachedTarget = true
		}
	}
}

// ---------------------------------------------------------------------------
// app response (port of run_appresponse) — native TCP/TLS/TTFB timing
// ---------------------------------------------------------------------------

type appSample struct {
	tcp, tls, ttfb, total *float64
	code                  int
	ok                    bool
}

func App(r *report.Report, tgt *target.Target) {
	url := ""
	connectOnly := false
	switch {
	case tgt.IsURL:
		url = tgt.Raw
	case tgt.Scheme == "tcp":
		connectOnly = true
	default:
		url = fmt.Sprintf("https://%s:%d%s", tgt.Host, tgt.Port, tgt.Path)
	}

	var targetSamples, controlSamples []appSample
	for i := 0; i < 3; i++ {
		if connectOnly {
			targetSamples = append(targetSamples, tcpConnectSample(tgt.Host, tgt.Port))
		} else {
			targetSamples = append(targetSamples, httpSample(url))
		}
	}
	for i := 0; i < 2; i++ {
		controlSamples = append(controlSamples, httpSample("https://"+ControlHost+"/"))
	}
	r.AppResponse.Target = appMedian(targetSamples)
	r.AppResponse.Control = appMedian(controlSamples)
}

func tcpConnectSample(host string, port int) appSample {
	t0 := time.Now()
	c, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), 15*time.Second)
	ms := round1(float64(time.Since(t0).Microseconds()) / 1000)
	if err != nil {
		return appSample{}
	}
	c.Close()
	return appSample{tcp: &ms, total: &ms, ok: true}
}

func httpSample(url string) appSample {
	var connStart, connDone, tlsStart, tlsDone, firstByte time.Time
	trace := &httptrace.ClientTrace{
		ConnectStart: func(_, _ string) {
			if connStart.IsZero() {
				connStart = time.Now()
			}
		},
		ConnectDone: func(_, _ string, err error) {
			if err == nil && connDone.IsZero() {
				connDone = time.Now()
			}
		},
		TLSHandshakeStart: func() {
			if tlsStart.IsZero() {
				tlsStart = time.Now()
			}
		},
		TLSHandshakeDone: func(_ tls.ConnectionState, err error) {
			if err == nil && tlsDone.IsZero() {
				tlsDone = time.Now()
			}
		},
		GotFirstResponseByte: func() {
			if firstByte.IsZero() {
				firstByte = time.Now()
			}
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), "GET", url, nil)
	if err != nil {
		return appSample{}
	}
	client := &http.Client{
		Transport: &http.Transport{DisableKeepAlives: true, Proxy: http.ProxyFromEnvironment},
		// like curl without -L: report the first response, don't follow
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	t0 := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return appSample{}
	}
	io.Copy(io.Discard, resp.Body) //nolint:errcheck — partial body on timeout is fine (curl behaved the same)
	resp.Body.Close()
	total := round1(float64(time.Since(t0).Microseconds()) / 1000)

	s := appSample{code: resp.StatusCode, total: &total, ok: true}
	if !connStart.IsZero() && !connDone.IsZero() {
		v := round1(float64(connDone.Sub(connStart).Microseconds()) / 1000)
		s.tcp = &v
	}
	ttfbRef := connDone
	if !tlsStart.IsZero() && !tlsDone.IsZero() {
		v := round1(float64(tlsDone.Sub(tlsStart).Microseconds()) / 1000)
		s.tls = &v
		ttfbRef = tlsDone
	}
	if !firstByte.IsZero() && !ttfbRef.IsZero() {
		v := round1(float64(firstByte.Sub(ttfbRef).Microseconds()) / 1000)
		s.ttfb = &v
	}
	return s
}

// appMedian ports app_median: per-metric lower median across ok samples,
// last sample's HTTP status. Returns nil when every sample failed.
func appMedian(samples []appSample) *report.AppTiming {
	var tcp, tlsv, ttfb, total []float64
	code := -1
	n := 0
	for _, s := range samples {
		if !s.ok {
			continue
		}
		n++
		if s.tcp != nil {
			tcp = append(tcp, *s.tcp)
		}
		if s.tls != nil {
			tlsv = append(tlsv, *s.tls)
		}
		if s.ttfb != nil {
			ttfb = append(ttfb, *s.ttfb)
		}
		if s.total != nil {
			total = append(total, *s.total)
		}
		if s.code > 0 {
			code = s.code
		}
	}
	if n == 0 {
		return nil
	}
	m := &report.AppTiming{
		TCPMs: median(tcp), TLSMs: median(tlsv), TTFBMs: median(ttfb), TotalMs: median(total),
	}
	if code > 0 {
		c := float64(code)
		m.HTTPStatus = &c
	}
	return m
}

// median is Phase-0's a[int((n+1)/2)] (1-based) = lower median.
func median(vals []float64) *float64 {
	if len(vals) == 0 {
		return nil
	}
	s := append([]float64(nil), vals...)
	sort.Float64s(s)
	v := s[(len(s)-1)/2]
	return &v
}

// ---------------------------------------------------------------------------
// throughput + latency-under-load (port of run_throughput)
// ---------------------------------------------------------------------------

func Throughput(r *report.Report) {
	t := &r.Throughput
	t.Endpoint = report.Str(ThroughputBase)

	// idle baselines from the ping suite
	if e := r.Pings.Gateway; e != nil && e.Measured {
		t.IdleGwMs = e.AvgMs
	}
	if t.IdleGwMs == nil {
		if e := r.Pings.GatewayPhysical; e != nil && e.Measured {
			t.IdleGwMs = e.AvgMs
		}
	}
	if e := r.Pings.Internet1111; e != nil && e.Measured {
		t.IdleInetMs = e.AvgMs
	}

	loadGw := sv(r.Interface.Active.Gateway)
	if !target.IsPingableGw(loadGw) {
		loadGw = sv(r.Interface.Physical.Gateway)
	}

	// background load-pinger (gateway + 1.1.1.1 every ~200ms)
	stop := make(chan struct{})
	var loadGwMs, loadInetMs []float64
	loaderDone := make(chan struct{})
	go func() {
		defer close(loaderDone)
		for {
			select {
			case <-stop:
				return
			default:
			}
			if loadGw != "" && target.IsPingableGw(loadGw) {
				if ms, ok := pingOnce(loadGw, time.Second); ok {
					loadGwMs = append(loadGwMs, ms)
				}
			}
			if ms, ok := pingOnce("1.1.1.1", time.Second); ok {
				loadInetMs = append(loadInetMs, ms)
			}
			select {
			case <-stop:
				return
			case <-time.After(200 * time.Millisecond):
			}
		}
	}()

	// Unlike the Phase-0 single-curl (one 25MB GET), loop transfers until the
	// ~10s the capture spec asks for — otherwise fast links finish in <1s and
	// latency-under-load never gets a sample window.
	Progress("download test (~10s)...")
	dlBytes, dlSecs, dlErr := repeatTransfer(10*time.Second, 15*time.Second, func(budget time.Duration) (int64, error) {
		return download(ThroughputBase+"/__down?bytes=26214400", budget)
	})
	if dlBytes > 0 && dlSecs > 0 {
		t.DownloadMbps = report.Num(round1(float64(dlBytes) * 8 / dlSecs / 1e6))
	} else if dlErr != nil {
		t.Error = report.Str("download: " + truncate(dlErr.Error(), 120))
	}

	Progress("upload test (~10s)...")
	ulBytes, ulSecs, ulErr := repeatTransfer(10*time.Second, 15*time.Second, func(budget time.Duration) (int64, error) {
		return upload(ThroughputBase+"/__up", 8*1024*1024, budget)
	})
	if ulBytes > 0 && ulSecs > 0 {
		t.UploadMbps = report.Num(round1(float64(ulBytes) * 8 / ulSecs / 1e6))
	} else if ulErr != nil && t.Error == nil {
		t.Error = report.Str("upload: " + truncate(ulErr.Error(), 120))
	}

	close(stop)
	<-loaderDone
	// mirror Phase-0: need more than 3 samples for a loaded average
	if len(loadGwMs) > 3 {
		t.LoadedGwMs = report.Num(round1(avg(loadGwMs)))
	}
	if len(loadInetMs) > 3 {
		t.LoadedInetMs = report.Num(round1(avg(loadInetMs)))
	}
	if t.IdleInetMs != nil && t.LoadedInetMs != nil {
		t.BufferbloatGrade = report.Str(parse.GradeBufferbloat(*t.IdleInetMs, *t.LoadedInetMs))
	} else if t.IdleGwMs != nil && t.LoadedGwMs != nil {
		t.BufferbloatGrade = report.Str(parse.GradeBufferbloat(*t.IdleGwMs, *t.LoadedGwMs))
	}
}

func avg(v []float64) float64 {
	s := 0.0
	for _, x := range v {
		s += x
	}
	return s / float64(len(v))
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// repeatTransfer runs one transfer leg repeatedly until minDur has elapsed
// (hard stop at budget). Partial data still counts (curl reported speed on
// --max-time expiry too); an error on the FIRST attempt is reported, later
// failures just end the loop.
func repeatTransfer(minDur, budget time.Duration, leg func(time.Duration) (int64, error)) (int64, float64, error) {
	t0 := time.Now()
	var total int64
	for i := 0; ; i++ {
		elapsed := time.Since(t0)
		if elapsed >= minDur || elapsed >= budget {
			break
		}
		n, err := leg(budget - elapsed)
		total += n
		if err != nil {
			if i == 0 && total == 0 {
				return 0, 0, err
			}
			break
		}
	}
	return total, time.Since(t0).Seconds(), nil
}

// download reads the body until EOF or deadline.
func download(url string, budget time.Duration) (int64, error) {
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true, Proxy: http.ProxyFromEnvironment}}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	n, _ := io.Copy(io.Discard, resp.Body)
	return n, nil
}

type countReader struct {
	data []byte
	pos  int
	n    *int64
}

func (c *countReader) Read(p []byte) (int, error) {
	if c.pos >= len(c.data) {
		return 0, io.EOF
	}
	k := copy(p, c.data[c.pos:])
	c.pos += k
	*c.n += int64(k)
	return k, nil
}

var uploadBuf []byte

func upload(url string, size int, budget time.Duration) (int64, error) {
	if len(uploadBuf) != size {
		uploadBuf = make([]byte, size)
		rand.Read(uploadBuf) //nolint:errcheck — crypto/rand.Read never fails on supported platforms
	}
	var sent int64
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "POST", url, &countReader{data: uploadBuf, n: &sent})
	req.Header.Set("Content-Type", "application/octet-stream")
	req.ContentLength = int64(size)
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true, Proxy: http.ProxyFromEnvironment}}
	resp, err := client.Do(req)
	if err != nil {
		if sent > 0 {
			return sent, nil // partial upload still measures the pipe
		}
		return 0, err
	}
	io.Copy(io.Discard, resp.Body) //nolint:errcheck
	resp.Body.Close()
	return sent, nil
}

// ---------------------------------------------------------------------------
// TCP counters (snapshots + deltas, port of tcp_snapshot/tcp_delta usage)
// ---------------------------------------------------------------------------

func TCPCountersNow() parse.TCPCounters { return tcpSnapshot() }

// TCPDeltas fills r.TCPStats from three snapshots (start, pre-throughput,
// end), replicating the idle/load/total split and the zeroed-counter guard.
func TCPDeltas(r *report.Report, s0, s1, s2 parse.TCPCounters, throughputRan bool) {
	idle := parse.TCPDelta(s0, s1)
	load := ""
	if throughputRan {
		load = parse.TCPDelta(s1, s2)
	}
	total := parse.TCPDelta(s0, s2)
	if total != "" {
		dsent := total[:indexOf(total, '|')]
		if dsent == "0" || dsent == "" {
			idle, load, total = "", "", ""
			addErr(r, "tcpstats", "TCP counters read as zero (restricted for non-admin) - section unavailable")
		}
	}
	if idle == "" && total == "" {
		r.TCPStats = report.TCPStats{Available: false, Note: tcpUnavailableNote}
		return
	}
	r.TCPStats = report.TCPStats{Available: true, IdleDelta: idle, LoadDelta: load, TotalDelta: total}
}

func indexOf(s string, c byte) int {
	for i := 0; i < len(s); i++ {
		if s[i] == c {
			return i
		}
	}
	return len(s)
}
