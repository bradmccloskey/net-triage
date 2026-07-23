// net-triage Phase 1 — single-binary port of the Phase-0 sweep + verdict
// engine. Collects NETWORK DIAGNOSTICS ONLY, writes JSON + TXT locally,
// optionally POSTs to the collector, announces + performs self-delete
// (disable with --keep).
package main

import (
	"bufio"
	"bytes"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"

	"github.com/bradmccloskey/net-triage/internal/collect"
	"github.com/bradmccloskey/net-triage/internal/report"
	"github.com/bradmccloskey/net-triage/internal/selfdelete"
	"github.com/bradmccloskey/net-triage/internal/target"
	"github.com/bradmccloskey/net-triage/internal/verdict"
)

const toolVersion = "0.2.0"

var stdin = bufio.NewReader(os.Stdin)

// ANSI helpers (plain when not a terminal)
var useColor = func() bool {
	fi, err := os.Stdout.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0 && os.Getenv("TERM") != "dumb"
}()

func color(code, s string) string {
	if !useColor {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

func cStep(n, msg string)  { fmt.Println(color("36", "["+n+"] "+msg)) }
func cSub(msg string)      { fmt.Println(color("90", "      "+msg)) }
func cGood(msg string)     { fmt.Println(color("32", "      "+msg)) }
func cWarnLine(msg string) { fmt.Println(color("33", "      "+msg)) }

func prompt(label string) string {
	fmt.Print(label)
	line, _ := stdin.ReadString('\n')
	return strings.TrimSpace(line)
}

func main() {
	var (
		fTarget    = flag.String("target", "", "host, host:port, or URL that is slow")
		fRunCode   = flag.String("run-code", "", "run code / ticket reference")
		fSymptom   = flag.String("symptom", "", "symptom description")
		fDesc      = flag.String("description", "", "one-line description")
		fOthers    = flag.String("others", "", "are coworkers also affected? (y/n)")
		fKeep      = flag.Bool("keep", false, "do not self-delete the binary when finished")
		fSkipTput  = flag.Bool("skip-throughput", false, "skip the ~30s throughput test")
		fPingCount = flag.Int("ping-count", 20, "pings per destination")
		fOutDir    = flag.String("out-dir", "", "report output directory (default: Desktop)")
		fYes       = flag.Bool("yes", false, "non-interactive: skip consent + intake prompts (requires --target)")
		fPostURL   = flag.String("post-url", "", "collector endpoint to POST the JSON report to (e.g. http://host:8086/api/reports)")
		fPostToken = flag.String("post-token", "", "collector bearer token (or env NET_TRIAGE_TOKEN)")
		fVersion   = flag.Bool("version", false, "print version and exit")
	)
	flag.Parse()

	if *fVersion {
		fmt.Printf("net-triage-go %s (%s/%s)\n", toolVersion, runtime.GOOS, runtime.GOARCH)
		return
	}

	fmt.Println()
	fmt.Println("  net-triage v" + toolVersion + " - network slowness snapshot")
	fmt.Println("  ---------------------------------------------------------------")
	fmt.Println("  This tool collects NETWORK DIAGNOSTICS ONLY from this computer:")
	fmt.Println("  connection/Wi-Fi info, IP/DNS/proxy/VPN configuration, ping and")
	fmt.Println("  path measurements, response-time tests to the app you name, and")
	fmt.Println("  a ~30s speed test. It does NOT read files, keystrokes, browsing")
	fmt.Println("  history, or passwords. Machine name, username and internal IPs")
	fmt.Println("  ARE included (IT needs them to help you).")
	fmt.Println()
	fmt.Println("  The report is saved locally for you to send back to IT.")
	if !*fKeep {
		fmt.Println("  When finished, this program deletes ITSELF (the report stays).")
	}
	fmt.Println("  Takes about 2 minutes. Please leave the window open.")
	fmt.Println()
	if !*fYes {
		prompt("  Press ENTER to start (or Ctrl+C to cancel) ")
	}

	startUTC := time.Now().UTC().Format("2006-01-02 15:04:05")
	startLocal := time.Now().Format("2006-01-02 15:04:05 -0700")
	t0 := time.Now()

	// ---- intake ----
	rawTarget := *fTarget
	if rawTarget == "" {
		if *fYes {
			fmt.Println("  --yes requires --target")
			os.Exit(2)
		}
		rawTarget = prompt("  What is slow? Enter the website/app address (e.g. https://app.example.com or servername): ")
	}
	tgt := target.Parse(rawTarget)
	for tgt == nil {
		if *fYes {
			fmt.Println("  could not parse --target")
			os.Exit(2)
		}
		rawTarget = prompt("  Couldn't read that. Try again (e.g. https://app.example.com, server:8443, or 10.1.2.3): ")
		tgt = target.Parse(rawTarget)
	}

	symptom := *fSymptom
	if symptom == "" && !*fYes {
		fmt.Println()
		fmt.Println("  What kind of slow?  1) pages load slowly  2) file transfers are slow")
		fmt.Println("                      3) typing/screen lags (RDP/VDI/VoIP)  4) everything  5) other")
		switch prompt("  Enter 1-5: ") {
		case "1":
			symptom = "slow page loads"
		case "2":
			symptom = "slow transfers"
		case "3":
			symptom = "interactive lag"
		case "4":
			symptom = "everything slow"
		default:
			symptom = "other"
		}
	}
	desc := *fDesc
	if desc == "" && !*fYes {
		desc = prompt("  One line: what are you seeing? (optional, ENTER to skip): ")
	}
	others := *fOthers
	if others == "" && !*fYes {
		others = prompt("  Are coworkers also affected? (y/n/don't know): ")
	}
	runCode := *fRunCode
	if runCode == "" {
		runCode = "adhoc-" + time.Now().Format("200601021504")
	}
	fmt.Println()

	r := &report.Report{}
	r.Meta = report.Meta{
		Tool: "net-triage-go", Version: toolVersion, RunCode: runCode,
		StartUTC: startUTC, StartLoc: startLocal, PingCount: *fPingCount,
		Platform: runtime.GOOS, Arch: runtime.GOARCH,
	}
	r.Intake = report.Intake{
		TargetRaw: report.Str(rawTarget), Symptom: report.Str(symptom),
		Description: report.Str(desc), OthersAffected: report.Str(others),
	}
	collect.Progress = cSub

	s0 := collect.TCPCountersNow()

	cStep("1/8", "Device & interface info...")
	collect.Device(r)
	wifiJoin := collect.Iface(r)
	collect.IPStack(r)
	if name := strVal(r.Interface.Active.Name); name != "" {
		via := ""
		if r.Interface.Active.IsVPN {
			via = " [VPN tunnel]"
		}
		cGood(fmtOr(r.Interface.Active.IP) + " via " + name + via)
		if pn := strVal(r.Interface.Physical.Name); pn != "" {
			cSub("underlay: " + pn + " (gw " + strVal(r.Interface.Physical.Gateway) + ")")
		}
	} else {
		cWarnLine("no active interface with a default route found")
	}

	cStep("2/8", "Ping series (gateway / DNS / internet / target, concurrent)...")
	collect.Pings(r, tgt.Host, *fPingCount)

	cStep("3/8", "DNS timing...")
	collect.DNSTiming(r, tgt.Host, collect.ControlHost)

	cStep("4/8", "Path trace...")
	collect.Trace(r)

	cStep("5/8", "App response: TCP / TLS / first byte...")
	collect.App(r, tgt)

	s1 := collect.TCPCountersNow()

	if *fSkipTput {
		cStep("6/8", "Throughput test skipped (--skip-throughput).")
		r.Throughput = report.Throughput{Skipped: true}
	} else {
		cStep("6/8", "Throughput + latency-under-load (~30s)...")
		collect.Throughput(r)
	}

	cStep("7/8", "TCP counters + Wi-Fi details...")
	s2 := collect.TCPCountersNow()
	collect.TCPDeltas(r, s0, s1, s2, !*fSkipTput)
	wifiJoin()

	cStep("8/8", "Analyzing...")
	dur := float64(int(time.Since(t0).Seconds()))
	r.Meta.Duration = &dur
	r.Verdicts = verdict.Compute(r)
	if r.Errors == nil {
		r.Errors = []string{}
	}

	// ---- write reports ----
	outDir := *fOutDir
	if outDir == "" {
		outDir = filepath.Join(homeDir(), "Desktop")
	}
	if st, err := os.Stat(outDir); err != nil || !st.IsDir() {
		outDir = homeDir()
	}
	stamp := time.Now().Format("20060102-150405")
	safe := regexp.MustCompile(`[^A-Za-z0-9_-]`).ReplaceAllString(runCode, "_")
	jsonPath := filepath.Join(outDir, "nettriage-"+safe+"-"+stamp+".json")
	txtPath := filepath.Join(outDir, "nettriage-"+safe+"-"+stamp+".txt")
	jsonBytes, err := marshalReport(r)
	if err != nil {
		fmt.Println("  FATAL: could not serialize report:", err)
		os.Exit(1)
	}
	if err := os.WriteFile(jsonPath, jsonBytes, 0o644); err != nil {
		fmt.Println("  could not write JSON report:", err)
	}
	if err := os.WriteFile(txtPath, []byte(renderTxt(r, jsonPath)), 0o644); err != nil {
		fmt.Println("  could not write TXT report:", err)
	}

	// ---- user summary ----
	fmt.Println()
	fmt.Println("  =============================================================")
	fmt.Println("  " + r.Verdicts.Headline)
	fmt.Println("  =============================================================")
	for _, it := range r.Verdicts.Items {
		code := "90"
		switch it.Status {
		case "PASS":
			code = "32"
		case "WARN":
			code = "33"
		case "FAIL":
			code = "31"
		}
		fmt.Println(color(code, fmt.Sprintf("   [%-8s] %-14s %s", it.Status, it.Layer, it.Evidence)))
	}
	fmt.Println()
	fmt.Println(color("36", fmt.Sprintf("  Done in %.0fs. Reports:", dur)))
	fmt.Println("   " + jsonPath)
	fmt.Println("   " + txtPath)

	// ---- optional POST to collector ----
	if *fPostURL != "" {
		token := *fPostToken
		if token == "" {
			token = os.Getenv("NET_TRIAGE_TOKEN")
		}
		postReport(*fPostURL, token, jsonBytes)
	} else {
		fmt.Println("   Attach BOTH files to your ticket / email them back to IT.")
	}
	fmt.Println()

	// ---- self-delete (announced; --keep to skip) ----
	if !*fKeep {
		if exe, err := os.Executable(); err == nil {
			fmt.Println(color("90", "  Cleaning up: removing this program ("+filepath.Base(exe)+"). Your reports stay."))
			if err := selfdelete.Remove(exe); err != nil {
				cSub("self-delete failed (fine to delete manually)")
			}
		}
	}
	if !*fYes {
		prompt("  Press ENTER to close ")
	}
}

func postReport(url, token string, body []byte) {
	req, err := http.NewRequest("POST", url, bytes.NewReader(body))
	if err != nil {
		fmt.Println("   upload failed:", err)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	client := &http.Client{Timeout: 15 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		fmt.Println("   upload failed (report is saved locally):", err)
		return
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
	if resp.StatusCode == 200 {
		cGood("report uploaded to collector: " + strings.TrimSpace(string(respBody)))
	} else {
		fmt.Printf("   upload rejected (HTTP %d): %s - report is saved locally\n", resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
}

func homeDir() string {
	h, err := os.UserHomeDir()
	if err != nil {
		return "."
	}
	return h
}

func strVal(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func fmtOr(p *string) string {
	if p == nil || *p == "" {
		return "-"
	}
	return *p
}
