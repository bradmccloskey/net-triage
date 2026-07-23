package parse

import "testing"

// Fixtures are synthetic; no real traceroutes or scans were captured.

const pingFixture = `PING 1.1.1.1 (1.1.1.1): 56 data bytes
64 bytes from 1.1.1.1: icmp_seq=0 ttl=58 time=12.1 ms
64 bytes from 1.1.1.1: icmp_seq=1 ttl=58 time=14.1 ms
64 bytes from 1.1.1.1: icmp_seq=3 ttl=58 time=13.1 ms

--- 1.1.1.1 ping statistics ---
4 packets transmitted, 3 packets received, 25.0% packet loss
round-trip min/avg/max/stddev = 12.1/13.1/14.1/0.8 ms
`

const pingAllLost = `PING 10.9.9.9 (10.9.9.9): 56 data bytes

--- 10.9.9.9 ping statistics ---
5 packets transmitted, 0 packets received, 100.0% packet loss
`

func fv(t *testing.T, p *float64, want float64, name string) {
	t.Helper()
	if p == nil {
		t.Fatalf("%s: nil, want %v", name, want)
	}
	if *p != want {
		t.Errorf("%s = %v, want %v", name, *p, want)
	}
}

func TestPing(t *testing.T) {
	st := Ping(pingFixture)
	fv(t, st.Sent, 4, "sent")
	fv(t, st.Recv, 3, "recv")
	fv(t, st.Loss, 25.0, "loss")
	fv(t, st.Avg, 13.1, "avg")
	fv(t, st.Jitter, 1.5, "jitter mean-diff")

	st = Ping(pingAllLost)
	fv(t, st.Loss, 100.0, "all-lost loss")
	if st.Avg != nil {
		t.Error("no avg when all lost")
	}
	if st.Jitter != nil {
		t.Error("no jitter when no replies")
	}
}

const traceFixture = `traceroute to 1.1.1.1 (1.1.1.1), 12 hops max, 40 byte packets
 1  192.168.10.1  1.505 ms  1.101 ms  1.203 ms
 2  203.0.113.2  2.675 ms * 2.801 ms
 3  * * *
 4  1.1.1.1  12.1 ms  12.3 ms  12.5 ms
`

func TestTraceroute(t *testing.T) {
	hops := Traceroute(traceFixture)
	if len(hops) != 4 {
		t.Fatalf("hops = %d, want 4", len(hops))
	}
	h := hops[0]
	if h.Hop != 1 || h.IP != "192.168.10.1" || h.Sent != 3 || h.Recv != 3 || h.LossPct != 0.0 || h.AvgMs == nil || *h.AvgMs != 1.3 {
		t.Errorf("hop1 = %+v", h)
	}
	if hops[1].LossPct != 33.3 {
		t.Errorf("hop2 loss = %v, want 33.3", hops[1].LossPct)
	}
	if hops[2].IP != "" || hops[2].LossPct != 100.0 {
		t.Errorf("hop3 = %+v", hops[2])
	}
	if hops[3].IP != "1.1.1.1" {
		t.Errorf("hop4 ip = %q", hops[3].IP)
	}
}

const airportFixture = `Wi-Fi:

      Interfaces:
        en1:
          Card Type: Wi-Fi  (0x14E4, 0x4388)
          Status: Connected
          Current Network Information:
            <redacted>:
              PHY Mode: 802.11ax
              Channel: 37 (6GHz, 160MHz)
              Country Code: US
              Network Type: Infrastructure
              Security: WPA2/WPA3 Personal
              Signal / Noise: -58 dBm / -93 dBm
              Transmit Rate: 1921
              MCS Index: 9
        awdl0:
          MAC Address: aa:bb:cc:dd:ee:ff
`

func TestAirportInfo(t *testing.T) {
	a := AirportInfo(airportFixture, "en1")
	if a.SSID != "<redacted>" {
		t.Errorf("ssid = %q", a.SSID)
	}
	if a.PHY != "802.11ax" || a.Channel != "37" || a.Band != "6GHz" {
		t.Errorf("phy/ch/band = %q/%q/%q", a.PHY, a.Channel, a.Band)
	}
	if a.RSSI != "-58" || a.Noise != "-93" || a.TxRate != "1921" {
		t.Errorf("rssi/noise/tx = %q/%q/%q", a.RSSI, a.Noise, a.TxRate)
	}
	if a.Security != "WPA2/WPA3 Personal" {
		t.Errorf("security = %q", a.Security)
	}
	// wrong interface -> nothing
	if b := AirportInfo(airportFixture, "en0"); b.RSSI != "" {
		t.Errorf("en0 should be empty, got %+v", b)
	}
}

const netstatFixture = `tcp:
	123456 packets sent
		100000 data packets (98765432 bytes)
		1234 data packets (555555 bytes) retransmitted
		12 bad connection attempts
		345 resets sent
`

func TestNetstatTCPAndDelta(t *testing.T) {
	c := NetstatTCP(netstatFixture)
	if c.Sent != "123456" || c.Retrans != "1234" || c.BadConn != "12" || c.Resets != "345" {
		t.Errorf("counters = %+v", c)
	}
	c2 := TCPCounters{Sent: "133456", Retrans: "1334", BadConn: "13", Resets: "350"}
	d := TCPDelta(c, c2)
	if d != "10000|100|1|5|1.00" {
		t.Errorf("delta = %q", d)
	}
	if TCPDelta(TCPCounters{}, c2) != "" {
		t.Error("missing snapshot should give empty delta")
	}
	// zero traffic -> pct empty
	if d := TCPDelta(c, c); d != "0|0|0|0|" {
		t.Errorf("zero delta = %q", d)
	}
}

const netstatWinFixture = `
IPv4 Statistics

  Packets Received                   = 987654

TCP Statistics for IPv4

  Active Opens                        = 1234
  Passive Opens                       = 56
  Failed Connection Attempts          = 12
  Reset Connections                   = 345
  Current Connections                 = 42
  Segments Received                   = 123456
  Segments Sent                       = 234567
  Segments Retransmitted              = 89

TCP Statistics for IPv6

  Segments Sent                       = 999
`

func TestNetstatTCPWin(t *testing.T) {
	c := NetstatTCPWin(netstatWinFixture)
	if c.Sent != "234567" || c.Retrans != "89" || c.BadConn != "12" || c.Resets != "345" {
		t.Errorf("counters = %+v", c)
	}
}

func TestGradeBufferbloat(t *testing.T) {
	cases := []struct {
		idle, loaded float64
		want         string
	}{
		{10, 12, "A"}, {10, 25, "B"}, {10, 40, "C"}, {10, 80, "D"}, {10, 150, "F"}, {0, 50, "?"},
	}
	for _, c := range cases {
		if got := GradeBufferbloat(c.idle, c.loaded); got != c.want {
			t.Errorf("grade(%v,%v) = %q, want %q", c.idle, c.loaded, got, c.want)
		}
	}
}

const netshFixture = `
There is 1 interface on the system:

    Name                   : Wi-Fi
    Description            : Intel(R) Wi-Fi 6E AX211 160MHz
    GUID                   : 6e2f0a5b-1234-4321-9abc-0123456789ab
    Physical address       : a4:b1:c1:d2:e3:f4
    Interface type         : Primary
    State                  : connected
    SSID                   : CorpNet
    BSSID                  : 10:20:30:40:50:60
    Network type           : Infrastructure
    Radio type             : 802.11ax
    Authentication         : WPA2-Enterprise
    Cipher                 : CCMP
    Connection mode        : Profile
    Band                   : 5 GHz
    Channel                : 44
    Receive rate (Mbps)    : 1201
    Transmit rate (Mbps)   : 1201
    Signal                 : 62%
    Profile                : CorpNet

    Hosted network status  : Not available
`

func TestNetshWlanInfo(t *testing.T) {
	w := NetshWlanInfo(netshFixture)
	if !w.Connected {
		t.Error("should be connected")
	}
	if w.SSID != "CorpNet" || w.PHY != "802.11ax" || w.Band != "5GHz" || w.Channel != "44" {
		t.Errorf("ssid/phy/band/ch = %q/%q/%q/%q", w.SSID, w.PHY, w.Band, w.Channel)
	}
	fv(t, w.SignalPct, 62, "signal pct")
	fv(t, w.RxMbps, 1201, "rx")
	fv(t, w.TxMbps, 1201, "tx")
	if got := SignalPctToDBm(62); got != -69 {
		t.Errorf("dBm = %v, want -69", got)
	}
	if w.Security != "WPA2-Enterprise" {
		t.Errorf("security = %q", w.Security)
	}
}

const tracertFixture = `
Tracing route to 1.1.1.1 over a maximum of 12 hops

  1    <1 ms    <1 ms    <1 ms  192.168.1.1
  2     3 ms     4 ms     3 ms  100.64.0.1
  3     *        *        *     Request timed out.
  4    12 ms     *       13 ms  1.1.1.1

Trace complete.
`

func TestTracert(t *testing.T) {
	hops := Tracert(tracertFixture)
	if len(hops) != 4 {
		t.Fatalf("hops = %d, want 4: %+v", len(hops), hops)
	}
	if hops[0].IP != "192.168.1.1" || hops[0].AvgMs == nil || *hops[0].AvgMs != 0.5 {
		t.Errorf("hop1 = %+v", hops[0])
	}
	if hops[1].AvgMs == nil || *hops[1].AvgMs != 3.3 {
		t.Errorf("hop2 avg = %+v", hops[1])
	}
	if hops[2].IP != "" || hops[2].LossPct != 100.0 {
		t.Errorf("hop3 = %+v", hops[2])
	}
	if hops[3].IP != "1.1.1.1" || hops[3].LossPct != 33.3 {
		t.Errorf("hop4 = %+v", hops[3])
	}
}

func TestFmtHelpers(t *testing.T) {
	if Fmt(nil) != "-" {
		t.Error("Fmt(nil)")
	}
	v := 5.0
	if Fmt(&v) != "5" {
		t.Errorf("Fmt(5) = %q", Fmt(&v))
	}
	if FmtS("") != "-" || FmtS("x") != "x" {
		t.Error("FmtS")
	}
	if Fnum(13.145) != "13.145" {
		t.Errorf("Fnum = %q", Fnum(13.145))
	}
}
