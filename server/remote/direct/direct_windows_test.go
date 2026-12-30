package direct

import (
	"net"
	"os"
	"testing"
	"time"
)

// Cards as Windows describes them, of VPN programs, of virtual machines and of this kind of computer.
func TestCards(t *testing.T) {
	mac := []byte{0, 0x11, 0x22, 0x33, 0x44, 0x55}
	other := []byte{0, 0x15, 0x5d, 1, 2, 3}
	card := about{true, ethernet, 0, `PCI\VEN_8086&DEV_15F3&SUBSYS_87D21043&REV_03\6&102E3ADF&0&0048020A`, mac}
	for name, c := range map[string]struct {
		about
		want bool
	}{
		"Intel I225-V":                   {card, true},
		"Intel Wi-Fi":                    {about{true, wifi, 0, `PCI\VEN_8086&DEV_51F0\3&11583659&1&A3`, other}, true},
		"USB network card":               {about{true, ethernet, 0, `USB\VID_0B95&PID_1790\0000249B4B2C`, other}, true},
		"VMware":                         {about{true, ethernet, 0, `PCI\VEN_15AD&DEV_07B0\FF56500000`, other}, true},
		"virtio":                         {about{true, ethernet, 0, `PCI\VEN_1AF4&DEV_1000\3&267A616A`, other}, true},
		"Hyper-V, inside":                {about{true, ethernet, 0, `VMBUS\{F8615163-DF3E-46C5-913F-F2D2F965ED0E}\5&394B69D0`, other}, true},
		"Hyper-V, a real card's switch":  {about{false, ethernet, 0, `ROOT\VMS_MP\0001`, mac}, true},
		"a team of cards":                {about{false, ethernet, 0, `COMPOSITEBUS\MS_IMPLAT_MP\{2B9A5E}`, mac}, true},
		"Hyper-V, inside this computer":  {about{false, ethernet, 0, `ROOT\VMS_MP\0000`, other}, false},
		"WireGuard":                      {about{false, 53, 0, `SWD\WIREGUARD\{E4C6B2F0}`, nil}, false},
		"Wintun, Tailscale":              {about{false, 53, 0, `SWD\WINTUN\{37217669-42DA-4657-A55B-0D995D328250}`, nil}, false},
		"TAP-Windows":                    {about{false, 53, 0, `ROOT\NET\0001`, other}, false},
		"OpenVPN DCO":                    {about{false, 53, 0, `ROOT\NET\0003`, nil}, false},
		"one that says it is real":       {about{true, ethernet, 0, `ROOT\NET\0001`, other}, false},
		"with the address of a real one": {about{true, ethernet, 0, `ROOT\NET\0001`, mac}, false},
		"ZeroTier":                       {about{false, ethernet, 0, `ROOT\NET\0002`, other}, false},
		"IKEv2, L2TP, SSTP, PPTP":        {about{false, 23, 0, `SWD\MSRRAS\MS_AGILEVPNMINIPORT`, nil}, false},
		"PPPoE":                          {about{false, 23, 0, `SWD\MSRRAS\MS_PPPOEMINIPORT`, nil}, false},
		"mobile network":                 {about{true, 243, 0, `USB\VID_1199&PID_9071&MI_08\6&2`, nil}, false},
		"Teredo, 6to4":                   {about{false, 131, 14, `SWD\IP_TUNNEL_VBUS\TEREDO_TUNNEL_DEVICE`, nil}, false},
		"a phone over Bluetooth":         {about{false, ethernet, 0, `BTH\MS_BTHPAN\6&1`, other}, false},
	} {
		if got := c.real() || c.standsBefore([]about{card}); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// The service believes only a connection that Windows shows it, and that belongs to the agent.
func TestHeldBy(t *testing.T) {
	for _, at := range []string{"127.0.0.1:0", "[::1]:0"} {
		l, err := net.Listen("tcp", at)
		if err != nil {
			t.Skip(err)
		}
		defer l.Close()
		c, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		s, err := l.Accept()
		if err != nil {
			t.Fatal(err)
		}
		me, p := uint32(os.Getpid()), Of(c)
		if !p.HeldBy(me) || p.HeldBy(me+1) || Path(c.LocalAddr().String()+" 192.168.1.10:7443").HeldBy(me) || Path("").HeldBy(me) {
			t.Error("not known, or known to others:", p)
		}
		c.Close()
		s.Close()
		for end := time.Now().Add(3 * time.Second); p.HeldBy(me); time.Sleep(20 * time.Millisecond) {
			if time.Now().After(end) {
				t.Fatal("it has ended:", p)
			}
		}
	}
}

// What this very computer has, to read.
func TestHere(t *testing.T) {
	cards, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cards {
		a, ok := aboutCard(c.Index)
		t.Logf("%-40s real %-5v hardware %-5v kind %3d tunnel %d %.40s %v", c.Name, real(c.Name), a.hardware, a.kind, a.tunnel, a.device, ok)
		if real(c.Name) && c.Flags&net.FlagLoopback != 0 {
			t.Error("the loopback counts as a card")
		}
	}
	for _, server := range []string{"192.168.255.254", "10.255.255.254"} {
		c, err := net.Dial("udp", server+":9") // sends nothing
		if err != nil {
			continue
		}
		card, _ := cardTo(Of(c).ends())
		t.Logf("%s: %v through %q", Of(c), Of(c).Direct(), card)
		c.Close()
	}
}
