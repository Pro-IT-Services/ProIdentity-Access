package scan

import (
	"archive/zip"
	"bytes"
	"crypto/rand"
	"hash/crc32"
)

// Sample is a file that shows whether a scanner works. Want is what has to come out.
type Sample struct {
	Body   []byte
	Secret string // the password to give if the scanner asks. Empty: none
	Want   Verdict
}

// Samples are for the proof at the start and every hour. The way of a real file, in a box like for a real one, in any order. If one result is
// another one, the scanner doesn't work, and nothing counts as clean before the next proof is right.
//
// The test file is put together only while this runs, so that no virus scanner takes this program for one. It does nothing, wherever it runs.
func Samples() []Sample {
	test := TestVirus()
	found := Verdict{Threat, "Eicar-Test-Signature"}
	random := make([]byte, 5000)
	rand.Read(random)
	return []Sample{
		{Body: plain, Want: Verdict{Result: Clean}},
		{Body: nested(plain, 3), Want: Verdict{Result: Clean}},
		{Body: test, Want: found},
		{Body: nested(test, 3), Want: found},
		{Body: nested(plain, 2*MaxDepth+8), Want: Not(WhyTooDeep)}, // 7-Zip goes down MaxDepth, and ClamAV from there as far again
		{Body: locked(test, "harmless"), Want: Not(WhyPassword)},
		{Body: locked(test, "harmless"), Secret: "harmless", Want: found},
		// Cut within its contents. ClamAV says nothing about that, so only 7-Zip can have noticed it.
		{Body: zipped(random)[:4000], Want: Not(WhyDamaged)},
	}
}

var plain = []byte("ProIdentity Access: harmless file for the proof of a scanner\n")

// TestVirus is the harmless file that every virus scanner takes for a threat.
func TestVirus() []byte {
	return bytes.ReplaceAll([]byte(`X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-#STANDARD-#ANTIVIRUS-#TEST-FILE!$H+H*`), []byte("#"), nil)
}

func zipped(body []byte) []byte {
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	w, _ := z.Create("a") // a buffer in memory doesn't fail
	w.Write(body)
	z.Close()
	return b.Bytes()
}

func nested(body []byte, depth int) []byte {
	for range depth {
		body = zipped(body)
	}
	return body
}

// locked uses the old encryption of ZIP. It protects nothing and only has to ask for a password.
func locked(body []byte, password string) []byte {
	k := [3]uint32{0x12345678, 0x23456789, 0x34567890}
	crc := func(c uint32, b byte) uint32 { return crc32.IEEETable[byte(c)^b] ^ c>>8 }
	mix := func(b byte) {
		k[0] = crc(k[0], b)
		k[1] = (k[1]+k[0]&0xff)*134775813 + 1
		k[2] = crc(k[2], byte(k[1]>>24))
	}
	for i := range len(password) {
		mix(password[i])
	}
	sum := crc32.ChecksumIEEE(body)
	head := make([]byte, 12)
	rand.Read(head)
	head[11] = byte(sum >> 24)
	enc := append(head, body...)
	for i, p := range enc {
		t := k[2] | 2
		enc[i] = p ^ byte(t*(t^1)>>8)
		mix(p)
	}
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	w, _ := z.CreateRaw(&zip.FileHeader{Name: "a", Flags: 1, CRC32: sum, CompressedSize64: uint64(len(enc)), UncompressedSize64: uint64(len(body))})
	w.Write(enc)
	z.Close()
	return b.Bytes()
}
