package testrelease

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"proidentity/relsig"
)

// oldKeySeed is the test key in the form of the old one, the same as in the signing
// tool. OldKey is its public half.
const oldKeySeed = "HppNKkkTG1u3cfwEftJmVl9CSEHnd3udxUvxqy6dU08="

func oldKey() ed25519.PrivateKey {
	seed, _ := base64.StdEncoding.DecodeString(oldKeySeed)
	return ed25519.NewKeyFromSeed(seed)
}

func OldKey() string {
	return base64.StdEncoding.EncodeToString(oldKey().Public().(ed25519.PublicKey))
}

// Describe returns the release that a file belongs to.
func Describe(label, system, version, file string, content []byte, date time.Time) relsig.Release {
	sum := sha256.Sum256(content)
	r := relsig.Release{Label: label, System: system, Version: version, Date: date, File: file, Size: int64(len(content)), SHA256: hex.EncodeToString(sum[:])}
	if label == relsig.AppRelease {
		r.MinOS = "10.0.10240"
	}
	return r
}

// Entry signs an app for the feed.
func (k Key) Entry(r relsig.Release) (relsig.Entry, error) {
	text, err := r.Text()
	return relsig.Entry{Text: text, Sigs: k.Sign(text), URL: address(r)}, err
}

func address(r relsig.Release) string { return "/api/v1/client-updates/" + r.System + "/" + r.File }

// Feed returns latest.json: the bridge, signed with the old test key, and the list.
func Feed(bridge relsig.Release, list []relsig.Entry) ([]byte, error) {
	text := strings.Join([]string{"proidentity-access-update-v1", bridge.System, bridge.Version, bridge.File,
		bridge.SHA256, strconv.FormatInt(bridge.Size, 10), strconv.FormatBool(bridge.Mandatory)}, "\n")
	return json.MarshalIndent(map[string]any{
		"platform": bridge.System, "version": bridge.Version, "latest_version": bridge.Version, "filename": bridge.File,
		"url": address(bridge), "sha256": bridge.SHA256, "size": bridge.Size, "mandatory": bridge.Mandatory,
		"published_at": bridge.Date.Format(time.RFC3339),
		"signature":    base64.StdEncoding.EncodeToString(ed25519.Sign(oldKey(), []byte(text))),
		"releases":     list,
	}, "", "  ")
}
