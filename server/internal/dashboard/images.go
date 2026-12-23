package dashboard

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"image"
	"image/jpeg"
	"image/png"
	"strings"

	_ "golang.org/x/image/webp" // decode only: re-encoded as PNG
)

const (
	// MaxImageUpload is the largest image accepted, before re-encoding.
	MaxImageUpload = 512 << 10
	// MaxImageSide is the largest width or height, in pixels.
	MaxImageSide = 512
)

// NormalizeImage takes a data: URL of a PNG, JPEG or WebP image, checks it and
// re-encodes it, which drops anything but the pixels (metadata, extra chunks).
// JPEG stays JPEG; PNG and WebP become PNG.
func NormalizeImage(dataURL string) (contentType string, data []byte, err error) {
	const marker = ";base64,"
	if !strings.HasPrefix(dataURL, "data:image/") {
		return "", nil, fmt.Errorf("send the image as a data:image/... URL")
	}
	i := strings.Index(dataURL, marker)
	if i < 0 {
		return "", nil, fmt.Errorf("send the image base64 encoded")
	}
	if base64.StdEncoding.DecodedLen(len(dataURL)-i-len(marker)) > MaxImageUpload+3 {
		return "", nil, fmt.Errorf("the image is too large (at most %d KB)", MaxImageUpload>>10)
	}
	raw, err := base64.StdEncoding.DecodeString(dataURL[i+len(marker):])
	if err != nil {
		return "", nil, fmt.Errorf("the image isn't valid base64")
	}
	if len(raw) > MaxImageUpload {
		return "", nil, fmt.Errorf("the image is too large (at most %d KB)", MaxImageUpload>>10)
	}
	cfg, format, err := image.DecodeConfig(bytes.NewReader(raw))
	if err != nil {
		return "", nil, fmt.Errorf("use a PNG, JPEG or WebP image")
	}
	if cfg.Width < 1 || cfg.Height < 1 || cfg.Width > MaxImageSide || cfg.Height > MaxImageSide {
		return "", nil, fmt.Errorf("the image can be at most %d×%d pixels", MaxImageSide, MaxImageSide)
	}
	img, _, err := image.Decode(bytes.NewReader(raw))
	if err != nil {
		return "", nil, fmt.Errorf("the image can't be read")
	}
	var out bytes.Buffer
	if format == "jpeg" {
		err = jpeg.Encode(&out, img, &jpeg.Options{Quality: 90})
		contentType = "image/jpeg"
	} else {
		err = (&png.Encoder{CompressionLevel: png.BestCompression}).Encode(&out, img)
		contentType = "image/png"
	}
	if err != nil {
		return "", nil, fmt.Errorf("the image can't be stored")
	}
	return contentType, out.Bytes(), nil
}
