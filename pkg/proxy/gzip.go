package proxy

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"net/http"
)

// maxGunzipSize bounds how far a gzip response body is inflated for logging
// and inspection. A few kilobytes of gzip can inflate to gigabytes, so larger
// bodies are passed through still compressed instead of being inflated in
// memory.
const maxGunzipSize = 32 << 20

func gunzipResponseBody(res *http.Response) error {
	if res.Header.Get("Content-Encoding") != "gzip" {
		return nil
	}

	compressed, err := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if err != nil {
		return fmt.Errorf("proxy: could not read gzipped response body: %w", err)
	}
	passThrough := func() {
		res.Body = io.NopCloser(bytes.NewReader(compressed))
	}

	gzipReader, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		passThrough()
		return fmt.Errorf("proxy: could not create gzip reader: %w", err)
	}
	defer gzipReader.Close()

	buf := &bytes.Buffer{}

	//nolint:gosec // bounded by maxGunzipSize
	n, err := io.Copy(buf, io.LimitReader(gzipReader, maxGunzipSize+1))
	if err != nil {
		passThrough()
		return fmt.Errorf("proxy: could not read gzipped response body: %w", err)
	}
	if n > maxGunzipSize {
		// Too large to inflate safely: forward the original bytes untouched,
		// still marked as gzip. The client gets the full response; only
		// Hetty's own view of it stays compressed.
		passThrough()
		return nil
	}

	res.Body = io.NopCloser(buf)
	res.Header.Del("Content-Encoding")
	res.Header.Set("Content-Length", fmt.Sprint(buf.Len()))
	res.ContentLength = int64(buf.Len())

	return nil
}
