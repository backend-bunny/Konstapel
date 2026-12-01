package controller

import (
	"os"
	"testing"

	"github.com/backend-bunny/Konstapel/internal/collector"
	"github.com/backend-bunny/Konstapel/internal/provider/installed"
)

// readKyvernoCapture reads a packaged Kyverno capture of either payload
// version (2 or 3) through the installed providers' readers.
func readKyvernoCapture(t testing.TB, path string) collector.CaptureV2 {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return decodeKyvernoCapture(t, raw)
}

func decodeKyvernoCapture(t testing.TB, raw []byte) collector.CaptureV2 {
	t.Helper()
	doc, err := collector.ReadCapture(raw, installed.Registry())
	if err != nil {
		t.Fatal(err)
	}
	c, err := doc.KyvernoCapture()
	if err != nil {
		t.Fatal(err)
	}
	return c
}
