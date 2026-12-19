package servicecmd

import (
	"path/filepath"
	"strings"
	"testing"
)

// 3.2: invalid attachment limits stop the download service before it
// contacts anything (no kubeconfig is needed to see the refusal).
func TestDownloadServerRefusesInvalidAttachmentLimits(t *testing.T) {
	t.Setenv("KUBECONFIG", filepath.Join(t.TempDir(), "absent"))
	for flag, want := range map[string]string{
		"--attachment-max-bytes=0":          "attachment upload limit",
		"--attachment-max-bytes=4294967296": "attachment upload limit",
		"--attachment-timeout=10ms":         "attachment transfer timeout",
		"--attachment-max-concurrent=0":     "concurrent attachment transfers",
		"--attachment-retention=1500ms":     "attachment retention",
	} {
		if err := runDownload([]string{flag}); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", flag, err, want)
		}
	}
}
