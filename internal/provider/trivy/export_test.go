package trivy

// Test-only access to the payload codec. The production writer of the
// konstapel-trivy/v1 payload is Reporting.Collect, which only test
// registries install (task 3.4; readers before writers, task 3.3).
var (
	EncodePayload = encodePayload
	DecodePayload = decodePayload
)
