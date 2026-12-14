package trivy

// Test-only access to the payload codec. Production code has no writer of
// the konstapel-trivy/v1 payload (readers before writers, task 3.3).
var (
	EncodePayload = encodePayload
	DecodePayload = decodePayload
)
