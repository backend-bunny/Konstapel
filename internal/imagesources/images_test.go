package imagesources

import (
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-containerregistry/pkg/name"
)

const (
	hex64  = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	digest = "@sha256:" + hex64
	// dockerHub is the registry that the image reference parser reports for
	// Docker Hub images, including unqualified ones.
	dockerHub = "index.docker.io"
)

// imageCase is one image reference and what the pinned engine (Kyverno
// 1.19.2, go-containerregistry v0.21.8) reports for it, written out by hand:
// the registry of parseImageReference(image).registry(), or "" when
// isImage(image) is false, and whether its parsed digest is a sha256 digest.
type imageCase struct {
	label, image string
	registry     string
	digest       bool
	// moduleDiffers explains a case where the newer go-containerregistry
	// that the module links parses the reference differently from the
	// engine's: one of them accepts it and the other does not.
	moduleDiffers string
}

var images = []imageCase{
	// Allowed registry: the tag and digest forms.
	{"trusted-tag", "trusted.example/team/app:1.0", "trusted.example", false, ""},
	{"trusted-untagged", "trusted.example/team/app", "trusted.example", false, ""},
	{"trusted-latest", "trusted.example/team/app:latest", "trusted.example", false, ""},
	{"trusted-tag-sha256", "trusted.example/team/app:sha256", "trusted.example", false, ""},
	{"trusted-digest", "trusted.example/team/app" + digest, "trusted.example", true, ""},
	{"trusted-tag-digest", "trusted.example/team/app:1.0" + digest, "trusted.example", true, ""},
	{"trusted-nested-digest", "trusted.example/a/b/c" + digest, "trusted.example", true, ""},
	// Deceptive hosts: never the allowed authority.
	{"lookalike-suffix", "trusted.example.evil/app" + digest, "trusted.example.evil", true, ""},
	{"lookalike-hyphen", "evil-trusted.example/app" + digest, "evil-trusted.example", true, ""},
	{"lookalike-subdomain", "evil.trusted.example/app" + digest, "evil.trusted.example", true, ""},
	{"lookalike-path", "evil.example/trusted.example/app" + digest, "evil.example", true, ""},
	{"lookalike-trailing-dot", "registry.example.com.:5000/app" + digest, "registry.example.com.:5000", true, ""},
	{"lookalike-uppercase", "TRUSTED.EXAMPLE/app" + digest, "TRUSTED.EXAMPLE", true, ""},
	{"lookalike-scheme", "https://trusted.example/app" + digest, "https:", true,
		"go-containerregistry v0.22 rejects a URL scheme; v0.21.8 in Kyverno 1.19.2 parses the registry \"https:\""},
	{"lookalike-repo-port", "trusted.example:5000", dockerHub, false, ""},
	{"lookalike-repo-digest", "trusted.example" + digest, dockerHub, true, ""},
	{"untrusted-tag", "evil.example/app:1", "evil.example", false, ""},
	// Explicit ports are part of the authority.
	{"port-allowed-tag", "registry.example.com:5000/app:1", "registry.example.com:5000", false, ""},
	{"port-allowed-digest", "registry.example.com:5000/app" + digest, "registry.example.com:5000", true, ""},
	{"port-missing", "registry.example.com/app" + digest, "registry.example.com", true, ""},
	{"port-other", "registry.example.com:5001/app" + digest, "registry.example.com:5001", true, ""},
	{"port-443", "trusted.example:443/app" + digest, "trusted.example:443", true, ""},
	{"localhost", "localhost/app" + digest, "localhost", true, ""},
	{"localhost-port", "localhost:5000/app" + digest, "localhost:5000", true, ""},
	{"ip-port", "10.0.0.1:5000/app" + digest, "10.0.0.1:5000", true, ""},
	// Docker Hub: unqualified references resolve to index.docker.io.
	{"hub-short", "nginx", dockerHub, false, ""},
	{"hub-short-tag", "nginx:1.27", dockerHub, false, ""},
	{"hub-short-digest", "nginx" + digest, dockerHub, true, ""},
	{"hub-short-tag-digest", "nginx:1.27" + digest, dockerHub, true, ""},
	{"hub-library", "library/nginx:1.27", dockerHub, false, ""},
	{"hub-user", "team/app:1", dockerHub, false, ""},
	{"hub-one-label", "registry/app:1", dockerHub, false, ""},
	{"hub-docker-io", "docker.io/library/nginx" + digest, dockerHub, true, ""},
	{"hub-docker-io-tag", "docker.io/team/app:1", dockerHub, false, ""},
	{"hub-index", "index.docker.io/library/nginx:1.27" + digest, dockerHub, true, ""},
	{"hub-registry-1", "registry-1.docker.io/library/nginx" + digest, "registry-1.docker.io", true, ""},
	// Malformed and unsupported digests: the reference does not parse.
	{"digest-short", "trusted.example/app@sha256:0123456789abcdef", "", false, ""},
	{"digest-long", "trusted.example/app" + digest + "0", "", false, ""},
	{"digest-uppercase-hex", "trusted.example/app@sha256:" + strings.ToUpper(hex64), "", false, ""},
	{"digest-uppercase-alg", "trusted.example/app@SHA256:" + hex64, "", false, ""},
	{"digest-no-alg", "trusted.example/app@" + hex64, "", false, ""},
	{"digest-empty", "trusted.example/app@", "", false, ""},
	{"digest-twice", "trusted.example/app" + digest + digest, "", false, ""},
	{"digest-tag-after", "trusted.example/app" + digest + ":1.0", "", false, ""},
	{"digest-sha512", "trusted.example/app@sha512:" + strings.Repeat("ab", 64), "", false,
		"go-containerregistry v0.22 accepts sha384 and sha512 digests; v0.21.8 in Kyverno 1.19.2 accepts only sha256"},
	// Other unparsable references.
	{"malformed-userinfo", "user@trusted.example/app", "", false, ""},
	{"malformed-uppercase-repo", "trusted.example/APP:1", "", false, ""},
	{"malformed-empty-tag", "trusted.example/app:", "", false, ""},
	{"malformed-space", " trusted.example/app" + digest, "", false, ""},
	{"malformed-empty", "", "", false, ""},
}

// The fixture allowlists, as a profile would write them.
var (
	allowlistWithHub    = []string{"trusted.example", "registry.example.com:5000", "docker.io"}
	allowlistWithoutHub = []string{"trusted.example", "registry.example.com:5000"}
)

var sha256Digest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// allowedInCEL is the list that the registry check's allowedRegistries
// variable evaluates to for a profile allowlist: the entries in profile
// order, with the alias docker.io written as index.docker.io. Nothing else
// is normalized (no hidden normalizer: the parameter schema refuses every
// other spelling). TestAllowlistVariableMatchesItsModel checks this model
// against the policy's own CEL.
func allowedInCEL(entries []string) []string {
	out := []string{}
	for _, e := range entries {
		if e == "docker.io" {
			e = dockerHub
		}
		out = append(out, e)
	}
	return out
}

func registryPasses(c imageCase, allowed []string) bool {
	return c.registry != "" && slices.Contains(allowed, c.registry)
}

func imageByLabel(label string) imageCase {
	for _, c := range images {
		if c.label == label {
			return c
		}
	}
	panic("no image " + label)
}

// The hand-written table agrees with the go-containerregistry parser that
// the module links. The CLI fixtures then check the table against the
// pinned engine.
func TestImageTableMatchesTheReferenceParser(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range images {
		if seen[c.label] || seen[c.image] {
			t.Errorf("duplicate case %s", c.label)
		}
		seen[c.label], seen[c.image] = true, true
		if c.digest && c.registry == "" {
			t.Errorf("%s: a digest without a parsed reference", c.label)
		}
		ref, err := name.ParseReference(c.image)
		if c.moduleDiffers != "" {
			if (err == nil) == (c.registry != "") {
				t.Errorf("%s: the divergence %q no longer holds (%v)", c.label, c.moduleDiffers, err)
			}
			continue
		}
		if (err != nil) != (c.registry == "") {
			t.Errorf("%s: parse error %v, table registry %q", c.label, err, c.registry)
			continue
		}
		if err != nil {
			continue
		}
		if got := ref.Context().RegistryStr(); got != c.registry {
			t.Errorf("%s: registry %q, table %q", c.label, got, c.registry)
		}
		var dig string
		if d, ok := ref.(name.Digest); ok {
			dig = d.DigestStr()
		}
		if got := sha256Digest.MatchString(dig); got != c.digest {
			t.Errorf("%s: digest %q, table %v", c.label, dig, c.digest)
		}
	}
}

// The spec scenarios hold for the table under the fixture allowlists.
func TestImageTableCoversTheScenarios(t *testing.T) {
	with, without := allowedInCEL(allowlistWithHub), allowedInCEL(allowlistWithoutHub)
	if !slices.Equal(with, []string{"trusted.example", "registry.example.com:5000", dockerHub}) {
		t.Fatalf("allowlist in CEL %v", with)
	}
	combos := map[[2]bool]int{}
	for _, c := range images {
		reg := registryPasses(c, with)
		combos[[2]bool{reg, c.digest}]++
		switch {
		case strings.HasPrefix(c.label, "lookalike-"), strings.HasPrefix(c.label, "untrusted-"),
			c.label == "port-missing", c.label == "port-other", c.label == "port-443",
			strings.HasPrefix(c.label, "localhost"), c.label == "ip-port", c.label == "hub-registry-1":
			// Deceptive or different authorities never pass, except a
			// Docker Hub repository whose name looks like a host, which
			// passes only because Docker Hub itself is allowed.
			if reg != (c.registry == dockerHub) || registryPasses(c, without) {
				t.Errorf("%s: registry passes %v / %v", c.label, reg, registryPasses(c, without))
			}
		case strings.HasPrefix(c.label, "hub-"):
			// Unqualified and Docker Hub references need Docker Hub in the list.
			if !reg || registryPasses(c, without) {
				t.Errorf("%s: registry passes %v with Docker Hub, %v without", c.label, reg, registryPasses(c, without))
			}
		case strings.HasPrefix(c.label, "trusted-"), strings.HasPrefix(c.label, "port-allowed"):
			if !reg || !registryPasses(c, without) {
				t.Errorf("%s: an allowed registry fails", c.label)
			}
		case strings.HasPrefix(c.label, "digest-"), strings.HasPrefix(c.label, "malformed-"):
			// An unparsable reference fails both checks.
			if reg || c.digest {
				t.Errorf("%s: an unparsable reference passes", c.label)
			}
		default:
			t.Errorf("%s: no scenario", c.label)
		}
		// Tag-only references fail the digest check; tag-plus-digest passes.
		if c.registry != "" && !strings.Contains(c.image, "@") && c.digest {
			t.Errorf("%s: a reference without a digest passes", c.label)
		}
	}
	for _, combo := range [][2]bool{{true, true}, {true, false}, {false, true}, {false, false}} {
		if combos[combo] == 0 {
			t.Errorf("no image with registry pass %v and digest pass %v", combo[0], combo[1])
		}
	}
}
