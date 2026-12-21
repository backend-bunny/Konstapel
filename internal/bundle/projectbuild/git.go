package projectbuild

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/backend-bunny/Konstapel/internal/bundle"
	"github.com/backend-bunny/Konstapel/internal/bundle/fixtures"
	"github.com/backend-bunny/Konstapel/internal/bundle/importlock"
)

// Errors of the source provenance check.
var (
	// ErrNoCommit: the project is not in a Git work tree with a commit, or
	// Git is not installed. A distributable build takes its source
	// revision and time only from a Git commit.
	ErrNoCommit = errors.New("no Git commit for the bundle project")
	// ErrUncommitted: a file below the project directory differs from the
	// commit (changed, staged, deleted or untracked and not ignored).
	ErrUncommitted = errors.New("uncommitted bundle project")
)

// GitTool is the executable that the build looks up in PATH.
const GitTool = "git"

// maxReportedPaths bounds the uncommitted paths that an error names.
const maxReportedPaths = 16

var (
	sha1Commit = regexp.MustCompile(`^[0-9a-f]{40}$`)
	// committerLine is the committer header of a raw commit object.
	committerLine = regexp.MustCompile(`(?m)^committer .* ([0-9]+) [-+][0-9]{4}$`)
)

// Source is the commit that a build reads: the clean Git commit of the
// project (design §1: "clean organization Git commits provide source
// identity and commit time").
type Source struct {
	// Revision is the full commit (40 hexadecimal characters, SHA-1).
	Revision string
	// Time is the committer time of the commit, in UTC.
	Time time.Time
	// Path is the project directory relative to the top of the work tree,
	// "." for the top.
	Path string
}

// git runs Git in the top directory of one work tree.
type git struct {
	exe string
	top string
}

func gitEnv() []string {
	return append(os.Environ(),
		"GIT_TERMINAL_PROMPT=0", "LC_ALL=C",
		// Read the commit as stored: no replacement objects, no grafts, and
		// no index refresh that writes into the repository.
		"GIT_NO_REPLACE_OBJECTS=1", "GIT_OPTIONAL_LOCKS=0")
}

// run runs git with args in dir and returns its standard output. A
// non-zero exit status is an error with the standard error text.
func runGit(ctx context.Context, exe, dir string, stdin io.Reader, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, exe, append([]string{"-C", dir}, args...)...)
	cmd.Env = gitEnv()
	cmd.Stdin = stdin
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(errOut.String())
		if len(msg) > 512 {
			msg = msg[:512] + "…"
		}
		return nil, fmt.Errorf("git %s: %v: %s", args[0], err, msg)
	}
	return out.Bytes(), nil
}

func (g git) run(ctx context.Context, args ...string) ([]byte, error) {
	return runGit(ctx, g.exe, g.top, nil, args...)
}

// openSource finds the Git work tree of the project in dir and checks
// the source provenance rules: Git is installed, dir is in a work tree of
// a SHA-1 repository, HEAD is a commit that has the project directory, and
// no file below the project directory differs from HEAD. Only the fixture
// result (test-result.json of the project) is exempt: the build checks it
// by its content (fixtures.CheckResult), not by its Git state. Ignored
// files are not source files; the build does not read them from the work
// tree.
func openSource(ctx context.Context, dir string) (git, Source, error) {
	exe, err := exec.LookPath(GitTool)
	if err != nil {
		return git{}, Source{}, fmt.Errorf("%w: %s not found: a distributable build takes the source revision and time from a Git commit; install Git in PATH", ErrNoCommit, GitTool)
	}
	info, err := os.Stat(dir)
	if err != nil {
		return git{}, Source{}, fmt.Errorf("open bundle project: %w", err)
	}
	if !info.IsDir() {
		return git{}, Source{}, fmt.Errorf("open bundle project: %s is not a directory", dir)
	}
	inside, err := runGit(ctx, exe, dir, nil, "rev-parse", "--is-inside-work-tree")
	if err != nil || strings.TrimSpace(string(inside)) != "true" {
		return git{}, Source{}, fmt.Errorf("%w: %s is not in a Git work tree; commit the project to a Git repository: a distributable build takes the source revision and time from a clean commit", ErrNoCommit, dir)
	}
	out, err := runGit(ctx, exe, dir, nil, "rev-parse", "--show-toplevel", "--show-prefix")
	if err != nil {
		return git{}, Source{}, fmt.Errorf("%w: %v", ErrNoCommit, err)
	}
	lines := strings.SplitN(strings.TrimSuffix(string(out), "\n"), "\n", 2)
	if len(lines) == 0 || lines[0] == "" {
		return git{}, Source{}, fmt.Errorf("%w: git rev-parse named no work tree for %s", ErrNoCommit, dir)
	}
	g := git{exe: exe, top: lines[0]}
	prefix := ""
	if len(lines) == 2 {
		prefix = strings.TrimSuffix(lines[1], "/")
	}
	src := Source{Path: "."}
	if prefix != "" {
		if !validRepoPath(prefix) {
			return git{}, Source{}, fmt.Errorf("%w: the project path %q in the repository is not a clean relative path", ErrNoCommit, prefix)
		}
		src.Path = prefix
	}

	format, err := g.run(ctx, "rev-parse", "--show-object-format")
	if err != nil {
		return git{}, Source{}, fmt.Errorf("%w: %v", ErrNoCommit, err)
	}
	if f := strings.TrimSpace(string(format)); f != "sha1" {
		return git{}, Source{}, fmt.Errorf("%w: the repository uses the object format %s; source.revision of a bundle is a 40-character SHA-1 commit", ErrNoCommit, f)
	}
	head, err := g.run(ctx, "rev-parse", "--verify", "--quiet", "--end-of-options", "HEAD^{commit}")
	if err != nil {
		return git{}, Source{}, fmt.Errorf("%w: the repository has no commit at HEAD; commit the project first", ErrNoCommit)
	}
	src.Revision = strings.TrimSpace(string(head))
	if !sha1Commit.MatchString(src.Revision) {
		return git{}, Source{}, fmt.Errorf("%w: HEAD %q is not a full SHA-1 commit", ErrNoCommit, src.Revision)
	}
	raw, err := g.run(ctx, "cat-file", "commit", src.Revision)
	if err != nil {
		return git{}, Source{}, fmt.Errorf("%w: %v", ErrNoCommit, err)
	}
	header, _, _ := bytes.Cut(raw, []byte("\n\n"))
	m := committerLine.FindSubmatch(header)
	if m == nil {
		return git{}, Source{}, fmt.Errorf("%w: commit %s has no committer time", ErrNoCommit, src.Revision)
	}
	secs, err := strconv.ParseInt(string(m[1]), 10, 64)
	if err != nil || secs <= 0 {
		return git{}, Source{}, fmt.Errorf("%w: commit %s has the committer time %q", ErrNoCommit, src.Revision, m[1])
	}
	src.Time = time.Unix(secs, 0).UTC()
	kind, err := g.run(ctx, "cat-file", "-t", src.Revision+":"+prefix)
	if err != nil || strings.TrimSpace(string(kind)) != "tree" {
		return git{}, Source{}, fmt.Errorf("%w: commit %s does not contain the project directory %s; commit the project first", ErrNoCommit, src.Revision, src.Path)
	}

	pathspec := "."
	if prefix != "" {
		pathspec = ":(top,literal)" + prefix
	}
	status, err := g.run(ctx, "status", "--porcelain=v1", "-z", "--untracked-files=all", "--ignore-submodules=none", "--no-renames", "--", pathspec)
	if err != nil {
		return git{}, Source{}, fmt.Errorf("%w: %v", ErrNoCommit, err)
	}
	exempt := path.Join(prefix, fixtures.ResultFile)
	var dirty []string
	more := 0
	for _, e := range strings.Split(string(status), "\x00") {
		if len(e) < 4 {
			continue
		}
		p := e[3:]
		if p == exempt {
			continue
		}
		if len(dirty) < maxReportedPaths {
			dirty = append(dirty, strings.TrimSpace(e[:2])+" "+p)
		} else {
			more++
		}
	}
	if len(dirty) > 0 {
		if more > 0 {
			dirty = append(dirty, fmt.Sprintf("and %d more", more))
		}
		return git{}, Source{}, fmt.Errorf("%w: these files below %s differ from commit %s; commit them, or remove them or add them to .gitignore when they are not source files:\n  %s",
			ErrUncommitted, src.Path, src.Revision, strings.Join(dirty, "\n  "))
	}
	return g, src, nil
}

// validRepoPath reports whether p is a clean relative slash path.
func validRepoPath(p string) bool {
	return p != "" && p != "." && !path.IsAbs(p) && path.Clean(p) == p && p != ".." && !strings.HasPrefix(p, "../")
}

// buildFile reports whether the project path p is read by a build: the
// source definition, the import lock, the license files and the files
// below policies/, schemas/, oscal/, tests/ and licenses/. The fixture
// result is not a source file (see openSource).
func buildFile(p string) bool {
	switch p {
	case bundle.ProjectFile, importlock.File, licenseFile, noticeFile:
		return true
	}
	for _, d := range []string{"policies/", "schemas/", importlock.OSCALDir, fixtures.TestsDir + "/", licensesDir} {
		if strings.HasPrefix(p, d) {
			return true
		}
	}
	return false
}

// treeEntry is one file of the commit below the project directory.
type treeEntry struct {
	mode, kind, object string
	size               int64
	path               string
}

// export writes the build files of the project at the source commit into
// the empty directory dst. It reads the bytes from the Git object store,
// not from the work tree. It refuses a symbolic link or a submodule among
// the build files and bounds the count and the size with the archive
// limits.
func (g git) export(ctx context.Context, src Source, dst string) error {
	treeish := src.Revision + ":"
	if src.Path != "." {
		treeish += src.Path
	}
	out, err := g.run(ctx, "ls-tree", "-r", "-z", "-l", "--full-tree", treeish)
	if err != nil {
		return err
	}
	var entries []treeEntry
	var total int64
	for _, line := range strings.Split(string(out), "\x00") {
		if line == "" {
			continue
		}
		meta, p, ok := strings.Cut(line, "\t")
		f := strings.Fields(meta)
		if !ok || len(f) != 4 {
			return fmt.Errorf("git ls-tree: unexpected entry %q", line)
		}
		if !buildFile(p) {
			continue
		}
		e := treeEntry{mode: f[0], kind: f[1], object: f[2], path: p}
		switch {
		case e.mode == "120000":
			return fmt.Errorf("%s is a symbolic link in commit %s; a project file must be a regular file", p, src.Revision)
		case e.kind == "commit":
			return fmt.Errorf("%s is a submodule in commit %s; a project file must be a regular file", p, src.Revision)
		case e.kind != "blob" || (e.mode != "100644" && e.mode != "100755"):
			return fmt.Errorf("%s has the Git mode %s in commit %s; a project file must be a regular file", p, e.mode, src.Revision)
		case !validRepoPath(p):
			return fmt.Errorf("%q in commit %s is not a clean relative path", p, src.Revision)
		}
		if e.size, err = strconv.ParseInt(f[3], 10, 64); err != nil || e.size < 0 {
			return fmt.Errorf("git ls-tree: %s has the size %q", p, f[3])
		}
		if len(entries) >= bundle.MaxFiles {
			return fmt.Errorf("the project has more than %d files to build", bundle.MaxFiles)
		}
		if total += e.size; total > bundle.MaxPayloadBytes {
			return fmt.Errorf("the files to build are more than %d bytes", bundle.MaxPayloadBytes)
		}
		entries = append(entries, e)
	}
	if len(entries) == 0 {
		return nil
	}
	var req bytes.Buffer
	for _, e := range entries {
		req.WriteString(e.object + "\n")
	}
	cmd := exec.CommandContext(ctx, g.exe, "-C", g.top, "cat-file", "--batch")
	cmd.Env = gitEnv()
	cmd.Stdin = &req
	var errOut bytes.Buffer
	cmd.Stderr = &errOut
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	root, err := os.OpenRoot(dst)
	if err != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return err
	}
	defer root.Close()
	werr := writeBlobs(bufio.NewReader(stdout), root, entries)
	if werr != nil {
		_ = cmd.Process.Kill()
	}
	if err := cmd.Wait(); err != nil && werr == nil {
		werr = fmt.Errorf("git cat-file: %v: %s", err, strings.TrimSpace(errOut.String()))
	}
	return werr
}

// writeBlobs reads the "git cat-file --batch" output for entries, in
// order, and writes each blob below root.
func writeBlobs(r *bufio.Reader, root *os.Root, entries []treeEntry) error {
	for _, e := range entries {
		header, err := r.ReadString('\n')
		if err != nil {
			return fmt.Errorf("git cat-file: %s: %w", e.path, err)
		}
		f := strings.Fields(header)
		if len(f) != 3 || f[0] != e.object || f[1] != "blob" || f[2] != strconv.FormatInt(e.size, 10) {
			return fmt.Errorf("git cat-file: unexpected header %q for %s", strings.TrimSpace(header), e.path)
		}
		data := make([]byte, e.size+1)
		if _, err := io.ReadFull(r, data); err != nil {
			return fmt.Errorf("git cat-file: %s: %w", e.path, err)
		}
		if data[e.size] != '\n' {
			return fmt.Errorf("git cat-file: %s: the blob does not end where its size says", e.path)
		}
		if d := path.Dir(e.path); d != "." {
			if err := root.MkdirAll(d, 0o755); err != nil {
				return err
			}
		}
		if err := root.WriteFile(e.path, data[:e.size], 0o644); err != nil {
			return err
		}
	}
	return nil
}
