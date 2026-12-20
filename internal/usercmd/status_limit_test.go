package usercmd

// The overview limit and the total query deadline of `konstapel status`
// (add-kubectl-plugin 2.1). A pager serves the binding list in pages of the
// requested limit and records every request.

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"strings"
	"testing"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/backend-bunny/Konstapel/api/v1alpha1"
)

type pager struct {
	total  int
	limits []int64
	// delay is the time that each list request waits (or until its context ends).
	delay time.Duration
}

func (p *pager) Get(context.Context, client.ObjectKey, client.Object, ...client.GetOption) error {
	return fmt.Errorf("unexpected get")
}

func (p *pager) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	o := (&client.ListOptions{}).ApplyOptions(opts)
	p.limits = append(p.limits, o.Limit)
	if _, ok := ctx.Deadline(); !ok {
		return fmt.Errorf("no deadline")
	}
	if p.delay > 0 {
		select {
		case <-time.After(p.delay):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	start := 0
	fmt.Sscanf(o.Continue, "at-%d", &start)
	end := min(start+int(o.Limit), p.total)
	l := list.(*v1alpha1.ComplianceBindingList)
	for i := start; i < end; i++ {
		l.Items = append(l.Items, *statusBinding(fmt.Sprintf("b-%05d", i), fmt.Sprintf("u%d", i), nil))
	}
	if end < p.total {
		l.Continue = fmt.Sprintf("at-%d", end)
	}
	return nil
}

func runLimited(t *testing.T, p *pager, format string, args ...string) (int, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	env := Env{Stdout: &out, Stderr: &errOut, Now: func() time.Time { return statusNow }}
	s := &statusCmd{now: env.Now, newReader: func() (client.Reader, error) { return p, nil }}
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	s.defineFlags(fs)
	if err := fs.Parse(append([]string{"--format", format, "--verbose"}, args...)); err != nil {
		t.Fatal(err)
	}
	return s.run(context.Background(), env, StatusOverview, ""), out.String(), errOut.String()
}

func TestStatusLimit(t *testing.T) {
	for _, tc := range []struct {
		name       string
		total      int
		args       []string
		wantCode   int
		wantCount  int
		wantReason string
		wantLimits []int64
	}{
		{name: "default limit pages by 500, 1200 bindings complete", total: 1200, wantCount: 1200, wantLimits: []int64{500, 500, 500}},
		{name: "exactly at the limit with no token is complete", total: 1000, args: []string{"--limit", "1000"}, wantCount: 1000, wantLimits: []int64{500, 500}},
		{name: "exactly at the limit with a token is incomplete", total: 1001, args: []string{"--limit", "1000"}, wantCode: 1, wantCount: 1000, wantReason: "LimitReached", wantLimits: []int64{500, 500}},
		{name: "limit below one page shrinks the request", total: 50, args: []string{"--limit", "10"}, wantCode: 1, wantCount: 10, wantReason: "LimitReached", wantLimits: []int64{10}},
		{name: "limit above the total is complete", total: 7, args: []string{"--limit", "10"}, wantCount: 7, wantLimits: []int64{10}},
		{name: "limit not a page multiple", total: 900, args: []string{"--limit", "750"}, wantCode: 1, wantCount: 750, wantReason: "LimitReached", wantLimits: []int64{500, 250}},
	} {
		for _, format := range []string{"text", "json"} {
			t.Run(tc.name+" "+format, func(t *testing.T) {
				p := &pager{total: tc.total}
				code, out, errOut := runLimited(t, p, format, tc.args...)
				if code != tc.wantCode {
					t.Fatalf("exit %d, want %d\n%s%s", code, tc.wantCode, out, errOut)
				}
				if fmt.Sprint(p.limits) != fmt.Sprint(tc.wantLimits) {
					t.Errorf("limits %v, want %v", p.limits, tc.wantLimits)
				}
				if format == "json" {
					var rep StatusReport
					if err := json.Unmarshal([]byte(out), &rep); err != nil {
						t.Fatal(err)
					}
					if len(rep.Bindings) != tc.wantCount || rep.Complete != (tc.wantCode == 0) {
						t.Errorf("%d bindings, complete %v", len(rep.Bindings), rep.Complete)
					}
					if tc.wantReason == "" && len(rep.Errors) != 0 || tc.wantReason != "" && (len(rep.Errors) != 1 || rep.Errors[0].Reason != tc.wantReason || !strings.Contains(rep.Errors[0].Message, "--limit")) {
						t.Errorf("errors %+v", rep.Errors)
					}
				} else {
					if got := strings.Count(out, "ComplianceBinding b-"); got != tc.wantCount {
						t.Errorf("%d bindings in the text, want %d", got, tc.wantCount)
					}
					if tc.wantReason != "" && !strings.Contains(out, tc.wantReason) {
						t.Errorf("text lacks %s:\n%s", tc.wantReason, out)
					}
				}
				if tc.wantCode == 1 && !strings.Contains(errOut, "status is incomplete") {
					t.Errorf("stderr %q", errOut)
				}
			})
		}
	}
}

func TestStatusQueryTimeout(t *testing.T) {
	for _, format := range []string{"text", "json"} {
		t.Run(format, func(t *testing.T) {
			// Each page takes 60 ms: the 150 ms total ends after two pages, while each request stays within the 5 s request limit.
			p := &pager{total: 5000, delay: 60 * time.Millisecond}
			code, out, errOut := runLimited(t, p, format, "--query-timeout", "150ms")
			if code != 1 || !strings.Contains(errOut, "status is incomplete") {
				t.Fatalf("exit %d\n%s%s", code, out, errOut)
			}
			if len(p.limits) < 2 || len(p.limits) > 4 {
				t.Errorf("requests %v", p.limits)
			}
			if !strings.Contains(out, "Timeout") || !strings.Contains(out, "--query-timeout") {
				t.Errorf("no total-deadline error:\n%s", out)
			}
			if format == "json" {
				var rep StatusReport
				if err := json.Unmarshal([]byte(out), &rep); err != nil {
					t.Fatal(err)
				}
				if rep.Complete || len(rep.Bindings) == 0 || len(rep.Bindings) >= 5000 {
					t.Errorf("complete %v, %d bindings kept", rep.Complete, len(rep.Bindings))
				}
			} else if !strings.Contains(out, "ComplianceBinding b-00000") {
				t.Errorf("retrieved bindings dropped:\n%s", out)
			}
		})
	}
}

// A per-request timeout shorter than the remaining budget still applies.
func TestStatusRequestTimeoutWithinBudget(t *testing.T) {
	p := &pager{total: 10, delay: time.Second}
	code, out, _ := runLimited(t, p, "text", "--request-timeout", "50ms", "--query-timeout", "1m")
	if code != 1 || !strings.Contains(out, "--request-timeout") {
		t.Errorf("exit %d\n%s", code, out)
	}
}

func TestStatusLimitFlagInput(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"--limit", "0"}, "--limit must be positive"},
		{[]string{"--limit", "-3"}, "--limit must be positive"},
		{[]string{"--query-timeout", "0s"}, "--query-timeout must be positive"},
	} {
		var out, errOut bytes.Buffer
		if code := Status(context.Background(), Env{Stdout: &out, Stderr: &errOut}, tc.args); code != 1 || !strings.Contains(errOut.String(), tc.want) {
			t.Errorf("%v: exit %d, stderr %q", tc.args, code, errOut.String())
		}
	}
}
