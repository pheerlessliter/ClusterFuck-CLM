// Package scanner runs inside a network and looks for certificates there. It
// only makes connections, so nothing has to be able to reach it.
package scanner

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/pheerlessliter/clusterfuck-clm/internal/netscan"
	"github.com/pheerlessliter/clusterfuck-clm/internal/scan"
)

type Scanner struct {
	URL     string // of the server
	Token   string
	Version string
	HTTP    *http.Client
	Probe   *scan.Scanner

	Connect time.Duration // how long to wait for an address that may not exist
	Report  time.Duration // how much scanning to report at once
	Poll    time.Duration // between questions for work
}

// These are ScanWork and ScanResults in api/openapi.yaml. The generated types
// would bring the whole server with them.
type work struct {
	Scan *assignment `json:"scan"`
}

type assignment struct {
	ID        string   `json:"id"`
	Ranges    []string `json:"ranges"`
	Excluded  []string `json:"excluded"`
	Ports     string   `json:"ports"`
	PerSecond int      `json:"perSecond"`
	Position  int64    `json:"position"`
	Size      int64    `json:"size"`
}

type results struct {
	ScanID   string   `json:"scanId"`
	Position int64    `json:"position"`
	Servers  []server `json:"servers"`
	// Authorities are the CA certificates that the servers sent along.
	Authorities []string `json:"authorities"`
}

type server struct {
	Address      string   `json:"address"`
	Port         uint16   `json:"port"`
	DNSName      string   `json:"dnsName"`
	Certificates []string `json:"certificates"`
}

// maxServers is how many fit in one report.
const maxServers = 200

// maxAuthorities is how many CA certificates fit next to them.
const maxAuthorities = 200

const maxWait = time.Minute

// Run works until ctx ends.
func (s *Scanner) Run(ctx context.Context) {
	wait := s.Poll
	for ctx.Err() == nil {
		busy, err := s.next(ctx)
		switch {
		case ctx.Err() != nil:
			return
		case err != nil:
			slog.Error("will try again", "error", err)
			wait = min(2*wait, maxWait)
		case busy:
			wait = s.Poll
			continue
		default:
			wait = s.Poll
		}
		sleep(ctx, wait)
	}
}

func sleep(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

// next asks for work and does it. It reports whether there was any.
func (s *Scanner) next(ctx context.Context) (bool, error) {
	var w work
	if err := s.call(ctx, "work", map[string]string{"version": s.Version}, &w); err != nil {
		return false, err
	}
	if w.Scan == nil {
		return false, nil
	}
	return true, s.scan(ctx, w.Scan)
}

func (s *Scanner) scan(ctx context.Context, a *assignment) error {
	// The server has already refused local addresses, unless it allows them.
	plan, err := netscan.NewPlan(a.Ranges, a.Excluded, a.Ports, true)
	if err != nil {
		return err
	}
	if plan.Size() != a.Size || a.PerSecond < 1 {
		return errors.New("this scanner does not understand the scan. Run the same version as the server")
	}
	slog.Info("scanning", "connections", a.Size, "from", a.Position, "perSecond", a.PerSecond)
	names := &resolver{}
	step := max(1, int64(s.Report.Seconds()*float64(a.PerSecond)))
	total := 0
	for at := a.Position; at < a.Size; {
		end := min(a.Size, at+step)
		found, cas := s.look(ctx, plan, at, end, a.PerSecond, names)
		if ctx.Err() != nil {
			return nil
		}
		total += len(found)
		for len(found) > maxServers {
			if ended, err := s.report(ctx, results{ScanID: a.ID, Position: at, Servers: found[:maxServers]}); ended || err != nil {
				return err
			}
			found = found[maxServers:]
		}
		if ended, err := s.report(ctx, results{a.ID, end, found, cas}); ended || err != nil {
			return err
		}
		at = end
	}
	slog.Info("scan finished", "found", total)
	return nil
}

// report keeps trying for a while, so that a server that restarts does not
// cost a part of the scan.
func (s *Scanner) report(ctx context.Context, r results) (ended bool, err error) {
	wait := s.Poll
	for range 10 {
		err = s.call(ctx, "results", r, nil)
		var refused *refusal
		if errors.As(err, &refused) {
			if refused.Code == "scan_ended" {
				slog.Info("the scan was changed or stopped on the server")
				return true, nil
			}
			return false, err
		}
		if err == nil || ctx.Err() != nil {
			return false, err
		}
		slog.Warn("could not report, will try again", "error", err)
		sleep(ctx, wait)
		wait = min(2*wait, maxWait)
	}
	return false, err
}

// look tries a part of the plan, starting perSecond connections a second.
func (s *Scanner) look(ctx context.Context, plan *netscan.Plan, from, to int64, perSecond int, names *resolver) (found []server, cas []string) {
	var mu sync.Mutex
	var wg sync.WaitGroup
	found, cas = []server{}, []string{}
	pace := time.Second / time.Duration(perSecond)
	start := time.Now()
	for i := from; i < to && ctx.Err() == nil; i++ {
		if ahead := time.Until(start.Add(time.Duration(i-from) * pace)); ahead > 0 {
			sleep(ctx, ahead)
		}
		address := plan.At(i)
		wg.Go(func() {
			certificates, sent, name := s.Probe.Find(ctx, address, s.Connect, names.name)
			if len(certificates) == 0 {
				return
			}
			out := server{Address: address.Addr().String(), Port: address.Port(), DNSName: name}
			for _, c := range certificates {
				out.Certificates = append(out.Certificates, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})))
			}
			mu.Lock()
			defer mu.Unlock()
			for _, c := range sent {
				// Many servers send the same ones.
				if text := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})); c.IsCA && len(cas) < maxAuthorities && !slices.Contains(cas, text) {
					cas = append(cas, text)
				}
			}
			found = append(found, out)
		})
	}
	wg.Wait()
	return found, cas
}

// resolver remembers names during one scan.
type resolver struct{ known sync.Map }

func (r *resolver) name(ctx context.Context, a netip.Addr) string {
	if name, ok := r.known.Load(a); ok {
		return name.(string)
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	name := ""
	if names, err := net.DefaultResolver.LookupAddr(ctx, a.String()); err == nil && len(names) > 0 {
		name = strings.ToLower(strings.TrimSuffix(names[0], "."))
	}
	r.known.Store(a, name)
	return name
}

// refusal is an answer that will stay the same if the call is repeated.
type refusal struct {
	Status        int
	Code, Message string
}

func (r *refusal) Error() string { return r.Message }

func (s *Scanner) call(ctx context.Context, path string, in, out any) error {
	body, err := json.Marshal(in)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(s.URL, "/")+"/api/v1/scanner/"+path, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+s.Token)
	res, err := s.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return err
	}
	if res.StatusCode >= 300 {
		var known refusal
		if json.Unmarshal(data, &known) != nil || known.Code == "" {
			return fmt.Errorf("%s answered with status %d. Is CLM_URL the address of ClusterFuck CLM?", s.URL, res.StatusCode)
		}
		if res.StatusCode >= 500 {
			return errors.New(known.Message)
		}
		if res.StatusCode == http.StatusUnauthorized {
			known.Message = "the server does not know this token. If the scanner still exists there, give it a new one"
		}
		return &known
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(data, out)
}
