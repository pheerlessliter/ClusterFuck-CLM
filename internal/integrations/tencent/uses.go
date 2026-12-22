package tencent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

// use is what uses a certificate.
type use struct {
	names   []string // sorted
	more    int      // how many others there are
	partial bool     // some services could not be asked
}

// The states of a search.
const (
	searching = 0
	found     = 1
)

type task struct {
	TaskID string `json:"TaskId"`
	CertID string `json:"CertId"`
}

type result struct {
	TaskID    string `json:"TaskId"`
	Status    int
	Error     *refused
	Resources []struct {
		Type    string `json:"ResourceType"`
		Regions []struct {
			Region string
			Total  int `json:"TotalCount"`
		} `json:"BindResourceRegionResult"`
	} `json:"BindResourceResult"`
}

// search looks up what uses some certificates, and adds it to users. An error
// means that some are missing or partial.
func (c *Client) search(ctx context.Context, ids []string, users map[string]use) error {
	var started struct {
		Tasks []task `json:"CertTaskIds"`
	}
	// The cache is at most 30 minutes old.
	in := map[string]any{"CertificateIds": ids, "IsCache": 1}
	if err := c.call(ctx, "CreateCertificateBindResourceSyncTask", in, &started); err != nil {
		return err
	}
	certOf := map[string]string{} // by search, until it is done
	for _, t := range started.Tasks {
		certOf[t.TaskID] = t.CertID
	}
	var why error
	if len(started.Tasks) < len(ids) {
		why = errors.New("Tencent Cloud did not search for all of them")
	}
	for deadline := time.Now().Add(c.patience); len(certOf) > 0; {
		var tasks []string
		for id := range certOf {
			tasks = append(tasks, id)
		}
		var answer struct {
			Results []result `json:"SyncTaskBindResourceResult"`
		}
		if err := c.call(ctx, "DescribeCertificateBindResourceTaskResult", map[string]any{"TaskIds": tasks}, &answer); err != nil {
			return err
		}
		for _, r := range answer.Results {
			cert, ours := certOf[r.TaskID]
			if !ours || r.Status == searching {
				continue
			}
			delete(certOf, r.TaskID)
			if r.Status != found {
				why = errors.New("Tencent Cloud's search failed")
				if r.Error != nil && r.Error.Code != "" {
					why = r.Error
				}
				continue
			}
			u, err := c.uses(ctx, r)
			if err != nil {
				why = err
			}
			users[cert] = u
		}
		if len(certOf) == 0 {
			break
		}
		if time.Now().After(deadline) {
			return errors.New("Tencent Cloud's search took too long")
		}
		if err := wait(ctx, c.poll); err != nil {
			return err
		}
	}
	return why
}

// services are the names that people know, by the ones in the API.
var services = map[string]string{
	"apigateway": "API Gateway", "cdn": "CDN", "clb": "load balancer", "cos": "COS", "ddos": "Anti-DDoS", "gaap": "GAAP",
	"live": "Live", "mqtt": "MQTT", "scf": "function", "tcb": "CloudBase", "tdmq": "RabbitMQ", "teo": "EdgeOne",
	"tke": "TKE cluster", "tse": "gateway", "vod": "VOD", "waf": "WAF",
}

func service(kind string) string {
	if name := services[strings.ToLower(kind)]; name != "" {
		return name
	}
	return kind
}

// instance is something that uses a certificate. Each service names its own
// differently.
type instance struct {
	Domain, Host                     string
	LoadBalancerName, LoadBalancerID string
	ClusterName, ClusterID           string
	GatewayName, GatewayID           string
	InstanceName, InstanceID         string
	Environment                      *struct{ Name, ID string }
}

func (i instance) name() string {
	if e := i.Environment; e != nil {
		return first(e.Name, e.ID)
	}
	return first(i.Domain, i.Host, i.LoadBalancerName, i.LoadBalancerID, i.ClusterName, i.ClusterID, i.GatewayName, i.GatewayID, i.InstanceName, i.InstanceID)
}

func first(names ...string) string {
	for _, n := range names {
		if n != "" {
			return n
		}
	}
	return ""
}

// uses names what a finished search found. If that fails, it still says how
// much of each there is.
func (c *Client) uses(ctx context.Context, r result) (u use, err error) {
	total := 0
	for _, kind := range r.Resources {
		for _, region := range kind.Regions {
			total += region.Total
		}
	}
	if total == 0 {
		return u, nil
	}
	var details map[string]json.RawMessage
	if err = c.call(ctx, "DescribeCertificateBindResourceTaskDetail", map[string]any{"TaskId": r.TaskID, "Limit": "100"}, &details); err != nil {
		u.partial = true
	}
	for _, kind := range r.Resources {
		var regions []struct {
			Region       string
			InstanceList []instance
			Environments []instance
			Error        string
		}
		// Not every member of the answer is a list.
		_ = json.Unmarshal(details[strings.ToUpper(kind.Type)], &regions)
		named, count := 0, 0
		for _, region := range regions {
			if region.Error != "" {
				u.partial = true
				err = fmt.Errorf("%s: %s", service(kind.Type), region.Error)
			}
			for _, i := range append(region.InstanceList, region.Environments...) {
				if name := i.name(); name != "" {
					name = service(kind.Type) + " " + name
					if region.Region != "" {
						name += " in " + region.Region
					}
					u.names = append(u.names, name)
					named++
				}
			}
		}
		for _, region := range kind.Regions {
			count += region.Total
		}
		if named == 0 && count > 0 {
			u.names = append(u.names, fmt.Sprintf("%s (%d)", service(kind.Type), count))
		} else {
			u.more += max(0, count-named)
		}
	}
	slices.Sort(u.names)
	u.names = slices.Compact(u.names)
	return u, err
}
