package akamai

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"path"
	"strings"

	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations"
	"github.com/pheerlessliter/clusterfuck-clm/internal/integrations/rest"
)

// installer is a Client that may also change enrollments.
type installer struct{ *Client }

var _ integrations.Installer = installer{}

const (
	mediaType = "application/vnd.akamai.cps."

	// How the addresses end that a change takes input at.
	uploadInput     = "third-party-cert-and-trust-chain"
	beforeInput     = "pre-verification-warnings-ack"
	afterInput      = "post-verification-warnings-ack"
	managementInput = "change-management-ack"
)

func enrollmentPath(place string) (string, error) {
	if !validID.MatchString(place) {
		return "", fmt.Errorf("%q is not an enrollment", place)
	}
	return "/enrollments/" + place, nil
}

func (c installer) Installation(ctx context.Context, place string) (out integrations.Installation, err error) {
	at, err := enrollmentPath(place)
	if err != nil {
		return out, err
	}
	var e enrollment
	if err := c.get(ctx, at, "enrollment."+enrollmentFormat, &e); err != nil {
		return out, err
	}
	if e.Authority != thirdParty {
		return out, fmt.Errorf("enrollment %s no longer takes certificates from other CAs", place)
	}
	out = integrations.Installation{State: integrations.InstallIdle, Unguarded: !e.ChangeManagement}
	if len(e.PendingChanges) == 0 {
		return out, nil
	}
	id, now, err := c.latest(ctx, e)
	if errors.Is(err, rest.ErrNotFound) {
		return out, nil // finished a moment ago
	}
	if err != nil {
		return out, err
	}
	out.ID = id
	switch {
	case now.Info.State == "completed":
		out.ID = ""
		return out, nil
	case now.Info.Error != nil:
		out.State, out.Detail = integrations.InstallFailed, now.Info.Error.Description
		return out, nil
	case now.Info.State == "error" || now.Info.State == "cancelled" || now.Info.State == "suspended":
		out.State, out.Detail = integrations.InstallFailed, now.Info.Description
		return out, nil
	}
	inputs := map[string]bool{}
	for _, i := range now.Inputs {
		if i.Required || now.Info.State == "awaiting-input" {
			inputs[path.Base(i.Update)] = true
		}
	}
	info := at + "/changes/" + id + "/input/info/"
	switch {
	case inputs[managementInput]:
		return c.askLive(ctx, info, out)
	case inputs[afterInput], inputs[beforeInput]:
		name := "pre-verification-warnings"
		out.State, out.Question = integrations.InstallAsks, integrations.AskBefore
		if inputs[afterInput] {
			name, out.Question = "post-verification-warnings", integrations.AskAfter
		}
		var warnings struct {
			Text string `json:"warnings"`
		}
		if err := c.get(ctx, info+name, "warnings.v1", &warnings); err != nil {
			return out, err
		}
		out.Detail = "Akamai warns: " + clean(warnings.Text)
	case inputs[uploadInput]:
		out.State = integrations.InstallWants
		var answer struct {
			CSRs []struct {
				CSR string `json:"csr"`
			} `json:"csrs"`
		}
		if err := c.get(ctx, info+"third-party-csr", "csr.v2", &answer); err != nil {
			return out, err
		}
		for _, r := range answer.CSRs {
			out.Requests = append(out.Requests, r.CSR)
		}
	case len(inputs) > 0 || now.Info.State == "awaiting-input":
		out.State, out.Detail = integrations.InstallFailed, "It waits for something that can only be answered there: "+now.Info.Description
	default:
		out.State = integrations.InstallWorking
	}
	return out, nil
}

func (c installer) askLive(ctx context.Context, info string, out integrations.Installation) (integrations.Installation, error) {
	type messages []struct {
		Text string `json:"message"`
	}
	var answer struct {
		Result *struct {
			Errors   messages `json:"errors"`
			Warnings messages `json:"warnings"`
		} `json:"validationResult"`
	}
	if err := c.get(ctx, info+"change-management-info", "change-management-info.v5", &answer); err != nil {
		return out, err
	}
	out.State, out.Question = integrations.InstallAsks, integrations.AskLive
	out.Detail = "It is on Akamai's staging network, where you can test it. The production network is next."
	if answer.Result != nil {
		for _, m := range append(answer.Result.Errors, answer.Result.Warnings...) {
			out.Question = integrations.AskLiveWarning
			out.Detail += " Akamai warns: " + clean(m.Text)
		}
	}
	return out, nil
}

func clean(text string) string {
	text = strings.Join(strings.Fields(text), " ")
	if len(text) > 1000 {
		text = strings.ToValidUTF8(text[:1000], "") + "…"
	}
	return text
}

// readOnly are the parts of an enrollment that cannot be sent back.
var readOnly = []string{"id", "location", "pendingChanges", "productionSlots", "stagingSlots", "assignedSlots",
	"autoRenewalStartTime", "maxAllowedSanNames", "maxAllowedWildcardSanNames"}

// Start sends the enrollment back as it is, and asks Akamai to renew it.
func (c installer) Start(ctx context.Context, place string) error {
	at, err := enrollmentPath(place)
	if err != nil {
		return err
	}
	// Kept as it came, so that nothing is lost that is not known here.
	var e map[string]json.RawMessage
	if err := c.get(ctx, at, "enrollment."+enrollmentFormat, &e); err != nil {
		return err
	}
	for _, name := range readOnly {
		delete(e, name)
	}
	// Someone else's change must not be cancelled by this.
	return c.rest.ChangeAs(ctx, "PUT", base+at+"?allow-cancel-pending-changes=false&force-renewal=true",
		rest.Format{Content: mediaType + "enrollment." + enrollmentFormat + "+json", Accept: mediaType + "enrollment-status.v1+json"}, e, nil)
}

func (c installer) Upload(ctx context.Context, place, id, certificate, chain string) error {
	block, _ := pem.Decode([]byte(certificate))
	if block == nil {
		return errors.New("the certificate is not PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return err
	}
	// Akamai does not want the root.
	intermediates := ""
	for rest := []byte(chain); ; {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		if c, err := x509.ParseCertificate(block.Bytes); err != nil {
			return fmt.Errorf("an intermediate certificate could not be read: %w", err)
		} else if !bytes.Equal(c.RawIssuer, c.RawSubject) {
			intermediates += string(pem.EncodeToMemory(block))
		}
	}
	type item struct {
		Certificate string `json:"certificate"`
		Chain       string `json:"trustChain,omitempty"`
		Algorithm   string `json:"keyAlgorithm"`
	}
	body := map[string][]item{"certificatesAndTrustChains": {{certificate, intermediates, cert.PublicKeyAlgorithm.String()}}}
	return c.input(ctx, place, id, uploadInput, "certificate-and-trust-chain.v2", body)
}

func (c installer) Accept(ctx context.Context, place string, i integrations.Installation) error {
	to := map[integrations.Question]string{
		integrations.AskBefore: beforeInput, integrations.AskAfter: afterInput,
		integrations.AskLive: managementInput, integrations.AskLiveWarning: managementInput,
	}[i.Question]
	return c.input(ctx, place, i.ID, to, "acknowledgement.v1", map[string]string{"acknowledgement": "acknowledge"})
}

func (c installer) input(ctx context.Context, place, id, name, content string, body any) error {
	at, err := enrollmentPath(place)
	if err != nil {
		return err
	}
	return c.rest.ChangeAs(ctx, "POST", base+at+"/changes/"+id+"/input/update/"+name,
		rest.Format{Content: mediaType + content + "+json", Accept: mediaType + "change-id.v1+json"}, body, nil)
}

func (c installer) Serving(ctx context.Context, place string) ([]string, error) {
	if _, err := enrollmentPath(place); err != nil {
		return nil, err
	}
	served, _, err := c.download(ctx, id(place))
	var out []string
	for _, cert := range served {
		sum := sha256.Sum256(cert.Raw)
		out = append(out, hex.EncodeToString(sum[:]))
	}
	return out, err
}
