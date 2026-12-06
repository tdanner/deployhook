package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/coreos/go-oidc/v3/oidc"
)

// claims is the subset of the GitHub Actions OIDC token we use.
// https://docs.github.com/en/actions/reference/security/oidc#oidc-token-claims
type claims struct {
	Repository      string `json:"repository"`
	RepositoryOwner string `json:"repository_owner"`
	Ref             string `json:"ref"`
	SHA             string `json:"sha"`
	Workflow        string `json:"workflow"`
	RunID           string `json:"run_id"`
}

type handler struct {
	cfg      config
	verifier *oidc.IDTokenVerifier
	client   *http.Client
}

// pathComponent matches one lowercase repository path component as defined by
// the OCI distribution spec. Commas in particular are excluded, since
// Watchtower would treat them as a list separator.
var pathComponent = regexp.MustCompile(`^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*$`)

var (
	errForbidden   = errors.New("forbidden")
	errNoContainer = errors.New("no running container uses this image")
)

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	raw, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || raw == "" {
		http.Error(w, "missing bearer token", http.StatusUnauthorized)
		return
	}
	tok, err := h.verifier.Verify(r.Context(), raw)
	if err != nil {
		slog.Warn("rejected token", "err", err, "remote", r.RemoteAddr)
		http.Error(w, "invalid token", http.StatusUnauthorized)
		return
	}
	var c claims
	if err := tok.Claims(&c); err != nil {
		http.Error(w, "invalid claims", http.StatusUnauthorized)
		return
	}

	log := slog.With("repo", c.Repository, "ref", c.Ref, "sha", c.SHA, "workflow", c.Workflow, "run", c.RunID)

	image, err := h.authorize(c, r.URL.Query().Get("image"))
	if err != nil {
		log.Warn("rejected request", "err", err)
		status := http.StatusBadRequest
		if errors.Is(err, errForbidden) {
			status = http.StatusForbidden
		}
		http.Error(w, err.Error(), status)
		return
	}

	log = log.With("image", image)
	log.Info("triggering update")
	sum, err := h.triggerUpdate(r.Context(), image)
	if errors.Is(err, errNoContainer) {
		log.Error("nothing to update", "err", err)
		http.Error(w, fmt.Sprintf("%v: %s", err, image), http.StatusNotFound)
		return
	}
	if err != nil {
		log.Error("update failed", "err", err)
		http.Error(w, "update failed", http.StatusBadGateway)
		return
	}
	if sum == nil {
		log.Info("update finished", "summary", "none")
		fmt.Fprintf(w, "updated %s\n", image)
		return
	}
	log.Info("update finished", "scanned", sum.Scanned, "updated", sum.Updated)
	fmt.Fprintf(w, "updated %s: %d container(s) checked, %d updated\n", image, sum.Scanned, sum.Updated)
}

// authorize checks the token's claims against the configured policy and
// returns the image (without tag) to update. If override is empty the image
// is derived from the repository name.
func (h *handler) authorize(c claims, override string) (string, error) {
	if !slices.ContainsFunc(h.cfg.allowedOwners, func(o string) bool { return strings.EqualFold(o, c.RepositoryOwner) }) {
		return "", fmt.Errorf("%w: owner %q not allowed", errForbidden, c.RepositoryOwner)
	}
	if !slices.Contains(h.cfg.allowedRefs, c.Ref) {
		return "", fmt.Errorf("%w: ref %q not allowed", errForbidden, c.Ref)
	}

	ownerPrefix := h.cfg.registry + "/" + strings.ToLower(c.RepositoryOwner) + "/"
	image := strings.ToLower(override)
	if image == "" {
		repoOwner, repoName, ok := strings.Cut(c.Repository, "/")
		if !ok || !strings.EqualFold(repoOwner, c.RepositoryOwner) {
			return "", fmt.Errorf("%w: malformed repository claim %q", errForbidden, c.Repository)
		}
		image = ownerPrefix + strings.ToLower(repoName)
	}

	rest, ok := strings.CutPrefix(image, ownerPrefix)
	if !ok {
		return "", fmt.Errorf("%w: image must be under %s", errForbidden, ownerPrefix)
	}
	for _, part := range strings.Split(rest, "/") {
		if !pathComponent.MatchString(part) {
			return "", fmt.Errorf("invalid image name %q (give the name without a tag or digest)", image)
		}
	}
	return image, nil
}

// updateSummary is the run summary that nickfedor/watchtower returns from
// /v1/update. containrrr/watchtower returns an empty body instead.
type updateSummary struct {
	Scanned int `json:"scanned"`
	Updated int `json:"updated"`
	Failed  int `json:"failed"`
}

// triggerUpdate asks Watchtower to check for and apply a new version of image.
// Watchtower's API blocks until the update run completes. It returns the run's
// summary, or nil if Watchtower didn't give one. A run that matched no
// container returns errNoContainer, and one where an update failed returns an
// error, since Watchtower answers 200 in both cases.
func (h *handler) triggerUpdate(ctx context.Context, image string) (*updateSummary, error) {
	// Don't let a CI client that gives up mid-update abort the update.
	ctx = context.WithoutCancel(ctx)
	u := h.cfg.watchtowerURL + "/v1/update?" + url.Values{"image": {image}}.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+h.cfg.watchtowerAuth)
	resp, err := h.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("watchtower returned %s", resp.Status)
	}
	var out struct {
		Summary *updateSummary `json:"summary"`
	}
	if json.Unmarshal(body, &out) != nil || out.Summary == nil {
		return nil, nil
	}
	sum := out.Summary
	if sum.Scanned == 0 {
		return sum, errNoContainer
	}
	if sum.Failed > 0 {
		return sum, fmt.Errorf("watchtower failed to update %d of %d container(s)", sum.Failed, sum.Scanned)
	}
	return sum, nil
}
