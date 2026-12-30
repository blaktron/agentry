package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/blaktron/agentry/internal/audit"
	"github.com/blaktron/agentry/internal/auth"
	"github.com/blaktron/agentry/internal/registry"
	"github.com/blaktron/agentry/internal/scan"
	storegen "github.com/blaktron/agentry/internal/store/gen"
	"github.com/blaktron/agentry/pkg/manifest"
)

// Upload limits for cli-upload archives. maxUploadBytes caps the whole
// request body, compressed: a release's 10 MB post-filter compresses well
// below it, and a release that ships knowledge packs has up to the
// edge's own 16 MiB request cap on this door — a
// larger one is published by a tag push, which has no body cap.
// multipartMemoryBytes is only how much of it net/http may hold in memory
// before spooling.
const (
	maxUploadBytes       = 16 << 20
	multipartMemoryBytes = 1 << 20
)

func versionToAPI(v registry.Version) AgentVersion {
	out := AgentVersion{
		Id:        v.ID,
		Version:   v.Version,
		Status:    VersionStatus(v.Status),
		Channel:   AgentVersionChannel(v.Channel),
		Source:    v.Source,
		CreatedAt: v.CreatedAt,
	}
	if v.StatusReason != nil {
		out.StatusReason = v.StatusReason
	}
	// How the version was admitted: a skipped one is what a client
	// asks consent for before it installs or runs it.
	scan := AgentVersionScanStatus(v.ScanStatus)
	out.ScanStatus = &scan
	// Which manifest schema the snapshot follows: clients read a
	// v1 snapshot through the kind mapping and a v2 one by its modes.
	var snap struct {
		SchemaVersion string `json:"schemaVersion"`
	}
	if json.Unmarshal(v.Manifest, &snap) == nil {
		switch strings.SplitN(snap.SchemaVersion, ".", 2)[0] {
		case "1":
			major := N1
			out.ManifestSchemaVersion = &major
		case "2":
			major := N2
			out.ManifestSchemaVersion = &major
		}
	}
	if v.CommitSha != "" {
		out.CommitSha = &v.CommitSha
	}
	if v.ArchiveDigest != nil {
		out.ArchiveDigest = v.ArchiveDigest
	}
	if v.ArchiveSize != nil {
		out.ArchiveSize = v.ArchiveSize
	}
	if v.PublishedAt != nil {
		out.PublishedAt = v.PublishedAt
	}
	if v.YankedAt != nil {
		out.YankedAt = v.YankedAt
	}
	if v.YankReason != nil {
		out.YankReason = v.YankReason
	}
	if len(v.Capabilities) > 0 {
		var caps map[string]interface{}
		if err := json.Unmarshal(v.Capabilities, &caps); err == nil {
			out.Capabilities = &caps
		}
	}
	return out
}

// canManageAgent says whether the caller manages the agent: the rung the
// agent's shipped-knowledge records are served at.
func canManageAgent(r *http.Request, a registry.Agent, role auth.AgentRole) bool {
	return auth.CheckAgent(principalFrom(r.Context()),
		auth.AgentResource{Public: a.Visibility == "public", EffectiveRole: role},
		auth.ActAgentManage) == nil
}

// versionForCaller is the version as the caller may see it: the record of
// who confirmed its shipped packs is served to those who manage the agent,
// since it names an account and the stored packs the release was laid from.
// handles caches the handle lookups of one response.
func (s *Server) versionForCaller(r *http.Request, v registry.Version, manage bool, handles map[uuid.UUID]string) AgentVersion {
	out := versionToAPI(v)
	if !manage {
		return out
	}
	rec := registry.ShippedKnowledgeOf(v)
	if rec == nil {
		return out
	}
	k := ShippedKnowledgeRecord{At: rec.At, Via: rec.Via, Packs: make([]ShippedPack, 0, len(rec.Packs))}
	if rec.By != nil {
		h, ok := handles[*rec.By]
		if !ok {
			if u, err := s.q().GetUserByID(r.Context(), *rec.By); err == nil {
				h = u.Handle
			}
			handles[*rec.By] = h
		}
		if h != "" {
			k.By = &h
		}
	}
	for _, p := range rec.Packs {
		sp := ShippedPack{Name: p.Name}
		if p.Origin != nil {
			o := ShippedPackOrigin{Kind: ShippedPackOriginKind(p.Origin.Kind), PackId: p.Origin.PackID}
			if p.Origin.Org != "" {
				org := p.Origin.Org
				o.Org = &org
			}
			sp.Origin = &o
		}
		k.Packs = append(k.Packs, sp)
	}
	out.KnowledgeShipping = &k
	return out
}

// problemKnowledgeShipping answers a release whose shipped packs are not
// confirmed, or whose confirmation is wrong. The packs travel as `packs`
// beside the words.
func problemKnowledgeShipping(w http.ResponseWriter, r *http.Request, e *registry.ErrKnowledgeShipping) {
	title := "Shipped knowledge is not confirmed"
	if e.Slug == registry.SlugKnowledgeShippingInvalid {
		title = "The shipped knowledge confirmation is not true"
	}
	writeProblemWith(w, r, http.StatusUnprocessableEntity, e.Slug, title, e.Detail, map[string]any{"packs": e.Packs})
}

// readKnowledgeShipping decodes the upload's knowledgeShipping part: a
// JSON object, strictly, or nothing when the part is absent.
func readKnowledgeShipping(raw string) (*registry.KnowledgeShipping, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "null" {
		return nil, nil
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	var body KnowledgeShipping
	if err := dec.Decode(&body); err != nil {
		return nil, fmt.Errorf("knowledgeShipping is not the JSON object the API describes: %w", err)
	}
	if dec.More() {
		return nil, errors.New("knowledgeShipping holds more than one JSON value")
	}
	out := &registry.KnowledgeShipping{Packs: make([]registry.ShippedPack, 0, len(body.Packs))}
	for _, p := range body.Packs {
		sp := registry.ShippedPack{Name: p.Name}
		if p.Origin != nil {
			o := registry.ShippedPackOrigin{Kind: string(p.Origin.Kind), PackID: p.Origin.PackId}
			if p.Origin.Org != nil {
				o.Org = *p.Origin.Org
			}
			sp.Origin = &o
		}
		out.Packs = append(out.Packs, sp)
	}
	return out, nil
}

// writeSubmitError maps registry submission errors onto problems.
func (s *Server) writeSubmitError(w http.ResponseWriter, r *http.Request, err error) {
	var vErr *registry.ErrValidation
	var refused *registry.ErrAdmissionRefused
	var shipping *registry.ErrKnowledgeShipping
	switch {
	case errors.As(err, &shipping):
		problemKnowledgeShipping(w, r, shipping)
	case errors.As(err, &vErr):
		fields := make([]FieldError, 0, len(vErr.Issues))
		for _, iss := range vErr.Issues {
			fields = append(fields, manifestFieldError(iss))
		}
		problemValidation(w, r, "The registry rejected the submission. Each field error says what to fix.", fields...)
	case errors.Is(err, registry.ErrRetired):
		problemAgentRetired(w, r)
	case errors.Is(err, registry.ErrNotFound):
		// The agent was deleted while the submission was on its way.
		problemNotFound(w, r)
	case errors.Is(err, registry.ErrTwoFactorRequired):
		problemForbidden(w, r, "Sign in with a second factor at your sign-in provider before publishing to a public namespace.")
	case errors.Is(err, registry.ErrTagSubmissionUnavailable):
		writeProblem(w, r, http.StatusConflict, "tag-submission-unavailable",
			"Tag submission unavailable",
			"This server cannot build a package from a git tag. Push the tag to the QuickAgent's git remote, which publishes it, or upload the package as multipart/form-data.")
	case errors.Is(err, registry.ErrScanNotScheduled):
		// The version row exists and is in `scanning`; the watchdog will route
		// it to review. Say so rather than implying nothing happened.
		s.log.ErrorContext(r.Context(), "submit version: scan not scheduled", "err", err)
		writeProblem(w, r, http.StatusServiceUnavailable, "scan-not-scheduled",
			"Scan not started",
			"The registry recorded this version but could not schedule its scan. A watchdog routes it to review.")
	case errors.As(err, &refused):
		problemAdmissionRefused(w, r, refused.Refusal)
	case errors.Is(err, registry.ErrAdmissionUnavailable):
		s.log.ErrorContext(r.Context(), "submit version: admission unavailable", "err", err)
		writeProblem(w, r, http.StatusServiceUnavailable, "admission-unavailable",
			"Submission not admitted",
			"The registry could not check whether this account may submit. Nothing was recorded; retry shortly.")
	case errors.Is(err, registry.ErrDenied):
		problemValidation(w, r, sentence(err.Error()))
	case errors.Is(err, auth.ErrUnauthorized):
		problemUnauthorized(w, r, "This request carried no valid session or token. Sign in and retry.")
	case errors.Is(err, auth.ErrForbidden):
		problemForbidden(w, r, forbiddenDetail(err))
	default:
		s.log.ErrorContext(r.Context(), "submit version", "err", err)
		problemInternal(w, r)
	}
}

// SubmitVersion implements POST /agents/{ns}/{name}/versions.
func (s *Server) SubmitVersion(w http.ResponseWriter, r *http.Request, ns Namespace, name AgentName) {
	if !s.requireDB(w, r) {
		return
	}
	ik, handled := s.beginIdempotent(w, r, "POST /agents/{ns}/{name}/versions")
	if handled {
		return
	}
	defer ik.abandon(r)
	a, role, err := s.agentForAction(r.Context(), principalFrom(r.Context()), ns, name, auth.ActAgentPublish)
	if errors.Is(err, registry.ErrNotFound) {
		// The same answer whether the record is missing or private and out
		// of this caller's sight, so it says nothing about which.
		writeProblem(w, r, http.StatusNotFound, "not-found", "Not found",
			fmt.Sprintf("There is no QuickAgent %s/%s this credential can publish to. A version is published into a QuickAgent's record, so create it first: POST /api/v1/agents with its namespace and name, or New QuickAgent on the site in front of the registry, where there is one. A token publishing to a private QuickAgent also needs the agent:read scope.", ns, name))
		return
	}
	if !s.agentAccess(w, r, ns, name, a, err) {
		return
	}
	p := principalFrom(r.Context())
	if !p.EmailVerified {
		problemForbidden(w, r, "Verify this account's email address before publishing.")
		return
	}
	if a.QuarantineState == "blocked" {
		problemForbidden(w, r, "Trust & safety blocked this QuickAgent, so it cannot publish.")
		return
	}

	ct := r.Header.Get("Content-Type")
	var version registry.Version
	switch {
	case strings.HasPrefix(ct, "application/json"):
		var req SubmitVersionJSONRequestBody
		if !readJSON(w, r, &req) {
			return
		}
		if req.Tag == "" {
			problemValidation(w, r, "Name the git tag to submit.")
			return
		}
		version, err = s.reg.SubmitTag(r.Context(), p, a, req.Tag, auditEvent(r, audit.ActionVersionSubmit))

	case strings.HasPrefix(ct, "multipart/form-data"):
		version, err = s.submitUpload(w, r, p, a)
		if version.ID == [16]byte{} && err == nil {
			return // problem already written
		}

	default:
		problemBadRequest(w, r, "Send either application/json {tag} or a multipart/form-data archive upload.")
		return
	}
	if err != nil {
		s.writeSubmitError(w, r, err)
		return
	}
	out := s.versionForCaller(r, version, canManageAgent(r, a, role), map[uuid.UUID]string{})
	ik.complete(r, http.StatusAccepted, out)
	writeJSON(w, http.StatusAccepted, out)
}

// submitUpload handles the cli-upload source: unpack, then hand the
// workspace to the registry which re-validates and re-packs.
func (s *Server) submitUpload(w http.ResponseWriter, r *http.Request, p *auth.Principal, a registry.Agent) (registry.Version, error) {
	// Cap the BODY, not just the in-memory part. ParseMultipartForm's argument
	// is only the memory budget: everything past it spools to disk, so an
	// unbounded body would let an authenticated client fill the server's temp
	// filesystem before a single byte was validated.
	r.Body = http.MaxBytesReader(w, r.Body, maxUploadBytes)
	if err := r.ParseMultipartForm(multipartMemoryBytes); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeProblem(w, r, http.StatusRequestEntityTooLarge, "upload-too-large",
				"Upload too large",
				fmt.Sprintf("Release archives are capped at %d bytes.", maxUploadBytes))
			return registry.Version{}, nil
		}
		problemValidation(w, r, "Could not read the multipart upload: "+err.Error())
		return registry.Version{}, nil
	}
	defer func() {
		if r.MultipartForm != nil {
			_ = r.MultipartForm.RemoveAll()
		}
	}()
	file, hdr, err := r.FormFile("archive")
	if err != nil {
		problemValidation(w, r, "Include the archive part in the upload.")
		return registry.Version{}, nil
	}
	defer func() { _ = file.Close() }()

	ws, err := os.MkdirTemp("", "agentry-upload-*")
	if err != nil {
		return registry.Version{}, err
	}
	defer func() { _ = os.RemoveAll(ws) }()

	// One hardened extractor for untrusted archives: it bounds file COUNT,
	// the compression ratio and decoder memory, so an upload is unpacked
	// under the same rules the scanner later applies to the very same
	// bytes.
	if err := scan.Extract(file, ws, hdr.Size, scan.DefaultLimits()); err != nil {
		problemValidation(w, r, "The extractor rejected this archive: "+err.Error())
		return registry.Version{}, nil
	}
	// A claimed draft is stored as a claim: the scan asks the extension's
	// DraftProvenance whether it holds, and only the scan's answer changes how S9 reads the version.
	var draftRun *uuid.UUID
	if raw := strings.TrimSpace(r.FormValue("draftRun")); raw != "" {
		id, err := uuid.Parse(raw)
		if err != nil {
			problemValidation(w, r, "draftRun is not a draft's id.")
			return registry.Version{}, nil
		}
		draftRun = &id
	}
	// The publisher's confirmation of the packs the archive ships.
	shipping, err := readKnowledgeShipping(r.FormValue("knowledgeShipping"))
	if err != nil {
		problemValidation(w, r, sentence(err.Error()))
		return registry.Version{}, nil
	}
	// The server rebuilds the archive from this workspace and its own digest
	// is authoritative; a claimed digest that disagrees fails validation
	// inside SubmitVersion (never trust client packing).
	return s.reg.SubmitVersion(r.Context(), p, a, registry.SubmitInput{
		Source:            "cli-upload",
		Workspace:         ws,
		ClaimedDigest:     r.FormValue("digest"),
		DraftRun:          draftRun,
		KnowledgeShipping: shipping,
	}, auditEvent(r, audit.ActionVersionSubmit))
}

// ListVersions implements GET /agents/{ns}/{name}/versions.
func (s *Server) ListVersions(w http.ResponseWriter, r *http.Request, ns Namespace, name AgentName) {
	if !s.requireDB(w, r) {
		return
	}
	a, role, ok := s.resolveAgentForAction(w, r, ns, name, auth.ActAgentRead)
	if !ok {
		return
	}
	rows, err := s.q().ListVersions(r.Context(), a.ID)
	if err != nil {
		problemInternal(w, r)
		return
	}
	manage := canManageAgent(r, a, role)
	handles := map[uuid.UUID]string{}
	out := make([]AgentVersion, 0, len(rows))
	for _, v := range rows {
		out = append(out, s.versionForCaller(r, v, manage, handles))
	}
	writeJSON(w, http.StatusOK, out)
}

// versionOrNotFound resolves ns/name/version after agent authz.
func (s *Server) versionOrNotFound(w http.ResponseWriter, r *http.Request, ns, name, version string, act auth.Action) (registry.Agent, registry.Version, bool) {
	a, _, ok := s.resolveAgentForAction(w, r, ns, name, act)
	if !ok {
		return registry.Agent{}, registry.Version{}, false
	}
	v, err := s.q().GetVersion(r.Context(), storegen.GetVersionParams{AgentID: a.ID, Version: version})
	if err != nil {
		problemNotFound(w, r)
		return registry.Agent{}, registry.Version{}, false
	}
	return a, v, true
}

// GetVersionInfo implements GET .../versions/{version}.
func (s *Server) GetVersionInfo(w http.ResponseWriter, r *http.Request, ns Namespace, name AgentName, version VersionString) {
	if !s.requireDB(w, r) {
		return
	}
	a, v, ok := s.versionOrNotFound(w, r, ns, name, version, auth.ActAgentRead)
	if !ok {
		return
	}
	role, err := s.reg.EffectiveRole(r.Context(), principalFrom(r.Context()), a)
	if err != nil {
		problemInternal(w, r)
		return
	}
	writeJSON(w, http.StatusOK, s.versionForCaller(r, v, canManageAgent(r, a, role), map[uuid.UUID]string{}))
}

// GetVersionManifest implements GET .../versions/{version}/manifest.
func (s *Server) GetVersionManifest(w http.ResponseWriter, r *http.Request, ns Namespace, name AgentName, version VersionString) {
	if !s.requireDB(w, r) {
		return
	}
	_, v, ok := s.versionOrNotFound(w, r, ns, name, version, auth.ActAgentRead)
	if !ok {
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(v.Manifest)
}

// YankVersion implements POST .../versions/{version}/yank.
func (s *Server) YankVersion(w http.ResponseWriter, r *http.Request, ns Namespace, name AgentName, version VersionString) {
	if !s.requireDB(w, r) {
		return
	}
	a, v, ok := s.versionOrNotFound(w, r, ns, name, version, auth.ActAgentPublish)
	if !ok {
		return
	}
	var req YankVersionJSONRequestBody
	if !readJSON(w, r, &req) {
		return
	}
	reason := strings.TrimSpace(req.Reason)
	if reason == "" || len(reason) > 500 {
		problemValidation(w, r, "The yank reason must be 1-500 characters.")
		return
	}
	e := auditEvent(r, audit.ActionVersionYank)
	if a.NamespaceKind == "org" {
		e.OrgID = a.NamespaceID
	}
	if err := s.reg.Transition(r.Context(), v.ID, registry.StatusYanked, reason, e); err != nil {
		if errors.Is(err, registry.ErrBadTransition) {
			problemConflict(w, r, "Only a published or quarantined version can be yanked.")
			return
		}
		s.log.ErrorContext(r.Context(), "yank", "err", err)
		problemInternal(w, r)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// DownloadVersion implements GET .../versions/{version}/download.
// Self-host streams the archive directly.
func (s *Server) DownloadVersion(w http.ResponseWriter, r *http.Request, ns Namespace, name AgentName, version VersionString) {
	if !s.requireDB(w, r) {
		return
	}
	a, v, ok := s.versionOrNotFound(w, r, ns, name, version, auth.ActAgentRead)
	if !ok {
		return
	}
	// Agent-level block short-circuits every version (blocked: downloads
	// return 410). Blocking walks the versions too; this catches the case
	// where a scan finishes and publishes a version after the block landed.
	if a.QuarantineState == "blocked" {
		writeProblem(w, r, http.StatusGone, "blocked", "Blocked QuickAgent",
			"Trust & safety blocked this QuickAgent. Downloads stay refused until platform staff reinstate it.")
		return
	}
	switch registry.Status(v.Status) {
	case registry.StatusPublished:
	case registry.StatusYanked:
		w.Header().Set("X-Agentry-Yanked", "true")
	case registry.StatusBlocked:
		writeProblem(w, r, http.StatusGone, "blocked", "Blocked version",
			"Trust & safety blocked this version. Downloads stay refused until platform staff reinstate it and a reviewer decides.")
		return
	case registry.StatusQuarantined:
		problemConflict(w, r, "This version is quarantined for review. Downloads resume once a reviewer decides.")
		return
	default:
		problemNotFound(w, r)
		return
	}
	if v.ArchiveKey == nil || v.ArchiveDigest == nil {
		problemInternal(w, r)
		return
	}

	blob, err := s.blobs.Get(r.Context(), *v.ArchiveKey)
	if err != nil {
		s.log.ErrorContext(r.Context(), "download", "err", err)
		problemInternal(w, r)
		return
	}
	defer func() { _ = blob.Close() }()

	if err := s.q().BumpDownloadStat(r.Context(), storegen.BumpDownloadStatParams{AgentID: a.ID, VersionID: v.ID}); err != nil {
		s.log.WarnContext(r.Context(), "install count", "err", err)
	}

	w.Header().Set("Content-Type", "application/zstd")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%s_%s_%s.tar.zst", ns, name, version))
	w.Header().Set("ETag", `"`+*v.ArchiveDigest+`"`)
	if a.Visibility == "public" {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	} else {
		w.Header().Set("Cache-Control", "no-store")
	}
	_, _ = io.Copy(w, blob)
}

// ResolveRef implements GET /resolve.
func (s *Server) ResolveRef(w http.ResponseWriter, r *http.Request, params ResolveRefParams) {
	if !s.requireDB(w, r) {
		return
	}
	ref, err := registry.ParseRef(params.Ref)
	if err != nil {
		problemValidation(w, r, refusalSentence(err, "manifest: "))
		return
	}
	a, _, ok := s.resolveAgentForAction(w, r, ref.Namespace, ref.Name, auth.ActAgentRead)
	if !ok {
		return
	}
	channel := ref.Channel
	if params.Channel != nil {
		channel = string(*params.Channel)
	}
	res, err := s.reg.ResolveVersion(r.Context(), a, ref.Range, channel)
	if err != nil {
		if errors.Is(err, registry.ErrBlocked) {
			writeProblem(w, r, http.StatusGone, "blocked", "Blocked QuickAgent",
				"Trust & safety blocked this QuickAgent. Downloads stay refused until platform staff reinstate it.")
			return
		}
		if errors.Is(err, registry.ErrNoMatch) {
			problemNotFound(w, r)
			return
		}
		if errors.Is(err, registry.ErrInvalidRange) {
			problemValidation(w, r, refusalSentence(err, "registry: "))
			return
		}
		s.log.ErrorContext(r.Context(), "resolve version", "agent", a.ID, "err", err)
		problemInternal(w, r)
		return
	}
	v := res.Version

	// The install-intent hint keeps CLI stats honest without a download
	// round-trip through the API.
	if r.Header.Get("X-Agentry-Install") == "1" {
		if err := s.q().BumpDownloadStat(r.Context(), storegen.BumpDownloadStatParams{AgentID: a.ID, VersionID: v.ID}); err != nil {
			s.log.WarnContext(r.Context(), "install count", "err", err)
		}
	}

	var manifestDoc map[string]interface{}
	_ = json.Unmarshal(v.Manifest, &manifestDoc)
	digest := ""
	if v.ArchiveDigest != nil {
		digest = *v.ArchiveDigest
	}
	base := strings.TrimSuffix(s.cfg.BaseURL, "/")
	out := ResolveResult{
		Namespace:  ref.Namespace,
		Name:       ref.Name,
		Version:    v.Version,
		Digest:     digest,
		ArchiveUrl: fmt.Sprintf("%s/api/v1/agents/%s/%s/versions/%s/download", base, ref.Namespace, ref.Name, v.Version),
		Manifest:   manifestDoc,
		Yanked:     res.Yanked,
	}
	// How the version was admitted: a client that installs or runs
	// a skipped one asks for consent first, and reads it here rather than
	// inferring it from a missing attestation, which an unsigned registry
	// also has.
	scan := ResolveResultScanStatus(v.ScanStatus)
	out.ScanStatus = &scan
	// Point verifiers at the attestation whenever one exists
	// (signing happens exactly once, on publish).
	if _, err := s.q().GetAttestation(r.Context(), v.ID); err == nil {
		u := fmt.Sprintf("%s/api/v1/agents/%s/%s/versions/%s/attestation", base, ref.Namespace, ref.Name, v.Version)
		out.AttestationUrl = &u
	} else if !errors.Is(err, pgx.ErrNoRows) {
		s.log.WarnContext(r.Context(), "resolve: attestation lookup", "err", err)
	}
	writeJSON(w, http.StatusOK, out)
}

// manifestFieldError reports one manifest issue at the field it is about:
// the rule's path in agent.yaml ("intake[0].type", "publish.include") and
// the rule id with its message. An issue with no path, or an error that is
// no rule's (the manifest that would not parse), stays on "manifest".
func manifestFieldError(err error) FieldError {
	is, ok := manifest.AsIssue(err)
	if !ok {
		msg := strings.TrimPrefix(err.Error(), "manifest: ")
		msg = strings.TrimPrefix(msg, "agent.yaml: ") // the field is the file's
		return FieldError{Field: "manifest", Message: sentence(msg)}
	}
	field := "manifest"
	if is.Path != "" {
		field = is.Path
	}
	msg := is.Rule + ": " + is.Message
	if is.Severity == manifest.SeverityWarning {
		msg = is.Rule + " (warning): " + is.Message
	}
	return FieldError{Field: field, Message: sentence(msg)}
}
