package api

import (
	"strings"

	"github.com/blaktron/agentry/internal/auth"
	"github.com/blaktron/agentry/internal/ratelimit"
)

// RouteDecl declares the authorization contract of one API operation:
// every route declares (resource, action). The declaration table
// drives the authz matrix test; the completeness test fails CI when an
// OpenAPI operation lacks an entry, so a new route cannot ship undeclared.
type RouteDecl struct {
	// Action is the chokepoint action the handler enforces via authorize().
	Action auth.Action
	// OrgScoped routes resolve {org} and check the caller's role there.
	OrgScoped bool
	// Anonymous routes are readable without credentials.
	Anonymous bool
	// SessionOnly routes reject PATs regardless of scope (token minting,
	// logout) — enforced by the action's absence from auth scope map.
	SessionOnly bool
	// NoAuthz marks routes outside the chokepoint: credential-establishing
	// endpoints (sign-in, address confirmation) that are rate-limited
	// instead.
	NoAuthz bool
	// AgentScoped routes resolve {ns}/{name} and check the caller's
	// effective agent role via auth.CheckAgent.
	AgentScoped bool
	// HiddenFromOutsiders org-scoped routes answer a signed-in caller who is
	// not an active member of the organization 404 rather than 403, so they
	// say nothing of what the organization keeps (an organization's shared
	// knowledge). The matrix expects that 404 as the denial.
	HiddenFromOutsiders bool
	// SelfAuthorized routes perform their own bespoke authorization inside
	// the handler (platform-staff / org-reviewer / author checks that the
	// generic chokepoint cannot express). The matrix test skips outcome
	// prediction for these; the handlers' own tests cover them.
	SelfAuthorized bool
	// Caller names who a self-authorized route admits, and Scopes the token
	// scopes it asks for, any one of which is enough. The other routes'
	// follow from their action (Access).
	Caller Caller
	Scopes []auth.Scope
}

// Caller says who an operation is for, as the API description declares it.
type Caller string

const (
	// CallerPublic needs no credential.
	CallerPublic Caller = "public"
	// CallerPerson is a signed-in person, or a token of theirs.
	CallerPerson Caller = "person"
	// CallerSession is a signed-in person's session, never a token.
	CallerSession Caller = "session"
	// CallerReviewer is a reviewer: platform staff, or an organization's own
	// security reviewer for its own queue.
	CallerReviewer Caller = "reviewer"
	// CallerStaff is platform staff: a session, or a token of theirs with one
	// of the scopes. With no scope listed, a session alone.
	CallerStaff Caller = "staff"
	// CallerJob is a hosted job's credential, or platform staff's session.
	CallerJob Caller = "job"
)

// Access is who may call the operation and the scopes that admit a token,
// any one of which is enough. A public operation with a scope is one that
// shows a token of that scope what is not public.
func (d RouteDecl) Access() (Caller, []auth.Scope) {
	if d.Caller != "" {
		return d.Caller, d.Scopes
	}
	if d.NoAuthz || d.Action == auth.ActPublicRead {
		return CallerPublic, nil
	}
	scopes := auth.ScopesFor(d.Action, d.AgentScoped)
	switch {
	case d.Anonymous:
		return CallerPublic, scopes
	case d.SessionOnly || len(scopes) == 0:
		return CallerSession, nil
	}
	return CallerPerson, scopes
}

// RefusesUnactivated reports whether an account whose address is not
// confirmed is refused the operation. path is the operation's, under
// /api/v1, its parameters in braces or filled in.
func RefusesUnactivated(method, path string) bool {
	return !unactivatedMayWrite(method, apiPrefix+path)
}

// NormalizeOpID canonicalizes an operationId: the generator capitalizes ids
// in the embedded spec, while the table uses the YAML's camelCase.
func NormalizeOpID(id string) string {
	if id == "" {
		return id
	}
	return strings.ToLower(id[:1]) + id[1:]
}

// RouteAuthzDecl returns the declaration for an operationId (any casing).
func RouteAuthzDecl(operationID string) (RouteDecl, bool) {
	d, ok := routeAuthz[NormalizeOpID(operationID)]
	return d, ok
}

// AllRouteAuthzDecls returns a copy of the declaration table (tests, docs).
func AllRouteAuthzDecls() map[string]RouteDecl {
	out := make(map[string]RouteDecl, len(routeAuthz))
	for k, v := range routeAuthz {
		out[k] = v
	}
	return out
}

// routeAuthz maps OpenAPI operationId → declaration. Keep alphabetical.
var routeAuthz = map[string]RouteDecl{
	"addTeamMember": {Action: auth.ActOrgTeamsManage, OrgScoped: true},
	"createAgent":   {Action: auth.ActAgentCreate, AgentScoped: false},
	"getAgent":      {Action: auth.ActAgentRead, AgentScoped: true, Anonymous: true},
	"listAgents":    {Action: auth.ActPublicRead, Anonymous: true},
	"getAdvisory":   {Action: auth.ActPublicRead, Anonymous: true},
	// updateAgent stays at maintain: its fields are the agent's settings,
	// which a publisher may change. The fields that are not are checked in
	// the handler: visibility against ActAgentManage, allowForcePush and
	// pipelineSkip against ActAgentAdminister, the way ssoRequired is
	// inside updateOrg, and builtin against platform staff. A body that sets
	// visibility alone, sent with a token that carries agent:manage and not
	// org:admin, is decided as ActAgentManage.
	"updateAgent": {Action: auth.ActAgentMaintain, AgentScoped: true},
	// The owner actions: the administrators',
	// and a token's agent:manage or org:admin.
	"deleteAgent": {Action: auth.ActAgentManage, AgentScoped: true},
	"retireAgent": {Action: auth.ActAgentManage, AgentScoped: true},
	// The origin is read by name and the target namespace decided by the
	// handler, as createAgent's is.
	"forkAgent":         {Action: auth.ActAgentCreate},
	"restoreAgent":      {Action: auth.ActAgentManage, AgentScoped: true},
	"listAgentActivity": {Action: auth.ActAgentRead, AgentScoped: true, Anonymous: true},
	"getAgentStats":     {Action: auth.ActAgentRead, AgentScoped: true, Anonymous: true},
	// Stars are per-agent reads that mutate the CALLER's list, so they carry
	// the agent read action (you cannot star what you cannot see) and refuse
	// anonymous callers in the handler — there is no anonymous star list.
	"starAgent":   {Action: auth.ActAgentRead, AgentScoped: true},
	"unstarAgent": {Action: auth.ActAgentRead, AgentScoped: true},
	// Account installs are the CALLER's own record, so they
	// carry the self actions — a PAT needs user:profile, as it does for
	// the notification settings — and the handler resolves the QuickAgent
	// for read first, so a non-reader gets the missing name's 404 and a
	// PAT recording a private QuickAgent needs agent:read as well.
	"listAccountInstalls":  {Action: auth.ActUserSelfRead},
	"putAccountInstall":    {Action: auth.ActUserSelfUpdate},
	"deleteAccountInstall": {Action: auth.ActUserSelfUpdate},
	// The grants are administrative: handing someone access to an
	// organization's private agent is a disclosure, so it belongs with the
	// admins rather than with everyone who may publish.
	"listAgentGrants":       {Action: auth.ActAgentAdminister, AgentScoped: true},
	"setAgentUserGrant":     {Action: auth.ActAgentAdminister, AgentScoped: true},
	"removeAgentUserGrant":  {Action: auth.ActAgentAdminister, AgentScoped: true},
	"setAgentTeamGrant":     {Action: auth.ActAgentAdminister, AgentScoped: true},
	"removeAgentTeamGrant":  {Action: auth.ActAgentAdminister, AgentScoped: true},
	"submitVersion":         {Action: auth.ActAgentPublish, AgentScoped: true},
	"listVersions":          {Action: auth.ActAgentRead, AgentScoped: true, Anonymous: true},
	"getVersionInfo":        {Action: auth.ActAgentRead, AgentScoped: true, Anonymous: true},
	"streamVersionEvents":   {Action: auth.ActAgentRead, AgentScoped: true, Anonymous: true},
	"getVersionManifest":    {Action: auth.ActAgentRead, AgentScoped: true, Anonymous: true},
	"yankVersion":           {Action: auth.ActAgentPublish, AgentScoped: true},
	"withdrawVersion":       {Action: auth.ActAgentPublish, AgentScoped: true},
	"downloadVersion":       {Action: auth.ActAgentRead, AgentScoped: true, Anonymous: true},
	"listVersionFiles":      {Action: auth.ActAgentRead, AgentScoped: true, Anonymous: true},
	"getVersionFile":        {Action: auth.ActAgentRead, AgentScoped: true, Anonymous: true},
	"resolveRef":            {Action: auth.ActAgentRead, AgentScoped: true, Anonymous: true},
	"getVersionReport":      {Action: auth.ActAgentRead, AgentScoped: true, Anonymous: true},
	"getVersionAttestation": {Action: auth.ActAgentRead, AgentScoped: true, Anonymous: true},
	"listReviewQueue":       {Action: auth.ActPublicRead, SelfAuthorized: true, Caller: CallerReviewer, Scopes: []auth.Scope{auth.ScopeReviewAct}},
	"getReviewItem":         {Action: auth.ActPublicRead, SelfAuthorized: true, Caller: CallerReviewer, Scopes: []auth.Scope{auth.ScopeReviewAct}},
	"listReviewFiles":       {Action: auth.ActPublicRead, SelfAuthorized: true, Caller: CallerReviewer, Scopes: []auth.Scope{auth.ScopeReviewAct}},
	"getReviewFile":         {Action: auth.ActPublicRead, SelfAuthorized: true, Caller: CallerReviewer, Scopes: []auth.Scope{auth.ScopeReviewAct}},
	"decideReviewItem":      {Action: auth.ActPublicRead, SelfAuthorized: true, Caller: CallerReviewer, Scopes: []auth.Scope{auth.ScopeReviewAct}},
	"setFindingVerdict":     {Action: auth.ActPublicRead, SelfAuthorized: true, Caller: CallerReviewer, Scopes: []auth.Scope{auth.ScopeReviewAct}},
	"getPlatformPolicy":     {Action: auth.ActPublicRead, Anonymous: true},
	"getOrgPolicy":          {Action: auth.ActOrgUpdate, OrgScoped: true},
	"setOrgPolicy":          {Action: auth.ActOrgSettingsManage, OrgScoped: true},
	// The logo: readable by anyone who may see the
	// organization, set and removed by its admins behind Features.Branding.
	"getOrgLogo":          {Action: auth.ActPublicRead, Anonymous: true},
	"putOrgLogo":          {Action: auth.ActOrgBrandingManage, OrgScoped: true},
	"deleteOrgLogo":       {Action: auth.ActOrgBrandingManage, OrgScoped: true},
	"platformAgentAction": {Action: auth.ActPublicRead, SelfAuthorized: true, Caller: CallerStaff},
	"listAdvisories":      {Action: auth.ActPublicRead, Anonymous: true},
	"getMcpServerScan":    {Action: auth.ActPublicRead, Anonymous: true},
	"searchAgents":        {Action: auth.ActPublicRead, Anonymous: true},
	"listAgentsByTag":     {Action: auth.ActPublicRead, Anonymous: true},
	// Platform-staff surfaces: the staff flag is not an org role, so the
	// generic chokepoint cannot express them (requireStaff does).
	"createRulesetRelease": {Action: auth.ActPublicRead, SelfAuthorized: true, Caller: CallerStaff},
	"listRulesetReleases":  {Action: auth.ActPublicRead, SelfAuthorized: true, Caller: CallerStaff, Scopes: []auth.Scope{auth.ScopeAuditRead}},
	"listPlatformAudit":    {Action: auth.ActPublicRead, SelfAuthorized: true, Caller: CallerStaff, Scopes: []auth.Scope{auth.ScopeAuditRead}},
	"listRedTeamReports":   {Action: auth.ActPublicRead, SelfAuthorized: true, Caller: CallerStaff, Scopes: []auth.Scope{auth.ScopeAuditRead}},
	// Sign-in establishes a credential, so it sits outside the chokepoint
	// and is rate-limited instead.
	"socialOidcStart":      {NoAuthz: true, Anonymous: true},
	"socialOidcCallback":   {NoAuthz: true, Anonymous: true},
	"getAgentReadme":       {Action: auth.ActAgentRead, AgentScoped: true, Anonymous: true},
	"deleteCurrentUser":    {Action: auth.ActUserSecurityManage, SessionOnly: true},
	"clearCurrentUserData": {Action: auth.ActUserSecurityManage, SessionOnly: true},
	"reportAbuse":          {Action: auth.ActPublicRead, SelfAuthorized: true, Caller: CallerPerson},
	"listAbuseReports":     {Action: auth.ActPublicRead, SelfAuthorized: true, Caller: CallerStaff, Scopes: []auth.Scope{auth.ScopeAuditRead}},
	// Staff see an account's knowledge packs by name and size, nothing of
	// their content: requireStaff, and knowledge:read on a
	// token, inside the handler.
	"listKnowledgePackSizes": {Action: auth.ActPublicRead, SelfAuthorized: true, Caller: CallerStaff, Scopes: []auth.Scope{auth.ScopeKnowledgeRead}},
	// The model-input routes spend the deployment's own judge
	// and search keys: platform staff by session, or a hosted job's
	// credential that an extension admits, decided in the handler. A token
	// is refused whatever its scopes, and an ordinary account never reaches
	// them.
	"scanModelInput":    {Action: auth.ActPublicRead, SelfAuthorized: true, Caller: CallerJob},
	"checkDraft":        {Action: auth.ActPublicRead, SelfAuthorized: true, Caller: CallerJob},
	"searchModelInput":  {Action: auth.ActPublicRead, SelfAuthorized: true, Caller: CallerJob},
	"triageAbuseReport": {Action: auth.ActPublicRead, SelfAuthorized: true, Caller: CallerStaff},
	// Enterprise: webhooks/domains = admin+ (ActOrgUpdate); audit export =
	// admin+ (ActOrgAuditRead).
	"listWebhooks":          {Action: auth.ActOrgUpdate, OrgScoped: true},
	"createWebhook":         {Action: auth.ActOrgUpdate, OrgScoped: true},
	"getWebhook":            {Action: auth.ActOrgUpdate, OrgScoped: true},
	"updateWebhook":         {Action: auth.ActOrgUpdate, OrgScoped: true},
	"deleteWebhook":         {Action: auth.ActOrgUpdate, OrgScoped: true},
	"listWebhookDeliveries": {Action: auth.ActOrgUpdate, OrgScoped: true},
	"pingWebhook":           {Action: auth.ActOrgUpdate, OrgScoped: true},
	"listDomainClaims":      {Action: auth.ActOrgUpdate, OrgScoped: true},
	"createDomainClaim":     {Action: auth.ActOrgUpdate, OrgScoped: true},
	"verifyDomainClaim":     {Action: auth.ActOrgUpdate, OrgScoped: true},
	"createAuditExport":     {Action: auth.ActOrgAuditRead, OrgScoped: true},
	"getAuditExport":        {Action: auth.ActOrgAuditRead, OrgScoped: true},
	"createOrg":             {Action: auth.ActOrgCreate},
	// The lifecycle. Decommissioning is the admins' and a
	// session's; suspending and reinstating are platform staff's, which
	// the chokepoint cannot express (requireStaff does).
	"decommissionOrg":    {Action: auth.ActOrgDecommission, OrgScoped: true, SessionOnly: true},
	"suspendOrg":         {Action: auth.ActPublicRead, SelfAuthorized: true, Caller: CallerStaff},
	"reinstateOrg":       {Action: auth.ActPublicRead, SelfAuthorized: true, Caller: CallerStaff},
	"createTeam":         {Action: auth.ActOrgTeamsManage, OrgScoped: true},
	"createToken":        {Action: auth.ActUserTokensManage, SessionOnly: true},
	"createDesktopGrant": {Action: auth.ActUserTokensManage, SessionOnly: true},
	"deleteTeam":         {Action: auth.ActOrgTeamsManage, OrgScoped: true},
	"getCurrentUser":     {Action: auth.ActUserSelfRead},
	// Knowledge packs are the CALLER's own: self-scoped, each
	// looked up by its owner, so another account's pack is a 404.
	"listKnowledgePacks":    {Action: auth.ActKnowledgeRead},
	"createKnowledgePack":   {Action: auth.ActKnowledgeWrite},
	"getKnowledgePack":      {Action: auth.ActKnowledgeRead},
	"deleteKnowledgePack":   {Action: auth.ActKnowledgeWrite},
	"uploadKnowledgeTree":   {Action: auth.ActKnowledgeWrite},
	"downloadKnowledgeTree": {Action: auth.ActKnowledgeRead},
	"exportKnowledgePack":   {Action: auth.ActKnowledgeRead},
	"wrapKnowledgeKey":      {Action: auth.ActKnowledgeWrite},
	"unwrapKnowledgeKey":    {Action: auth.ActKnowledgeRead},
	"getKnowledgeUsage":     {Action: auth.ActKnowledgeRead},
	// The Writing Voice is the CALLER's own: self-scoped.
	"getVoice":            {Action: auth.ActVoiceRead},
	"putVoice":            {Action: auth.ActVoiceWrite},
	"deleteVoice":         {Action: auth.ActVoiceWrite},
	"discardVoicePending": {Action: auth.ActVoiceWrite},
	"restoreVoice":        {Action: auth.ActVoiceWrite},
	"updateVoiceSettings": {Action: auth.ActVoiceWrite},
	// An organization's shared knowledge: members read and
	// unwrap, admins write; outsiders are 404. The export is a read that a
	// member makes only of a pack marked exportable, which the handler
	// decides with the pack in hand (org_knowledge_test.go).
	"listOrgKnowledgePacks":    {Action: auth.ActOrgKnowledgeRead, OrgScoped: true, HiddenFromOutsiders: true},
	"createOrgKnowledgePack":   {Action: auth.ActOrgKnowledgeWrite, OrgScoped: true, HiddenFromOutsiders: true},
	"getOrgKnowledgePack":      {Action: auth.ActOrgKnowledgeRead, OrgScoped: true, HiddenFromOutsiders: true},
	"updateOrgKnowledgePack":   {Action: auth.ActOrgKnowledgeWrite, OrgScoped: true, HiddenFromOutsiders: true},
	"deleteOrgKnowledgePack":   {Action: auth.ActOrgKnowledgeWrite, OrgScoped: true, HiddenFromOutsiders: true},
	"uploadOrgKnowledgeTree":   {Action: auth.ActOrgKnowledgeWrite, OrgScoped: true, HiddenFromOutsiders: true},
	"downloadOrgKnowledgeTree": {Action: auth.ActOrgKnowledgeRead, OrgScoped: true, HiddenFromOutsiders: true},
	"exportOrgKnowledgePack":   {Action: auth.ActOrgKnowledgeRead, OrgScoped: true, HiddenFromOutsiders: true},
	"wrapOrgKnowledgeKey":      {Action: auth.ActOrgKnowledgeWrite, OrgScoped: true, HiddenFromOutsiders: true},
	"unwrapOrgKnowledgeKey":    {Action: auth.ActOrgKnowledgeRead, OrgScoped: true, HiddenFromOutsiders: true},
	"getOrgKnowledgeUsage":     {Action: auth.ActOrgKnowledgeRead, OrgScoped: true, HiddenFromOutsiders: true},
	// An organization's house report designs: members read, admins
	// write, and an outsider is answered 404, as for shared knowledge
	// (org_report_designs_test.go).
	"listOrgReportDesigns":             {Action: auth.ActOrgReportDesignsRead, OrgScoped: true, HiddenFromOutsiders: true},
	"createOrgReportDesign":            {Action: auth.ActOrgReportDesignsWrite, OrgScoped: true, HiddenFromOutsiders: true},
	"getOrgReportDesign":               {Action: auth.ActOrgReportDesignsRead, OrgScoped: true, HiddenFromOutsiders: true},
	"updateOrgReportDesign":            {Action: auth.ActOrgReportDesignsWrite, OrgScoped: true, HiddenFromOutsiders: true},
	"deleteOrgReportDesign":            {Action: auth.ActOrgReportDesignsWrite, OrgScoped: true, HiddenFromOutsiders: true},
	"putOrgReportDesignLogo":           {Action: auth.ActOrgReportDesignsWrite, OrgScoped: true, HiddenFromOutsiders: true},
	"deleteOrgReportDesignLogo":        {Action: auth.ActOrgReportDesignsWrite, OrgScoped: true, HiddenFromOutsiders: true},
	"putOrgReportDesignCoverImage":     {Action: auth.ActOrgReportDesignsWrite, OrgScoped: true, HiddenFromOutsiders: true},
	"deleteOrgReportDesignCoverImage":  {Action: auth.ActOrgReportDesignsWrite, OrgScoped: true, HiddenFromOutsiders: true},
	"putOrgReportDesignCustomCover":    {Action: auth.ActOrgReportDesignsWrite, OrgScoped: true, HiddenFromOutsiders: true},
	"deleteOrgReportDesignCustomCover": {Action: auth.ActOrgReportDesignsWrite, OrgScoped: true, HiddenFromOutsiders: true},
	"getMeta":                          {Action: auth.ActPublicRead, Anonymous: true, NoAuthz: true},
	"getConnectors":                    {Action: auth.ActPublicRead, Anonymous: true, NoAuthz: true},
	"getOrg":                           {Action: auth.ActOrgRead, OrgScoped: true, Anonymous: true},
	"getUserProfile":                   {Action: auth.ActPublicRead, Anonymous: true},
	"listOrgAudit":                     {Action: auth.ActOrgAuditRead, OrgScoped: true},
	"listOrgMembers":                   {Action: auth.ActOrgMembersRead, OrgScoped: true},
	"listTeamMembers":                  {Action: auth.ActOrgTeamsRead, OrgScoped: true},
	"listTeams":                        {Action: auth.ActOrgTeamsRead, OrgScoped: true},
	"listTokens":                       {Action: auth.ActUserTokensRead},
	"listSshKeys":                      {Action: auth.ActUserTokensRead},
	"addSshKey":                        {Action: auth.ActUserTokensManage, SessionOnly: true},
	"removeSshKey":                     {Action: auth.ActUserTokensManage, SessionOnly: true},
	// Sessions: listing rides the self-read action so a `user:profile` PAT is
	// admitted and answered with an empty list (a PAT has no sessions of its
	// own); revoking is session-only, like logout — a token must not be able
	// to sign its holder's browsers out.
	"listUserSessions":               {Action: auth.ActUserSelfRead},
	"getDomainOrg":                   {Action: auth.ActUserSelfRead},
	"requestDomainOrgAccess":         {Action: auth.ActUserOrgRequest, SessionOnly: true},
	"listUserDependencyAlerts":       {Action: auth.ActUserSelfRead},
	"listUserActivity":               {Action: auth.ActUserSelfRead},
	"listUserSubmissions":            {Action: auth.ActUserSelfRead},
	"getUserNotificationSettings":    {Action: auth.ActUserSelfRead},
	"updateUserNotificationSettings": {Action: auth.ActUserSelfUpdate},
	// The report theme, a profile setting like the above:
	// user:profile, which the sign-in grant carries, so the CLI and the
	// desktop read it for a local run.
	// The report design library is the caller's own: self-scoped.
	// Managed settings are the caller's own: self-scoped.
	"getUserManagedSettings":            {Action: auth.ActUserSelfRead},
	"listUserReportDesigns":             {Action: auth.ActUserSelfRead},
	"createUserReportDesign":            {Action: auth.ActUserSelfUpdate},
	"setUserReportDesignDefault":        {Action: auth.ActUserSelfUpdate},
	"getUserReportDesign":               {Action: auth.ActUserSelfRead},
	"updateUserReportDesign":            {Action: auth.ActUserSelfUpdate},
	"deleteUserReportDesign":            {Action: auth.ActUserSelfUpdate},
	"putUserReportDesignLogo":           {Action: auth.ActUserSelfUpdate},
	"deleteUserReportDesignLogo":        {Action: auth.ActUserSelfUpdate},
	"putUserReportDesignCoverImage":     {Action: auth.ActUserSelfUpdate},
	"deleteUserReportDesignCoverImage":  {Action: auth.ActUserSelfUpdate},
	"putUserReportDesignCustomCover":    {Action: auth.ActUserSelfUpdate},
	"deleteUserReportDesignCustomCover": {Action: auth.ActUserSelfUpdate},
	"revokeUserSession":                 {Action: auth.ActUserSecurityManage, SessionOnly: true},
	"revokeOtherUserSessions":           {Action: auth.ActUserSecurityManage, SessionOnly: true},
	// Remembered browsers, on the sessions' rule: a token
	// reads a count of 0 and cannot clear them.
	"countTrustedDevices": {Action: auth.ActUserSelfRead},
	"clearTrustedDevices": {Action: auth.ActUserSecurityManage, SessionOnly: true},
	// The rule bundle is the same artifact the CLI already embeds; serving it
	// discloses nothing that shipping the binary did not.
	"getLatestRulesetBundle":      {Action: auth.ActPublicRead, Anonymous: true, NoAuthz: true},
	"getLatestRulesetAttestation": {Action: auth.ActPublicRead, Anonymous: true, NoAuthz: true},
	"exchangeDesktopCode":         {NoAuthz: true, Anonymous: true},
	"logout":                      {Action: auth.ActUserSecurityManage, SessionOnly: true},
	"removeOrgMember":             {Action: auth.ActOrgMembersManage, OrgScoped: true}, // elevates to ActOrgMembersElevate for admin targets
	"removeTeamMember":            {Action: auth.ActOrgTeamsManage, OrgScoped: true},
	"revokeToken":                 {Action: auth.ActUserTokensManage, SessionOnly: true}, // but a PAT may revoke itself
	"setOrgMember":                {Action: auth.ActOrgMembersManage, OrgScoped: true},   // elevates to ActOrgMembersElevate for the admin role
	"approveOrgMember":            {Action: auth.ActOrgMembersManage, OrgScoped: true},   // elevates when the approval grants admin
	"declineOrgMember":            {Action: auth.ActOrgMembersManage, OrgScoped: true},
	"listInvitations":             {Action: auth.ActOrgInvitationsManage, OrgScoped: true},
	"createInvitation":            {Action: auth.ActOrgInvitationsManage, OrgScoped: true},
	"revokeInvitation":            {Action: auth.ActOrgInvitationsManage, OrgScoped: true},
	// The two sides of an invitation the invited person holds: the token is
	// the authorization, and who may use it — the session whose verified
	// address is the invited one — is a per-invitation judgement the
	// handler makes with the row in hand, like the review surface's.
	"getInvitation":     {SelfAuthorized: true, Caller: CallerSession},
	"acceptInvitation":  {SelfAuthorized: true, Caller: CallerSession},
	"updateCurrentUser": {Action: auth.ActUserSelfUpdate},
	// A new activation link: the site's Dashboard asks for it
	// with the session; one of the writes an unactivated account may make.
	"sendEmailVerification": {Action: auth.ActUserSelfUpdate, SessionOnly: true},
	"updateOrg":             {Action: auth.ActOrgUpdate, OrgScoped: true},
	"verifyEmail":           {NoAuthz: true, Anonymous: true},
}

// MountGate is what stands between a caller and a root mount. A route on the
// generated surface states its gate through RouteDecl's action and flags; a
// root mount has no operationId to key a RouteDecl on, so it states it
// here.
type MountGate string

const (
	// GatePublic takes no credential: the handler's own checks are all
	// there is.
	GatePublic MountGate = "public"
	// GateSignature's only gate is an HMAC over the request.
	GateSignature MountGate = "signature"
	// GateGit is gated by git's own authorization: a PAT over Basic auth,
	// then the effective agent role, existence privacy and the org-state
	// gate.
	GateGit MountGate = "git"
	// GatePrincipal is behind the principal middleware, as the generated
	// surface is.
	GatePrincipal MountGate = "principal"
)

// RateNone says a mount draws from no rate-limit bucket. It is a claim rather than
// an omission: Why has to say what stands in for one, and the completeness
// gate fails without it. It and RatePerPrincipal are words of a declaration,
// not classes: no bucket is ever keyed by either and no refusal logs one, so
// they stay here rather than among ratelimit's.
const RateNone = "none"

// RateAnon is the anonymous bucket, per client address: the class the
// principal middleware gives a caller with no credential, and the one an
// extension's callback mount may declare.
const RateAnon = string(ratelimit.Anon)

// RatePerPrincipal says the bucket is the principal middleware's choice per
// request rather than a class the mount fixes: `anon` for a caller with no
// credential, `authed` for one with. An extension's mount point is the only
// route that declares it, being the only one whose handler is a sub-mux of
// routes the middleware classifies one by one.
const RatePerPrincipal = "per-principal"

// MountDecl declares one root mount: what gates it, and which rate class
// it draws from. Why is required when the gate is public or the class is one
// of the two sentinels — the declaration is where a reviewer looks for the
// reason, and both are choices that go stale silently.
type MountDecl struct {
	Gate MountGate
	// Class is the limit the mount's own code applies: the name of a
	// ratelimit.Class or ratelimit.Ceiling, or one of the two sentinels. The
	// gate checks the name against those lists, so a typo fails; it cannot
	// check the wiring. That the handler really draws from the limit named
	// here is the handler's own tests' job, and a declaration that lies about
	// it passes.
	Class string
	Why   string
}

// extensionMountPrefix is the one prefix whose mounts are declared at run
// time instead of in the table below: an extension's routes are registered
// under it behind the principal middleware, and the extension's own matrix
// test declares each of them. The completeness gate treats a
// recorded pattern under this prefix as declared, and asserts the gate.
const extensionMountPrefix = "/api/v1/x/"

// MountAuthzDecl returns the declaration for a root mount's pattern, falling
// back to the extension prefix's for a pattern under it.
func MountAuthzDecl(pattern string) (MountDecl, bool) {
	if d, ok := mountAuthz[pattern]; ok {
		return d, true
	}
	if strings.HasPrefix(pattern, extensionMountPrefix) {
		return MountDecl{
			Gate:  GatePrincipal,
			Class: RatePerPrincipal,
			Why:   "the principal middleware picks the bucket per request, and an extension's route opts out of the anonymous one exactly by method and path",
		}, true
	}
	return MountDecl{}, false
}

// AllMountAuthzDecls returns a copy of the root-mount table (tests, docs).
func AllMountAuthzDecls() map[string]MountDecl {
	out := make(map[string]MountDecl, len(mountAuthz))
	for k, v := range mountAuthz {
		out[k] = v
	}
	return out
}

// mountAuthz maps a root mount's pattern → declaration. These are the
// registrations that are not part of the generated surface. A pattern here
// that nothing registers fails the completeness gate, and a registration
// with no entry here panics at start-up.
var mountAuthz = map[string]MountDecl{
	// Git smart HTTP, registered by internal/gitsrv's own Mount. The gate is
	// git's: a PAT over Basic auth, then the effective agent role. Pushes
	// draw from the `push` bucket inside admitPush, which is the code that
	// says so. The read side is held by `git-concurrent`, acquireGit's
	// ceiling on concurrent operations per trusted client address (20),
	// beside its caps of 4 per repository and 32
	// instance-wide. A push draws from it too, before `push` — one class
	// per declaration, so the push route names the bucket that is its own.
	"GET /{ns}/{repo}/info/refs":         {Gate: GateGit, Class: string(ratelimit.GitConcurrent)},
	"POST /{ns}/{repo}/git-upload-pack":  {Gate: GateGit, Class: string(ratelimit.GitConcurrent)},
	"POST /{ns}/{repo}/git-receive-pack": {Gate: GateGit, Class: string(ratelimit.Push)},

	// The image proxy: the signature is the route's only gate.
	"GET /api/v1/img/{sig}/{ref}": {
		Gate: GateSignature, Class: RateNone,
		Why: "the HMAC bounds what can be asked for; its key is never a public constant and the fetch is https only",
	},

	// The probes: infrastructure, not a principal. The access log skips
	// them, and the RBAC chokepoint has no way to express one.
	"GET /healthz": {Gate: GatePublic, Class: RateNone, Why: "a liveness probe answers whoever asks, by design"},
	"GET /readyz":  {Gate: GatePublic, Class: RateNone, Why: "a readiness probe answers whoever asks, by design"},

	// Prometheus exposition. server.go carries the reasoning; the
	// compose edge answers /metrics with 404, so there only a
	// scraper on the private network reaches it. The Helm chart's ingress
	// routes the whole host to the api and does not exclude it. This is the
	// declaration's own claim.
	"GET /metrics": {
		Gate: GatePublic, Class: RateNone,
		Why: "a scraper is infrastructure, not a principal; the compose edge 404s it; a Helm ingress must exclude it",
	},

	// The discovery documents are what a client reads before it holds
	// anything to authenticate with; the signing keys are public by
	// construction, since verification needs them.
	"GET /.well-known/agentry/registry.json":              {Gate: GatePublic, Class: RateNone, Why: "discovery: read before a caller holds a credential"},
	"GET /.well-known/agentry/signing-keys.json":          {Gate: GatePublic, Class: RateNone, Why: "the keys are public by construction; a verifier needs them"},
	"GET /.well-known/agentry/signing-key-handovers.json": {Gate: GatePublic, Class: RateNone, Why: "each handover is signed by the key before it; a verifier walks them from a key it pinned"},
}
