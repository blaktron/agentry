package api

import "net/http"

// ProblemType is one problem the API answers with: the last segment of the
// problem's `type` address, the statuses it comes with, and what it means to
// a caller. The catalogue page of the documentation is generated from
// ProblemTypes, and a test holds the table to the types the handlers write.
type ProblemType struct {
	Slug     string
	Statuses []int
	// Meaning says what happened and what a caller can do about it.
	Meaning string
}

// ProblemTypes returns the core's problem types in alphabetical order.
func ProblemTypes() []ProblemType {
	return append([]ProblemType(nil), problemTypes...)
}

var problemTypes = []ProblemType{
	{"account-unactivated", []int{http.StatusForbidden}, "The account's email address is not confirmed yet, and this write needs an activated account. Follow the activation link, or ask for a new one."},
	{"activation-too-soon", []int{http.StatusTooManyRequests}, "An activation link was sent a moment ago. Wait for `Retry-After` before asking for another."},
	{"admission-refused", []int{http.StatusForbidden}, "The registry does not take this submission from this account. `detail` says why. An extension of the server may answer with a type of its own instead."},
	{"admission-unavailable", []int{http.StatusServiceUnavailable}, "The registry could not check whether this account may make the call. Nothing was stored; retry shortly."},
	{"agent-not-retired", []int{http.StatusConflict}, "The QuickAgent is not retired, so there is nothing to restore."},
	{"agent-retired", []int{http.StatusConflict}, "A retired QuickAgent takes no new versions and stays private. Restore it first."},
	{"agent-unscanned", []int{http.StatusConflict}, "The QuickAgent holds versions that were admitted without a scan, so it cannot be made public. Yank them first; `unscanned` counts them."},
	{"already-a-member", []int{http.StatusConflict}, "The person already belongs to an organization, and a person belongs to one at a time."},
	{"already-activated", []int{http.StatusConflict}, "The account's address is already confirmed."},
	{"bad-request", []int{http.StatusBadRequest}, "The request could not be read: a body that does not parse, a missing part, or a cursor that is not one the API returned."},
	{"blocked", []int{http.StatusGone}, "Trust and safety has blocked this QuickAgent or version. Nothing of it can be downloaded or installed."},
	{"builtin-first-party", []int{http.StatusConflict}, "Only the platform's own namespaces hold built-in QuickAgents."},
	{"confirm-name", []int{http.StatusUnprocessableEntity}, "Deleting a QuickAgent that has versions needs its name in `confirm`."},
	{"conflict", []int{http.StatusConflict}, "The request does not fit the resource's present state, or its `Idempotency-Key` was used for a different request. `detail` says which."},
	{"domain-claimed", []int{http.StatusConflict}, "Another organization holds that domain. `org` names it; its administrators can add you."},
	{"draft-too-large", []int{http.StatusRequestEntityTooLarge}, "The draft has more files or more text than one check reads."},
	{"draft-unreadable", []int{http.StatusUnprocessableEntity}, "The files are not a draft's package: it needs an `agent.yaml` that parses and the instruction file it names."},
	{"email-unverified", []int{http.StatusForbidden}, "The act needs a confirmed email address."},
	{"feature-not-included", []int{http.StatusForbidden}, "The account's or the organization's subscription does not include this."},
	{"forbidden", []int{http.StatusForbidden}, "The caller is signed in and may not do this: a role is missing, a token lacks the scope, the act needs a session, or a session's write came without its CSRF token. `detail` says which."},
	{"fork-source", []int{http.StatusConflict}, "Only a public QuickAgent that is not quarantined or blocked can be forked."},
	{"fork-stays-private", []int{http.StatusConflict}, "A fork is private for good and cannot be made public."},
	{"install-consent-required", []int{http.StatusConflict}, "The release needs your acceptance of what `detail` names. Send the acceptance and retry."},
	{"internal", []int{http.StatusInternalServerError}, "The registry failed. Retry later; when it happens again, give its operator the response's `X-Request-Id`."},
	{"knowledge-allocation", []int{http.StatusRequestEntityTooLarge}, "The pack would take the knowledge kept here past its allocation. `bytes` and `max` say by how much. Delete a pack, or keep this one on your computer."},
	{"knowledge-digest-mismatch", []int{http.StatusUnprocessableEntity}, "The uploaded tree is not the digest its header names. Nothing was stored."},
	{"knowledge-key-not-found", []int{http.StatusNotFound}, "The wrapped key does not open for this owner."},
	{"knowledge-name-taken", []int{http.StatusConflict}, "The owner already keeps a knowledge pack of that name."},
	{"knowledge-not-exportable", []int{http.StatusForbidden}, "Only the organization's administrators export this pack unencrypted, until one of them marks it exportable."},
	{"knowledge-scanning", []int{http.StatusConflict}, "The pack's tree is being scanned. Read it once the scan ends."},
	{"knowledge-shipping-invalid", []int{http.StatusUnprocessableEntity}, "The confirmation of the knowledge a release ships does not match what the package holds. `packs` lists what it ships."},
	{"knowledge-shipping-unacknowledged", []int{http.StatusUnprocessableEntity}, "The release ships knowledge packs that everyone who downloads it can read, and the publisher has not confirmed them. `packs` lists them."},
	{"knowledge-too-large", []int{http.StatusRequestEntityTooLarge}, "The pack is larger, or has more files, than the registry keeps."},
	{"knowledge-tree-invalid", []int{http.StatusUnprocessableEntity}, "The upload is not a knowledge pack's tree sealed under this pack's key. Nothing was stored."},
	{"knowledge-unconfigured", []int{http.StatusServiceUnavailable}, "This registry keeps no knowledge packs."},
	{"last-admin", []int{http.StatusConflict}, "An organization keeps at least one administrator. Make another member one first."},
	{"managed-settings-unbound", []int{http.StatusServiceUnavailable}, "This registry has no base URL configured, so it serves no managed settings."},
	{"managed-settings-unverified", []int{http.StatusServiceUnavailable}, "The registry could not verify the managed settings it holds for you. Try again later."},
	{"model-input-admission-unavailable", []int{http.StatusServiceUnavailable}, "The registry could not check the job's credential. Nothing was scanned; retry shortly."},
	{"model-input-too-large", []int{http.StatusRequestEntityTooLarge}, "The text is longer than one scan takes. Send it in parts and number them with `part`."},
	{"model-input-unavailable", []int{http.StatusServiceUnavailable}, "AI Review could not read the text. Withhold what was not reviewed."},
	{"name-held", []int{http.StatusConflict}, "A deleted QuickAgent had that name, and a deleted name is never used again. Choose another."},
	{"name-taken", []int{http.StatusConflict}, "The namespace already has a QuickAgent of that name. Choose another."},
	{"no-address", []int{http.StatusConflict}, "The account has no email address a link can reach."},
	{"not-found", []int{http.StatusNotFound}, "There is no such resource, or the caller may not know of it: a private QuickAgent answers the same to someone who cannot read it."},
	{"nothing-to-fork", []int{http.StatusConflict}, "The QuickAgent has no published version to fork."},
	{"org-decommissioning", []int{http.StatusConflict}, "The organization is being decommissioned and is read-only until it is erased. `decommissionAt` says when."},
	{"org-pending", []int{http.StatusConflict}, "The account already created an organization that is awaiting payment."},
	{"pipeline-skip-personal", []int{http.StatusConflict}, "Only an organization's QuickAgent can skip the scan pipeline."},
	{"pipeline-skip-public", []int{http.StatusConflict}, "A public QuickAgent is always scanned. Make it private first."},
	{"private-agent-cap", []int{http.StatusUnprocessableEntity}, "The namespace holds as many private QuickAgents as its subscription allows. Make one public, or upgrade."},
	{"rate-limited", []int{http.StatusTooManyRequests}, "Too many requests. Wait for `Retry-After`. `class` says whether the account's budget or the anonymous one ran out."},
	{"scan-not-scheduled", []int{http.StatusServiceUnavailable}, "The version was recorded and its scan could not be started. It goes to review; do not submit it again."},
	{"seat-allowance", []int{http.StatusForbidden}, "The organization has no free seat. Free one, or add seats to the subscription."},
	{"shipped-knowledge-unacknowledged", []int{http.StatusConflict}, "Making the QuickAgent public would let everyone read the knowledge its versions ship. Confirm it with `acknowledgeShippedKnowledge`; `versions` lists what ships."},
	{"sso-link-required", []int{http.StatusConflict}, "An account already uses the email address, and the address is not confirmed on both sides. Sign in the way you did before, confirm it there and with the provider, then use this sign-in again."},
	{"sso-required", []int{http.StatusForbidden}, "The organization requires single sign-on. Sign in through it again, or use a token bound to the organization."},
	{"staff-org-domain", []int{http.StatusConflict}, "The deployment's staff organization admits only addresses at its own domain."},
	{"tag-submission-unavailable", []int{http.StatusConflict}, "This server does not build a package from a git tag through the API. Push the tag to the QuickAgent's git remote, or upload the package."},
	{"unauthorized", []int{http.StatusUnauthorized}, "The request carried no valid session or token, or the token is expired or revoked."},
	{"unavailable", []int{http.StatusServiceUnavailable}, "Something this operation needs is not configured or not answering."},
	{"unsupported-image", []int{http.StatusUnsupportedMediaType}, "The image is not a PNG or a JPEG."},
	{"upload-too-large", []int{http.StatusRequestEntityTooLarge}, "The body is over the operation's size cap, which `detail` gives."},
	{"validation", []int{http.StatusUnprocessableEntity}, "A field's value is not one the API takes. `errors` names each field and what is wrong with it."},
	{"version-not-published", []int{http.StatusConflict}, "Only a published version can be recorded as installed."},
	{"voice-invalid", []int{http.StatusUnprocessableEntity}, "The text is not a Writing Voice. `detail` says why."},
	{"voice-no-previous", []int{http.StatusConflict}, "There is no previous version of the voice to restore."},
	{"voice-not-found", []int{http.StatusNotFound}, "The account keeps no Writing Voice, or no version of it of that kind."},
	{"voice-restore-changed", []int{http.StatusConflict}, "AI Review's questions changed while the restore was asked for. Ask again."},
	{"voice-too-large", []int{http.StatusRequestEntityTooLarge}, "The text is over a Writing Voice's size cap."},
	{"voice-unconfigured", []int{http.StatusServiceUnavailable}, "This registry keeps no Writing Voices."},
	{"voice-unopenable", []int{http.StatusConflict}, "The key that sealed the voice no longer exists, so nothing opens its text. Delete the voice, then write or upload a new one."},
	{"web-search-failed", []int{http.StatusBadGateway}, "The search provider did not answer. Retry shortly."},
	{"web-search-unavailable", []int{http.StatusServiceUnavailable}, "This registry brokers no web search."},
}
