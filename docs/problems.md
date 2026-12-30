<!-- Written by go run ./scripts/docs/problems from the server's table of
     problem types. Edit internal/api/problem_types.go, not this page. -->

# Problem types

Every error the API answers with is a JSON document of the type
`application/problem+json` ([RFC 9457](https://www.rfc-editor.org/rfc/rfc9457)):

```json
{
  "type": "https://docs.secureagentry.net/problems/name-taken",
  "title": "That name is taken",
  "status": 409,
  "detail": "acme already has a QuickAgent of that name. Choose another name for the fork.",
  "instance": "/api/v1/agents/lab/weekly/fork"
}
```

`type` is the part to act on: it is stable, and its address leads to the
type's entry below. Take the type from the last segment of the path. `title`
and `detail` are for a person to read and may change. `errors` lists the fields
that were refused, each with a `field` and a `message`. A type may add members
of its own beside these, which its entry names.

The API reference lists the types each operation can answer with. An extension
of the server, such as hosted runs and credits on the public registry, has
types of its own, which its own operations describe.

| Type | Status | What it means |
|---|---|---|
| <a id="account-unactivated"></a>`account-unactivated` | 403 Forbidden | The account's email address is not confirmed yet, and this write needs an activated account. Follow the activation link, or ask for a new one. |
| <a id="activation-too-soon"></a>`activation-too-soon` | 429 Too Many Requests | An activation link was sent a moment ago. Wait for `Retry-After` before asking for another. |
| <a id="admission-refused"></a>`admission-refused` | 403 Forbidden | The registry does not take this submission from this account. `detail` says why. An extension of the server may answer with a type of its own instead. |
| <a id="admission-unavailable"></a>`admission-unavailable` | 503 Service Unavailable | The registry could not check whether this account may make the call. Nothing was stored; retry shortly. |
| <a id="agent-not-retired"></a>`agent-not-retired` | 409 Conflict | The QuickAgent is not retired, so there is nothing to restore. |
| <a id="agent-retired"></a>`agent-retired` | 409 Conflict | A retired QuickAgent takes no new versions and stays private. Restore it first. |
| <a id="agent-unscanned"></a>`agent-unscanned` | 409 Conflict | The QuickAgent holds versions that were admitted without a scan, so it cannot be made public. Yank them first; `unscanned` counts them. |
| <a id="already-a-member"></a>`already-a-member` | 409 Conflict | The person already belongs to an organization, and a person belongs to one at a time. |
| <a id="already-activated"></a>`already-activated` | 409 Conflict | The account's address is already confirmed. |
| <a id="bad-request"></a>`bad-request` | 400 Bad Request | The request could not be read: a body that does not parse, a missing part, or a cursor that is not one the API returned. |
| <a id="blocked"></a>`blocked` | 410 Gone | Trust and safety has blocked this QuickAgent or version. Nothing of it can be downloaded or installed. |
| <a id="builtin-first-party"></a>`builtin-first-party` | 409 Conflict | Only the platform's own namespaces hold built-in QuickAgents. |
| <a id="confirm-name"></a>`confirm-name` | 422 Unprocessable Entity | Deleting a QuickAgent that has versions needs its name in `confirm`. |
| <a id="conflict"></a>`conflict` | 409 Conflict | The request does not fit the resource's present state, or its `Idempotency-Key` was used for a different request. `detail` says which. |
| <a id="domain-claimed"></a>`domain-claimed` | 409 Conflict | Another organization holds that domain. `org` names it; its administrators can add you. |
| <a id="draft-too-large"></a>`draft-too-large` | 413 Request Entity Too Large | The draft has more files or more text than one check reads. |
| <a id="draft-unreadable"></a>`draft-unreadable` | 422 Unprocessable Entity | The files are not a draft's package: it needs an `agent.yaml` that parses and the instruction file it names. |
| <a id="email-unverified"></a>`email-unverified` | 403 Forbidden | The act needs a confirmed email address. |
| <a id="feature-not-included"></a>`feature-not-included` | 403 Forbidden | The account's or the organization's subscription does not include this. |
| <a id="forbidden"></a>`forbidden` | 403 Forbidden | The caller is signed in and may not do this: a role is missing, a token lacks the scope, the act needs a session, or a session's write came without its CSRF token. `detail` says which. |
| <a id="fork-source"></a>`fork-source` | 409 Conflict | Only a public QuickAgent that is not quarantined or blocked can be forked. |
| <a id="fork-stays-private"></a>`fork-stays-private` | 409 Conflict | A fork is private for good and cannot be made public. |
| <a id="install-consent-required"></a>`install-consent-required` | 409 Conflict | The release needs your acceptance of what `detail` names. Send the acceptance and retry. |
| <a id="internal"></a>`internal` | 500 Internal Server Error | The registry failed. Retry later; when it happens again, give its operator the response's `X-Request-Id`. |
| <a id="knowledge-allocation"></a>`knowledge-allocation` | 413 Request Entity Too Large | The pack would take the knowledge kept here past its allocation. `bytes` and `max` say by how much. Delete a pack, or keep this one on your computer. |
| <a id="knowledge-digest-mismatch"></a>`knowledge-digest-mismatch` | 422 Unprocessable Entity | The uploaded tree is not the digest its header names. Nothing was stored. |
| <a id="knowledge-key-not-found"></a>`knowledge-key-not-found` | 404 Not Found | The wrapped key does not open for this owner. |
| <a id="knowledge-name-taken"></a>`knowledge-name-taken` | 409 Conflict | The owner already keeps a knowledge pack of that name. |
| <a id="knowledge-not-exportable"></a>`knowledge-not-exportable` | 403 Forbidden | Only the organization's administrators export this pack unencrypted, until one of them marks it exportable. |
| <a id="knowledge-scanning"></a>`knowledge-scanning` | 409 Conflict | The pack's tree is being scanned. Read it once the scan ends. |
| <a id="knowledge-shipping-invalid"></a>`knowledge-shipping-invalid` | 422 Unprocessable Entity | The confirmation of the knowledge a release ships does not match what the package holds. `packs` lists what it ships. |
| <a id="knowledge-shipping-unacknowledged"></a>`knowledge-shipping-unacknowledged` | 422 Unprocessable Entity | The release ships knowledge packs that everyone who downloads it can read, and the publisher has not confirmed them. `packs` lists them. |
| <a id="knowledge-too-large"></a>`knowledge-too-large` | 413 Request Entity Too Large | The pack is larger, or has more files, than the registry keeps. |
| <a id="knowledge-tree-invalid"></a>`knowledge-tree-invalid` | 422 Unprocessable Entity | The upload is not a knowledge pack's tree sealed under this pack's key. Nothing was stored. |
| <a id="knowledge-unconfigured"></a>`knowledge-unconfigured` | 503 Service Unavailable | This registry keeps no knowledge packs. |
| <a id="last-admin"></a>`last-admin` | 409 Conflict | An organization keeps at least one administrator. Make another member one first. |
| <a id="managed-settings-unbound"></a>`managed-settings-unbound` | 503 Service Unavailable | This registry has no base URL configured, so it serves no managed settings. |
| <a id="managed-settings-unverified"></a>`managed-settings-unverified` | 503 Service Unavailable | The registry could not verify the managed settings it holds for you. Try again later. |
| <a id="model-input-admission-unavailable"></a>`model-input-admission-unavailable` | 503 Service Unavailable | The registry could not check the job's credential. Nothing was scanned; retry shortly. |
| <a id="model-input-too-large"></a>`model-input-too-large` | 413 Request Entity Too Large | The text is longer than one scan takes. Send it in parts and number them with `part`. |
| <a id="model-input-unavailable"></a>`model-input-unavailable` | 503 Service Unavailable | AI Review could not read the text. Withhold what was not reviewed. |
| <a id="name-held"></a>`name-held` | 409 Conflict | A deleted QuickAgent had that name, and a deleted name is never used again. Choose another. |
| <a id="name-taken"></a>`name-taken` | 409 Conflict | The namespace already has a QuickAgent of that name. Choose another. |
| <a id="no-address"></a>`no-address` | 409 Conflict | The account has no email address a link can reach. |
| <a id="not-found"></a>`not-found` | 404 Not Found | There is no such resource, or the caller may not know of it: a private QuickAgent answers the same to someone who cannot read it. |
| <a id="nothing-to-fork"></a>`nothing-to-fork` | 409 Conflict | The QuickAgent has no published version to fork. |
| <a id="org-decommissioning"></a>`org-decommissioning` | 409 Conflict | The organization is being decommissioned and is read-only until it is erased. `decommissionAt` says when. |
| <a id="org-pending"></a>`org-pending` | 409 Conflict | The account already created an organization that is awaiting payment. |
| <a id="pipeline-skip-personal"></a>`pipeline-skip-personal` | 409 Conflict | Only an organization's QuickAgent can skip the scan pipeline. |
| <a id="pipeline-skip-public"></a>`pipeline-skip-public` | 409 Conflict | A public QuickAgent is always scanned. Make it private first. |
| <a id="private-agent-cap"></a>`private-agent-cap` | 422 Unprocessable Entity | The namespace holds as many private QuickAgents as its subscription allows. Make one public, or upgrade. |
| <a id="rate-limited"></a>`rate-limited` | 429 Too Many Requests | Too many requests. Wait for `Retry-After`. `class` says whether the account's budget or the anonymous one ran out. |
| <a id="scan-not-scheduled"></a>`scan-not-scheduled` | 503 Service Unavailable | The version was recorded and its scan could not be started. It goes to review; do not submit it again. |
| <a id="seat-allowance"></a>`seat-allowance` | 403 Forbidden | The organization has no free seat. Free one, or add seats to the subscription. |
| <a id="shipped-knowledge-unacknowledged"></a>`shipped-knowledge-unacknowledged` | 409 Conflict | Making the QuickAgent public would let everyone read the knowledge its versions ship. Confirm it with `acknowledgeShippedKnowledge`; `versions` lists what ships. |
| <a id="sso-link-required"></a>`sso-link-required` | 409 Conflict | An account already uses the email address, and the address is not confirmed on both sides. Sign in the way you did before, confirm it there and with the provider, then use this sign-in again. |
| <a id="sso-required"></a>`sso-required` | 403 Forbidden | The organization requires single sign-on. Sign in through it again, or use a token bound to the organization. |
| <a id="staff-org-domain"></a>`staff-org-domain` | 409 Conflict | The deployment's staff organization admits only addresses at its own domain. |
| <a id="tag-submission-unavailable"></a>`tag-submission-unavailable` | 409 Conflict | This server does not build a package from a git tag through the API. Push the tag to the QuickAgent's git remote, or upload the package. |
| <a id="unauthorized"></a>`unauthorized` | 401 Unauthorized | The request carried no valid session or token, or the token is expired or revoked. |
| <a id="unavailable"></a>`unavailable` | 503 Service Unavailable | Something this operation needs is not configured or not answering. |
| <a id="unsupported-image"></a>`unsupported-image` | 415 Unsupported Media Type | The image is not a PNG or a JPEG. |
| <a id="upload-too-large"></a>`upload-too-large` | 413 Request Entity Too Large | The body is over the operation's size cap, which `detail` gives. |
| <a id="validation"></a>`validation` | 422 Unprocessable Entity | A field's value is not one the API takes. `errors` names each field and what is wrong with it. |
| <a id="version-not-published"></a>`version-not-published` | 409 Conflict | Only a published version can be recorded as installed. |
| <a id="voice-invalid"></a>`voice-invalid` | 422 Unprocessable Entity | The text is not a Writing Voice. `detail` says why. |
| <a id="voice-no-previous"></a>`voice-no-previous` | 409 Conflict | There is no previous version of the voice to restore. |
| <a id="voice-not-found"></a>`voice-not-found` | 404 Not Found | The account keeps no Writing Voice, or no version of it of that kind. |
| <a id="voice-restore-changed"></a>`voice-restore-changed` | 409 Conflict | AI Review's questions changed while the restore was asked for. Ask again. |
| <a id="voice-too-large"></a>`voice-too-large` | 413 Request Entity Too Large | The text is over a Writing Voice's size cap. |
| <a id="voice-unconfigured"></a>`voice-unconfigured` | 503 Service Unavailable | This registry keeps no Writing Voices. |
| <a id="voice-unopenable"></a>`voice-unopenable` | 409 Conflict | The key that sealed the voice no longer exists, so nothing opens its text. Delete the voice, then write or upload a new one. |
| <a id="web-search-failed"></a>`web-search-failed` | 502 Bad Gateway | The search provider did not answer. Retry shortly. |
| <a id="web-search-unavailable"></a>`web-search-unavailable` | 503 Service Unavailable | This registry brokers no web search. |
