package ratelimit

import "log/slog"

// Class names a token-bucket budget: the first half of every bucket's key,
// and the `class` of the http.rate_limited line its refusal logs
// (docs/logging.md). The classes below are all there are. Allow panics on
// any other, so a misspelled one fails where it is first used instead of
// opening a bucket of its own that nobody's budget fills.
type Class string

// The registry's classes.
const (
	// Login is signing in and registering, per client address.
	Login Class = "login"
	// Anon is an API request with no credential, per client address.
	Anon Class = "anon"
	// Authed is an API request with a credential, per account.
	Authed Class = "authed"
	// ModelInput is a model-input call, per caller, and per address for a
	// request that presents a job credential.
	ModelInput Class = "model-input"
	// Push is a git push, per repository.
	Push Class = "push"
	// SSHKeyOffer is a public key offered to the SSH listener, per address.
	SSHKeyOffer Class = "ssh-key-offer"
	// WebhookDelivery is a webhook delivery, per organization. One over its
	// budget waits for its next attempt; no request is refused.
	WebhookDelivery Class = "webhook"
)

// The messenger relay's classes. The relay is a server of its own, with its
// own log.
const (
	RelayWebhook          Class = "relay-webhook"
	RelayDeviceDial       Class = "device-dial"
	RelayDeviceAuth       Class = "device-auth"
	RelayRestoreNotice    Class = "restore-notice"
	RelayRestoreNoticeAll Class = "restore-notice-all"
	RelayOffer            Class = "offer"
	RelaySendMinute       Class = "send-min"
	RelaySendHour         Class = "send-hour"
	RelayBoundPairTry     Class = "boundpairtry"
	RelayNotRunning       Class = "notrunning"
	RelayInbound          Class = "inbound"
	RelayPairTry          Class = "pairtry"
	RelaySMSRegistration  Class = "smsreg"
)

// Classes is every class.
var Classes = []Class{
	Login, Anon, Authed, ModelInput, Push, SSHKeyOffer, WebhookDelivery,
	RelayWebhook, RelayDeviceDial, RelayDeviceAuth, RelayRestoreNotice, RelayRestoreNoticeAll,
	RelayOffer, RelaySendMinute, RelaySendHour, RelayBoundPairTry, RelayNotRunning, RelayInbound,
	RelayPairTry, RelaySMSRegistration,
}

var known = func() map[Class]bool {
	m := make(map[Class]bool, len(Classes))
	for _, c := range Classes {
		m[c] = true
	}
	return m
}()

// Attr is the class as the attribute of the line that logs its refusal.
func (c Class) Attr() slog.Attr { return slog.String("class", string(c)) }

// Ceiling names a limit that refuses a request, and logs it as a class does,
// without being a bucket: it counts what is there, holds no tokens and
// refills nothing, so it is never Allow's to spend.
type Ceiling string

const (
	// AbuseReports is the reports an account filed in the last hour, counted
	// in the database.
	AbuseReports Ceiling = "abuse_reports"
	// GitConcurrent is the git operations an address has running now.
	GitConcurrent Ceiling = "git-concurrent"
)

// Ceilings is every ceiling.
var Ceilings = []Ceiling{AbuseReports, GitConcurrent}

// Attr is the ceiling as the attribute of the line that logs its refusal.
func (c Ceiling) Attr() slog.Attr { return slog.String("class", string(c)) }
