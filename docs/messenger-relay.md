# Messenger relay

The messenger relay is a small program that lets a persistent agent be reached
from Microsoft Teams, Google Chat and SMS. Those three services deliver a
message by calling a public HTTPS address, and a laptop behind a router, or a
server that opens no listener, has none. The relay owns that address. It
checks each call, and passes the message to the person's device over a
connection the device opened itself.

Anyone can run it: this repository builds the program (`cmd/messenger-relay`),
a container image, a Compose example and a block of Helm values. SecureAgentry
runs one instance of the same program for people who would rather not.

**Status.** The relay and its wire protocol are built and tested. No released
client uses them yet: a persistent agent cannot be paired with a relay until a
CLI release that speaks the protocol (`pkg/relayproto`) ships. Until then this
page is for people who want to run the relay in advance, or write a client.
Attachments (files and images) are not carried: the relay passes text only.
Group conversations are not carried either: Teams and Google Chat messages from
anything but a direct message with one person are ignored.

## What it holds, and what it sees

- **It holds nothing.** Bindings and pairing offers live in the relay's memory
  and are gone when it restarts. No message is written to disk. A message for a
  device that is not connected is answered "Your agent is not running right
  now" and dropped; it is not queued.
- **It reads every message in transit.** Teams, Google Chat and Twilio hand the
  relay the text, and the relay hands it to the device. Run the relay yourself,
  or use SecureAgentry's, knowing which of the two you chose: with your own,
  the message passes your server and the messaging service, and nothing of
  SecureAgentry's.
- **Its logs hold no message, name, number or credential.** A log line names an
  event ("inbound passed"), a kind of messenger, a count or a short hash of a
  device. A test sends messages carrying marker text and every kind of
  credential through the relay and fails if any marker reaches the log.
- **One person, one device, one agent.** A messenger account (a Teams user, a
  Google Chat user, a phone number) is bound to one device and one agent. Pairing
  the same account on another device moves it, and the old device is told.
- **Only the person who paired it can talk to the agent.** A message from
  anyone else is dropped without an answer, so the relay cannot be used to find
  out who has paired.

## Running it

Build the image from the repository root, or use the one your registry
publishes:

```bash
docker build -f deploy/messenger-relay/Dockerfile -t messenger-relay .
```

### Keys and secrets

Every secret is a file the configuration names; none is a value in it.

```bash
mkdir -p secrets
docker run --rm -v "$PWD/secrets:/out" messenger-relay identity new /out/relay-identity
docker run --rm -v "$PWD/secrets:/out" messenger-relay secret new /out/relay-binding-k1
chmod 644 secrets/*    # the container's user is 65532; keep the directory itself private
```

`identity new` prints the relay's public key. A device checks the relay's proof
against it, so a device refuses a relay that is not the one it was set up for,
the proof stops a server that is not the relay, not a party who can already
terminate TLS for the relay's own name (see "Devices"). The binding key seals the tokens that tie a
person to a device; the first key in `bindingKeys` signs and every key verifies,
so a key is rotated by adding a new first entry and removing the old one once
devices have paired again.

### Configuration

Copy `deploy/messenger-relay/relay.example.yaml` to `relay.yaml` and edit it. It
lists every key. The ones that matter first:

| Key | Meaning |
| --- | --- |
| `publicURL` | The exact address the relay is reached at, `https://relay.example.com`. Twilio signs the URL it calls, so this must match what Twilio has. |
| `identityKeyFile`, `bindingKeys` | The files made above. |
| `devices` | The devices of a self-hosted relay, each a name and a public key (below). |
| `accounts.url` | For a hosted relay: devices sign in with an account, checked with `GET {url}/user`. |
| `teams`, `googleChat`, `sms` | The messengers this relay serves. A messenger left out is off. |
| `trustedProxies` | How many proxy hops sit in front. 0, the default, ignores `X-Forwarded-For` and limits by the connection's own address. Above 0, set it to exactly the real number and make sure only those proxies can reach the relay (see "Who may reach the relay"). |
| `limits.bindingTTL` | How long a binding token lives from its last renewal, 72 hours by default (between 1 hour and 30 days). |
| `limits.maxUnauthenticated` | How many connections that have not signed in yet are held at once, 100 by default. |
| `limits.accountRecheck`, `limits.accountGrace` | How often a signed-in account is checked again (5 minutes), and how long the account service may be unreachable before the connection closes (30 minutes). |
| `teams.serviceHosts` | The only hosts a Teams reply may go to (optional; see Teams). |
| `tls` | Serve HTTPS directly. Left out, the relay speaks HTTP and a proxy in front terminates TLS. |

### Compose and Helm

`deploy/messenger-relay/compose.yaml` runs the relay on its own: read-only root
file system, no capabilities, user 65532, bound to 127.0.0.1:8080 for a proxy or
tunnel in front. It is separate from the server's Compose file and the server's
stack does not start it.

The Helm chart has a `messengerRelay` block, off by default
(`messengerRelay.enabled`). It renders one Deployment, a Service, a
NetworkPolicy and an optional Ingress. It always runs **one replica**: bindings
and offers are in memory, so a second replica would not see the devices
connected to the first. Its secrets come from an existing Secret
(`messengerRelay.existingSecret`), mounted read-only.

### Who may reach the relay

With `trustedProxies` above 0 the relay believes the `X-Forwarded-For` header,
so whoever can open a connection to it without going through the proxy can write
that header and choose the bucket its own rate limits are counted in. The
chart's NetworkPolicy (on by default) admits only the pods named in
`messengerRelay.networkPolicy.ingressFrom`, your ingress controller, to the
relay's port, and the chart refuses to render a `trustedProxies` above 0 with
the policy off unless you set `networkPolicy.reachableOnlyThroughProxy` to say
that something else guarantees it. The policy needs a network plugin that
enforces NetworkPolicy. In Compose the port is published on `127.0.0.1` alone,
so only a proxy on the same host reaches it. Count the hops exactly: the relay
reads the address that many entries from the right of the header, so a count too
high lets a caller pick its own entry, and one too low limits the proxy as if it
were the caller. With `trustedProxies: 0` nothing depends on any of this, but
every caller behind a proxy then shares the proxy's address and its limits. The
relay holds at most 100,000 limit buckets; callers beyond that share one bucket
per limit, so a flood of made-up addresses cannot grow its memory.

### Endpoints

| Path | Who calls it |
| --- | --- |
| `GET /v1/device` | A device, over a WebSocket. |
| `POST /teams/messages` | Microsoft's Bot Connector service. |
| `POST /googlechat/events` | Google Chat. |
| `POST /sms/twilio` | Twilio. |
| `GET /healthz` | Your proxy or orchestrator. |

## Setting up each messenger

You make your own app for each messenger and point it at your relay. A hosted
relay uses SecureAgentry's apps instead, and a person only signs in.

### Teams

1. Register an Azure Bot. Set its messaging endpoint to
   `https://<your relay>/teams/messages`.
2. Put the bot's app ID in `teams.appID` and its client secret in a file named
   by `teams.appPasswordFile`. For a single-tenant bot also set `teams.tenantID`;
   only that tenant's people are served.
3. Add the Teams channel to the bot, and install the bot for yourself in
   Teams. Only the personal (one to one) scope is used.

The relay verifies every call as Microsoft's Bot Framework documentation
requires: an RS256 token whose key is in Microsoft's published key set, issuer
`https://api.botframework.com`, your app ID as audience, a validity period (five
minutes of clock skew), a `serviceUrl` claim equal to the activity's `serviceUrl`,
and the key's endorsement for the Teams channel. The key set is refreshed at
least every six hours, and once more when a token names a key the relay does not
hold (not more than once a minute). One fetch runs at a time and no request waits
on it while the relay holds keys; a failed fetch is retried after 30 seconds,
doubling to 10 minutes, and the keys held are used meanwhile. Microsoft asks for
a refresh at least every 24 hours, so a relay that cannot refresh keys for a day
refuses every call. It replies only to a `serviceUrl` that is `https` and resolves
to public addresses; a private address needs its host in
`teams.allowedServiceHosts`. Microsoft's documentation names no fixed set of
Bot Connector hosts (its example is `smba.trafficmanager.net`, and government and
other sovereign clouds use others), so the relay assumes none. To pin them, list
them in `teams.serviceHosts` (a name, or `*.name` for every host below it): a call
whose `serviceUrl` is on another host is refused, and no reply goes to one.

### Google Chat

1. In your Google Cloud project, configure a Chat app with an HTTP endpoint
   `https://<your relay>/googlechat/events`.
2. Set the app's authentication audience to either **HTTP endpoint URL**
   (`googleChat.audienceType: url`, `audience` the endpoint URL) or **Project
   number** (`audienceType: project`, `audience` the number).
3. To let the agent write first, make a service account for the app, give the
   app that account, and put its JSON key in a file named by
   `googleChat.serviceAccountFile`. Without it the relay can answer a message
   but cannot start one.

With the URL audience the call carries a Google-signed ID token (issuer
`accounts.google.com`, your endpoint URL as audience, the verified email
`chat@system.gserviceaccount.com`). With the project number it carries a token the
Chat service account signs itself (issuer `chat@system.gserviceaccount.com`,
the project number as audience, keys from that account's published certificates).
Apps configured as Google Workspace add-ons are not supported.

### SMS (Twilio)

Point your Twilio number's "A message comes in" webhook at
`https://<your relay>/sms/twilio` with HTTP POST, and put the account SID, the
number and the auth token's file in `sms.accounts`. The relay verifies
`X-Twilio-Signature`: an HMAC-SHA1, keyed with the auth token, over the URL
Twilio called followed by each parameter's name and value in order, compared in
constant time, with and without the default port. `publicURL` has to be the URL
configured in Twilio, or every call is refused.

A hosted relay can also let a device register its own Twilio account
(`sms.allowDeviceAccounts`, off by default and not meant to be turned on until
that is decided for the hosted service): the device sends the account SID,
number and auth token over its connection, the relay asks Twilio whether the
account owns the number before accepting it, and keeps the token in memory until
the connection ends. For such an account a message that arrives while the device is away cannot
be verified, so it is refused and the sender gets no "not running" reply.
Leave the option off on a relay you run for yourself.

Twilio sends no timestamp, so a captured SMS call can be replayed after the
relay's hour-long memory of message ids has passed. The message id is also the
only protection against Twilio's own retries.

## Devices

A device reaches the relay with one outbound connection on one host and port
over TLS, so it works through a proxy that allows that one address.

The relay proves itself first. The device must hold the relay's public key
before it dials, from a source it already trusts, and checks the relay's
signature (`proof`) before it sends any credential: no key signature and no
account token reaches a peer that has not proved it is the relay the device was
set up for. This stops a server that merely answers at the relay's address. It
does **not** stop someone who can already terminate TLS for the relay's own name
(a certificate for its host, or control of the proxy in front of it) and passes
the connection through to the real relay: the signed bytes name the address and
the two nonces, not the TLS session, and a relay behind a TLS-terminating proxy
has no session value to bind. With the key method such a party can read every
message and drop or delay frames, and act as the device on that one connection
with the signature the device made for it; it cannot sign for another connection
and never sees the device's private key. With the account method it also sees
the account token. Protect the relay's certificate and proxy as you protect the
relay.

- **Self-hosted: a paired key.** `messenger-relay device new --config relay.yaml
  --id laptop` makes a key pair, prints a pairing document (the relay's address,
  the relay's public key and the device's private key) on standard output, and
  the entry to add under `devices:` on standard error. Give the document to the
  device and keep it as you keep a credential. The device proves it holds the
  key by signing a fresh challenge that names the relay's address.
- **Hosted: an account.** The device sends an account token, which the relay
  checks with the account service. The hosted relay's address and public key come
  to the device from the release of the client or from the account service it is
  signed in to, over TLS, never from the relay itself. The device sends the
  narrowest token the account service issues for the purpose and never the one
  it signs in to anything else with; until the account service issues one made
  for the relay alone, the token that is sent is the account's own, and that is
  the reason the device checks the relay first.

A device only ever receives the messages of the messenger accounts it is bound
to, and can only write to them. Bounds: at most 8 connections from one address,
100 connections that have not signed in and 4 from one device, 32 frames queued
per device, 20 messages a minute and 200 an hour out per device, 30 messages a
minute in per binding, 64 KiB per frame, 256 KiB per webhook body. A sign-in
(the hello, the proof and the auth) has 10 seconds. Connections that have not
signed in have a bound of their own, so a flood of half-open connections cannot
use up the places of signed-in devices; it can delay new sign-ins for the length
of the timeout, and only if it comes from enough addresses to fill the bound.

### Pairing a person to a device

The relay makes the pairing code. The device sends `pair_offer` (the messenger,
an agent name and a lifetime of at most ten minutes; at most three offers at a
time, and a few a minute) and the relay answers with the code: 11 characters
from an alphabet of 31 that leaves out `0 1 I L O`, about 54 bits from the
system's random source, shown as `ABCD-EFGH-JKM`. The device shows it to the
person, who sends it, as a message, to the bot from their own account. The code
is the only thing that pairs: the relay accepts no code a device chose, so no
frame of a device can collide with, or tell it anything about, another device's
open offer. The relay finds the offer, binds the sender to the device, and gives
the device a **binding token**. A sender gets five guesses every few minutes;
with a code of that size the guess limit of one sender is what holds, and no
limit shared by all senders exists for anyone to use up.

A person who is already paired can send a new code to move to another device.
The person is told on the messenger ("Paired with a new device. Your agent on the
previous device no longer receives your messages here"), and the old device gets
`unbound`.

### Binding tokens, and what ends one

A binding token is sealed with the relay's binding key and lives for
`limits.bindingTTL` (72 hours by default) from its last renewal. The relay renews
it over the connection, after every sign-in and a quarter of a lifetime apart,
and the device keeps the newest. Each pairing carries an epoch that a renewal
does not change. While the relay runs, it refuses a token whose epoch is not
newer than the last pairing it replaced, or the last binding the device ended
with `unbind`, for another lifetime. So:

- a device whose person paired elsewhere, or that was unbound, is refused when
  it reconnects;
- a device away longer than a lifetime has to pair again.

What a relay that keeps nothing cannot close: after the relay **restarts** it
has forgotten which pairings were replaced or ended. A device that still holds a
token for a pairing that ended before the restart is accepted if it reconnects
before the device that replaced it does, and **it keeps the binding for as long as
it stays connected**: the relay renews a connected device's tokens, so the 72
hours are not an end. The binding stops when the newer device connects (its token
has the larger epoch and takes it), when the person pairs again, when the stale
device disconnects and stays away longer than a token lives, or when the relay
restarts again. What the relay does close: a pairing made after the restart is
never replaced by a token last renewed before it (the restart time decides, not
the wall clock), and a pairing's epoch is never at or below that of the pairing it
replaces or the one that ended, even when the clock was set back. When a device
takes a binding up that the relay did not hold (after a restart), the relay sends
the person a message saying a device reconnected and that pairing again replaces
it, once in ten minutes for one person. The message goes after what sending needs
exists and is tried again, up to five times over about twenty minutes, when the
messenger or the relay's own limit does not take it. If it cannot be delivered
(a Chat app with no service account, a messenger that stays down) the restore is
still accepted and the relay logs "restore notice not delivered": the restore is
authenticated by the device and the sealed token, the message only lets the
person notice a device they do not know, and refusing would make every device pair
again whenever a messenger is down at a restart. A shorter `bindingTTL` narrows
the window for a device that went away and makes a device that is away for a
weekend pair again. A device that is told by the person to unbind should also
delete its token.

A token is sealed to the key of the device it was made for, so a device name
reused for another key (after its entry was removed) does not take the old key's
tokens.

### Revoking a device

- **A key device:** remove its entry from `devices:` and send the relay `SIGHUP`
  (or restart it). A sign-in whose signature was checked before the reload is
  refused at registration if its key is gone. Its connections close, its bindings are forgotten, and its key
  signs in no more. A name reused for another key does not take the old key's tokens. A reload
  that does not parse or validate changes nothing.
- **An account device:** the relay asks the account service again every
  `limits.accountRecheck` (5 minutes) and closes the connection when the token no
  longer belongs to the same account. If the service cannot be reached it keeps
  the connection for `limits.accountGrace` (30 minutes) from the last good answer
  and then closes it. So a revoked account is gone within the recheck interval
  and a revoked device within the interval or the grace.

## Wire protocol

The protocol is versioned (`v`, currently 1) and defined by the Go package
`github.com/blaktron/agentry/pkg/relayproto`, which holds the frame types, their
limits, the signed messages of both proofs, the pairing document and the pairing
code's alphabet, using the standard library alone. A client imports that package.

In short: the device opens a WebSocket to `/v1/device` (no extension, no
sub-protocol, nothing authenticated in the HTTP request). Every frame is one
JSON text message of at most 64 KiB. The relay sends `challenge` (a nonce, the
methods it takes, its limits and the token lifetime). The device answers `hello`
(its own nonce, base64 of at least 16 random bytes, and the address it dialled,
and nothing secret). The relay answers
`proof`, its signature over both nonces and the address, and the device checks it
against the relay key it holds, closing without sending anything if it does not
verify. The device sends `auth` (its credential and the binding tokens it holds)
and the relay answers `welcome` with the device's identity and which tokens it
accepted. Then the device sends `pair_offer` (answered by `ack` carrying the
code), `pair_cancel`, `unbind`, `send` and `sms_account`, and the relay sends
`bound`, `renew`, `unbound`, `inbound`, `ack` and `error`. A frame the relay does
not expect closes the connection. The package comment states the whole
conversation.

## Limits of this relay

- Text only; no files, images or voice.
- Direct messages with one person; no groups, channels or teams.
- One replica: a restart empties the bindings until each device reconnects, and
  while a binding's device is away a message is answered "not running" for as
  long as a token lives (`limits.bindingTTL`) at most. A restart also forgets
  which pairings ended (see "Binding tokens, and what ends one").
- It is a relay, not a store: nothing is kept for a device that is offline.
