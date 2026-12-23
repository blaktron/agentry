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
whatever certificate answers. The binding key seals the tokens that tie a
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
| `trustedProxies` | How many proxy hops sit in front. 0 ignores `X-Forwarded-For`. Set it to exactly the real number, or a caller can pick its own rate-limit bucket. |
| `tls` | Serve HTTPS directly. Left out, the relay speaks HTTP and a proxy in front terminates TLS. |

### Compose and Helm

`deploy/messenger-relay/compose.yaml` runs the relay on its own: read-only root
file system, no capabilities, user 65532, bound to 127.0.0.1:8080 for a proxy or
tunnel in front. It is separate from the server's Compose file and the server's
stack does not start it.

The Helm chart has a `messengerRelay` block, off by default
(`messengerRelay.enabled`). It renders one Deployment, a Service and an optional
Ingress. It always runs **one replica**: bindings and offers are in memory, so a
second replica would not see the devices connected to the first. Its secrets come
from an existing Secret (`messengerRelay.existingSecret`), mounted read-only.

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
hold (not more than once a minute). A relay that cannot refresh keys for a day
refuses every call. It replies only to a `serviceUrl` that is `https` and resolves
to public addresses; a private address needs its host in
`teams.allowedServiceHosts`.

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
(`sms.allowDeviceAccounts`): the device sends the account SID, number and auth
token over its connection, the relay asks Twilio whether the account owns the
number before accepting it, and keeps the token in memory until the connection
ends. For such an account a message that arrives while the device is away cannot
be verified, so it is refused and the sender gets no "not running" reply.
Leave the option off on a relay you run for yourself.

Twilio sends no timestamp, so a captured SMS call can be replayed after the
relay's hour-long memory of message ids has passed. The message id is also the
only protection against Twilio's own retries.

## Devices

A device reaches the relay with one outbound connection on one host and port
over TLS, so it works through a proxy that allows that one address.

- **Self-hosted: a paired key.** `messenger-relay device new --config relay.yaml
  --id laptop` makes a key pair, prints a pairing document (the relay's address,
  the relay's public key and the device's private key) on standard output, and
  the entry to add under `devices:` on standard error. Give the document to the
  device and keep it as you keep a credential. The device proves it holds the
  key by signing a fresh challenge that names the relay's address, and the relay
  proves itself in return.
- **Hosted: an account.** The device sends its account's access token, which the
  relay checks with the account service.

A device only ever receives the messages of the messenger accounts it is bound
to, and can only write to them. Bounds: at most 8 connections from one address
and 4 from one device, 32 frames queued per device, 20 messages a minute and 200
an hour out per device, 30 messages a minute in per binding, 64 KiB per frame,
256 KiB per webhook body.

### Pairing a person to a device

The device chooses a short one-time code and tells the relay only its SHA-256
digest, with the messenger it is for, an agent name and a lifetime of at most ten
minutes (at most three offers at a time). The person sends the code, as a
message, to the bot from their own account. The relay finds the offer by digest,
binds the sender to the device, and gives the device a **binding token**: an
opaque string the relay authenticated with its binding key. The device keeps it,
and presents it each time it connects, which is how a binding survives a relay
restart. A sender gets five guesses every few minutes. A person who is already
paired can send a new code to move to another device.

## Wire protocol

The protocol is versioned (`v`, currently 1) and defined by the Go package
`github.com/blaktron/agentry/pkg/relayproto`, which holds the frame types, their
limits, the signed messages of both proofs, the pairing document and the pairing
code digest, using the standard library alone. A client imports that package.

In short: the device opens a WebSocket to `/v1/device` (no extension, no
sub-protocol, nothing authenticated in the HTTP request). Every frame is one
JSON text message of at most 64 KiB. The relay sends `challenge` with a nonce;
the device answers `hello` with its proof, its own nonce, the relay address it
dialled and the binding tokens it holds; the relay answers `welcome` with its own
signature and which tokens it accepted. Then the device sends `pair_offer`,
`pair_cancel`, `unbind`, `send` and `sms_account`, and the relay sends `bound`,
`unbound`, `inbound`, `ack` and `error`. A frame the relay does not expect
closes the connection. The package comment states the whole conversation.

## Limits of this relay

- Text only; no files, images or voice.
- Direct messages with one person; no groups, channels or teams.
- One replica: a restart empties the bindings until each device reconnects, and
  while a binding's device is away a message is answered "not running" for seven
  days at most.
- It is a relay, not a store: nothing is kept for a device that is offline.
