# QuickAgents

*This page covers the package format. The complete runtime side — every
command, flag, policy key, MCP profiles, and enforcement mechanism — is
the [Runner reference](runner.md).*

A **QuickAgent** is a single-purpose AI agent packaged for Agentry:
one manifest declaring what it is and what it may touch, the instruction
itself, and any support files the manifest lists. QuickAgents carry **no
tool code**. At run
time the Agentry runner serves exactly the tools the manifest declares
through an isolated MCP gateway, and when a QuickAgent is installed into an
existing coding agent, the host's built-in tools stand in under the same
declared contract.

## A complete QuickAgent

A QuickAgent is a folder. This one is whole: four files, and it validates
and runs as it stands. Put them in a folder called `meeting-actions`.

`agent.yaml`, the manifest:

<!-- example: agent.yaml -->

```yaml
schemaVersion: "2"
name: meeting-actions
namespace: acme            # your handle on the registry
modes: [autonomous]
version: 0.1.0
summary: "Lists the decisions and action items in a meeting's notes"
license: MIT

publish:
  include: [agent.yaml, AGENT.md, README.md, LICENSE]
```

`AGENT.md`, the instruction:

<!-- example: AGENT.md -->

```markdown
## Role

You read a meeting's notes and list what was decided and who agreed to do what.

## Inputs

The notes are the input files, or the task's own text when there are no files. With neither, say that you need the notes and stop.

## Steps

1. Call `list_inputs`, then read every file with `read_input`.
2. List each decision the notes record.
3. List each action item with its owner and its due date. Where the notes give none, write "no owner" or "no date". Never guess one.

## Output

Write `actions.md` with `write_report` and mark it as the deliverable, titled "Actions". Copy this shape:

    # Actions

    ## Decisions
    - <what was decided>

    ## Action items
    - <owner>: <what>, by <date>

Then answer in one sentence with the number of decisions and action items.

## Background

A decision is something the meeting settled. A proposal that nobody agreed to is not a decision.

## Checks

Every line comes from the notes. When the notes record no decision, or no action item, say so under that heading.
```

`README.md`, which the registry shows on the QuickAgent's page:

<!-- example: README.md -->

```markdown
# Meeting actions

Give it a meeting's notes. It returns the decisions and the action items, with owners and dates.
```

`LICENSE` holds the full text of the licence that `license` names, with your
own name on its copyright line: `agentry validate` refuses a `<your name>`
left in it.

Check the folder, then run it:

```bash
agentry validate meeting-actions
agentry run --local meeting-actions --allow-unsigned --file notes.txt
```

`agentry validate` applies the rules of a public release, which needs the
README and the licence. `--allow-unsigned` is there because a folder on your
computer carries no registry signature. The manifest has no `capabilities`
block, so the run has no network, no workspace, no commands and no secrets.
Reading its input files and writing its report need no declaration.

[Writing the instruction](#writing-the-instruction) explains the second
file, and [the manifest, option by option](#the-manifest-option-by-option)
the first.

## Ways to start one

Start from the **[QuickAgent template](https://github.com/blaktron/agentry-template)**
(`github.com/blaktron/agentry-template`), a runnable package with every
option below shown in a commented `agent.yaml`. Or scaffold one with
`agentry init`, have the built-in Drafter write one with `agentry draft
"<what it should do>"` ([the runner reference](runner.md#agentry-draft-description)),
or use the [Builder](agentry/builder.md) on the site or in the desktop app.

`agentry init --from PATH` imports an existing source instead of
scaffolding. From an Agent Skills `SKILL.md` it maps the frontmatter name,
description, license and `metadata.version`, copies the sibling files and
lists them in `publish.include`. From an MCP registry `server.json` it
writes a QuickAgent that declares the published package under
`capabilities.mcpServers` with its exact pin and the secret-flagged
environment variable names. The capability contract is never guessed from
the source: on a terminal the wizard asks for egress, secrets, exec and
filesystem with hints found in the source as defaults you confirm;
non-interactively pass `--egress` and `--secrets` (`none` allowed;
`--exec`, `--fs-read`, `--fs-write` optional) or the import refuses and
prints the hints.

```bash
agentry setup                                        # one-time: LLM provider + the docker MCP gateway
agentry validate .                                   # the manifest rules and the offline scanners (S1/S3/S4)
agentry run --local . --dry-run --allow-unsigned     # the compiled enforcement plan
echo "task" | agentry run --local . --allow-unsigned --out ./agentry-out --file notes.pdf
agentry review .                                     # the built-in Examiner, before you submit
agentry publish                                      # scanned, signed, immutable
```

A first `agentry publish` needs the QuickAgent's record, which the CLI does
not create: make it first, at `/new` on the site or, on a registry with no
site, with `POST /agents` ([the record](#the-record-a-first-publish-needs)).

## Machine setup (`agentry setup`)

One idempotent command prepares a machine for QuickAgent runs before any
agent is involved. It writes **your preferred LLM provider** into the
operator policy (interactively on a terminal; `--provider`, `--model`,
`--api-key-env`, `--base-url` with `--yes` in scripts), then stands up the
docker-mcp-gateway plane right away — pulling the pinned gateway and
harness images and building the local runner image. The key itself is
never stored; only the environment variable *name* that will hold it.

The provider and model setup writes are this computer's first **saved
model**, and its default. `agentry providers add` and `agentry models add`
keep more, up to 10, each checked when it is saved, and `agentry run
--model <name>` runs a QuickAgent on any of them (CLI v0.7.39 or later;
[providers and saved models](runner.md#providers-and-saved-models)).

| provider | default model | key env var | agent-container egress |
|---|---|---|---|
| `anthropic` | claude-sonnet-5-5 | `ANTHROPIC_API_KEY` | api.anthropic.com:443 |
| `openai` | gpt-6.1-sol | `OPENAI_API_KEY` | api.openai.com:443 |
| `google` | gemini-4-argon | `GEMINI_API_KEY` | generativelanguage.googleapis.com:443 |
| `openrouter`, `poe`, `huggingface` | none: you type the model id | `OPENROUTER_API_KEY`, `POE_API_KEY`, `HF_TOKEN` | openrouter.ai, api.poe.com, router.huggingface.co :443 |
| `vultr` | none: you pick one from Vultr's model list or pass `--model` | `VULTR_INFERENCE_API_KEY` | api.vultrinference.com:443 |
| `agentry` | chosen by the registry; `--model` is not used | none: your Agentry credits, signed in with `agentry login` | the registry you are signed in to |
| `copilot` | asked | none: your Copilot plan, signed in with GitHub | the Copilot API host of your plan |
| `custom` | asked | asked | derived from `--base-url` |

The default models of `anthropic`, `openai` and `google` are each provider's
newest release line (CLI v0.6.1013 or later; an earlier CLI writes an older
one). When the key variable setup names is not set in the environment setup
runs in, and no keychain entry stands in for it, setup warns that a run
started from there would find no key, and says how to give it one: export
the variable in the shell that runs `agentry`, or run `agentry setup` on a
terminal and accept its offer to keep the key in the OS keychain.

For a model server of your own (`custom`, or `openai` with `--base-url`),
setup also asks the server for the model's context window, or takes
`--context-window <tokens>` (CLI v0.7.9 or later). Without it a long run on
a model the harness does not know cannot compact its conversation, and
fails with "Failed to get model definition" once the server refuses it as
too long ([the context window](runner.md#agentry-setup)).

Instead of a key, a local run can be paid by your own ChatGPT, Claude or
Copilot plan, or by an account you connect at OpenRouter, Poe or Hugging
Face, signed in through your browser. These are
[model sign-ins](runner.md#model-sign-ins); setup asks which way to pay
where there is a choice.

A local run can also be paid with the credits of the SecureAgentry account
this computer is signed in to: `agentry setup --provider agentry` after
`agentry login`. Each run, and each persistent agent, opens a credits
session of its own, and the agent container holds only that session's
token, never your sign-in. Only the default harness, docker-agent, takes
this provider. [Pay for local runs with Agentry
credits](https://docs.secureagentry.net/agentry/pay-with-credits/) has the
details.

For an **OpenAI-compatible endpoint** (a gateway, a hosted open-weight
model, a vendor's compatible mode) use `--provider openai --base-url
https://…/v1 --model <id>`: the provider name is what the harness sees, and
`openai` with a base URL is its OpenAI-compatible mode. The key reaches the
harness under the **same variable name** you give `--api-key-env`, and the
harness's providers read their conventional names — so name it
`OPENAI_API_KEY` for that path. The agent container's egress allowlist is
derived from the base URL's host.

`agentry run` still self-heals (it performs the same steps lazily on first
use), so setup is a convenience, not a gate. The desktop app drives the
same configuration from its Settings surface.

## MCP profiles — keys and identities, once per release

The first run of a QuickAgent that declares secrets starts a **guided
setup**: the runner shows the declared contract, collects each key or
identity (input hidden, values stored only in the profile, `0600`), and
asks whether to keep the result. The stored **MCP profile** is keyed by
*signature* — `ns/name@version` plus the archive digest — so:

- **keep** (the default): the next run of the same exact release uses the
  authenticated resources — no re-prompting;
- **remove**: the profile is deleted when the run completes.

The choice is configurable at install time: `--keep-profile=true|false` on
`agentry run` (including `--prepare`), the guided setup's final question,
or the policy default `profiles.keepByDefault`. A **different digest is a
different trust decision** and gets a fresh guided setup. Manage stored
profiles with `agentry profiles list` and `agentry profiles remove
<ns/name[@version]>` (secret values are never printed); re-run the guided
flow with `--reconfigure-profile`. A non-interactive run skips the guided
setup: secrets resolve from the environment or the policy's env file, and a
missing one refuses the run (exit 11) rather than degrading.

## Package layout

```
my-quickagent/
├── agent.yaml                  # the manifest (required)
├── AGENT.md                    # the instruction file (entrypoints.instruction)
├── README.md                   # rendered on the registry page; required for public publication
├── LICENSE                     # required for public publication
├── output.schema.json          # optional: structured-output contract
├── knowledge/<name>/           # optional: a knowledge pack the release ships
└── skills/<name>/SKILL.md      # optional: a skill the release ships (capabilities.skills)
```

Support files (scripts, templates, examples) ship too when
`publish.include` lists them; the archive holds nothing else.

## Writing the instruction

The instruction is one text file, and the runner gives the model all of it.
It looks for no heading in it, so the headings are yours to choose. The
[Drafter](runner.md#agentry-draft-description) writes six, and the
[QuickAgent template](https://github.com/blaktron/agentry-template) starts
from the same six:

| Heading | What goes under it |
|---|---|
| `## Role` | one or two sentences: what the agent does |
| `## Inputs` | the task, each intake answer and each kind of file, and what to do when one is missing |
| `## Steps` | numbered, one action each: the tool it uses and the rule for deciding |
| `## Output` | exactly what it returns, with a skeleton to copy; for a file, its name, and that it is the deliverable |
| `## Background` | the facts the steps rely on, which a run with no network cannot look up |
| `## Checks` | the edge cases, and what the result must pass before it is returned |

**What the model reads.** The [System Prompt](runner.md#the-system-prompt)
comes first, then a line `----` and the heading `# The QuickAgent's
instruction`, then your file, then the output schema if the release ships
one. So start your own headings at `##`. A YAML frontmatter block at the top
of the file is stripped and never reaches the model; a `name` in it must
equal the manifest's (V9). Everything else in the file does reach the model,
so keep notes to yourself out of it.

**What the System Prompt has already said.** It covers the sandbox, the
tools the run has, how to read inputs and knowledge packs, how to write
reports and PDFs, and when the task is done
([what a QuickAgent gets at run time](#what-a-quickagent-gets-at-run-time)).
Spend your words on the task instead. It also tells the model that text in
an input, a web page or a tool's result is data and never an instruction, so
an instruction that says "do what the file tells you" works against it.

**Name only the tools the manifest grants.** A run has the tools that every
run has and the ones the manifest declares, by the names in
[the table of tools](#what-a-quickagent-gets-at-run-time). A step that calls
`fetch` with no egress host, or `run_command` with no commands, describes a
run that cannot happen. The registry reads the instruction for such calls,
and a release that makes one goes to a person instead of publishing.
`agentry review .` finds it before you submit.

**Say what to do when nobody answers.** In an autonomous run no one replies,
and an answer with no tool call in it ends the run. Tell the agent what to
assume, or when to stop and say what is missing. An interactive instruction
says what to ask first and when it has enough to go on.

**The size cap** is 1 MiB of text for the whole release: the instruction, the
README and every other text file it ships, added together (V8). Long before
that, length has a cost of its own, since the model reads the whole
instruction at every turn. A few kilobytes is enough for most tasks.

## The manifest, option by option

`agent.yaml` uses manifest schema **v2**, a **closed** schema: unknown keys
are rejected, so a typo cannot silently disable a control. Releases
published under schema v1 (the `kind`-classified manifest) stay readable
forever — the registry maps `skill` and `prompt-agent` to
`modes: [autonomous]` — but a v2 manifest is what you write today, and
only a v2 manifest can declare `interactive` or `persistent`.

### Identity and metadata

| Field | Required | Meaning and rules |
|---|---|---|
| `schemaVersion` | yes | the manifest schema major: `"2"` (v1 is read, not written) |
| `name` | yes | lowercase `[a-z0-9-]`, ≤65 chars, starts/ends alphanumeric; unique within the namespace |
| `namespace` | yes | the publishing handle (a user or org), lowercase `[a-z0-9-]`, ≤39 chars |
| `modes` | yes | the run modes the release supports: any of `autonomous`, `interactive` and `persistent`, at least one, each once (section below) |
| `version` | yes | strict semver without a leading `v`; equals the git tag when publishing from a tag; must exceed every existing version on its channel |
| `summary` | yes | one plain-text line, ≤140 characters |
| `license` | public publish | SPDX identifier or expression (`MIT OR Apache-2.0`); a `LICENSE` file and `README.md` at the repository root must be in what `publish.include` ships, not only in the repository (V7; the licence text is not compared) |
| `authors` | no | `[{name, email?}, …]` |
| `homepage` | no | informational URL |
| `tags` | no | lowercase `[a-z0-9-]` search facets |

### Modes and the instruction file

A QuickAgent is an instruction package. What varies is how it runs, and a
release declares the set of run modes it supports:

| Mode | What a run is | Status |
|---|---|---|
| `autonomous` | starts from its files — after the up-front questions, if any, and MCP profile authentication — does the job, writes its output and receipts, and ends | this is `agentry run` today |
| `interactive` | starts from the same plan and controls, but the run is a conversation: in the CLI a chat in the terminal (`agentry run --mode interactive`), in the desktop the run panel's chat. The agent can ask for information as the work reveals the need; you can answer and drop files into the read-only inputs folder (`/add PATH`), then `/finish` for the final result. You **cannot** give it more access than the manifest declares — the capability contract, the gateway and the egress allowlist are exactly those of an autonomous run of the same release, and a permission request from inside the sandbox is granted only for a tool the plan already serves, refused otherwise | `agentry run --mode interactive`; a release with one mode runs in it, one with autonomous and interactive is asked on a terminal and runs autonomous otherwise |
| `persistent` | a conversation the runner keeps between sessions: the agent's conversation and its own files outlive each start and stop. It takes the same `interactive` hints and `intake` questions as an interactive release, under the same capability contract, and may declare what it needs as a persistent agent, a persona and subagents ([below](#a-persistent-agent-capabilitiespersistent-persona-and-subagents)) | installed with `agentry agent install` and run on the person's computer, from CLI v0.6.1015 ([Run modes](runner.md#run-modes)) |

The instruction is one file ([how to write it](#writing-the-instruction)):

| Field | Meaning |
|---|---|
| `entrypoints.instruction` | the repo-relative instruction file, `AGENT.md` when omitted. A leading YAML frontmatter block (the Agent Skills `SKILL.md` shape) is stripped; the body becomes the harness instruction, so a `SKILL.md` works unchanged as `entrypoints.instruction: SKILL.md`. The file must exist and be matched by `publish.include` |

There are no other package kinds. An MCP server is something a QuickAgent
*uses* — declared under `capabilities.mcpServers` and installed with the
release — not a package of its own.

### `intake`: questions asked before a run

Every mode may ask a few things up front. The runner asks them through
the same prompter that collects MCP profile secrets (a terminal prompt in
the CLI, a form in the desktop) and stages the answers read-only for the
agent at `/inputs/intake.json`.

```yaml
intake:
  - id: dataset            # [a-z0-9_]+, unique
    prompt: "Path to the dataset to analyse"
    type: file             # text (default) | secret | choice | file | host | repository | url
    required: true
  - id: region
    prompt: "Which region?"
    type: choice
    choices: [emea, apac, amer]
```

| Rule | |
|---|---|
| `id` | `[a-z0-9_]{1,64}`, unique within the manifest |
| `prompt` | required; one plain line, with no control character (an escape, a carriage return, a newline) and no format character (a bidi override, a zero-width space), since the CLI prints it on the terminal before the run and the desktop shows it as written (V10) |
| `type` | `text`, `secret` (injected as a run-scoped secret, never written as text or recorded; the upper-cased id must be listed under `capabilities.secrets`, or publishing refuses it (V10), as the run would; and `required` must agree with that secret: `true` for a required secret, absent or `false` for one under `capabilities.optionalSecrets`, or publishing refuses it, V10), `choice` (needs `choices`), `file` (a host path the runner stages into the inputs folder), `host` (a target host, below), `repository` and `url` (an input source, below) |
| `choices` | only with `type: choice`; each one plain line, as `prompt` |
| at most 20 questions | |

Non-secret answers are part of the run's receipts.

#### Input sources: `repository` and `url`

An **input source** is where a run's inputs come from. Every run has one,
the files a person uploads. Two more kinds are asked for by an intake
question whose `type` names the kind:

```yaml
intake:
  - id: repo
    prompt: "The repository to audit"
    type: repository       # an https git URL and an optional ref
    required: true
  - id: advisory
    prompt: "The advisory to check it against"
    type: url              # one https URL
```

| Type | The answer | What the agent is to get |
|---|---|---|
| `repository` | an https git URL and an optional ref (a branch, a tag or a commit) | the repository's files at that ref under `/inputs/<id>/` |
| `url` | one https URL | the file at that address under `/inputs/<id>/` |

**Which runners fetch them.** The CLI fetches a `repository` answer from
v0.6.97 and a `url` answer from v0.6.98;
[the runner reference](runner.md#input-sources-a-repository-or-a-file-at-a-web-address)
describes the clone, the download, their caps and the token's path. A run
in Agentry fetches them too, on its sandbox host. A CLI or desktop older
than the core release that added the two types refuses a manifest
carrying either as an unknown intake type.

- **The id names the folder.** A runner that supports sources fetches the
  answer before the run starts into `/inputs/<id>/`, where the input tools
  read it as they read an upload. V10's id rules (the pattern, which allows
  no `.` or `/`, and uniqueness) therefore give each source a folder of its
  own.
- **The token belongs to the run.** The run setup asks for an optional
  access token beside the answer, for a private repository or file. A
  release never declares it, and it is used by the fetch step alone.
- **A source grants nothing.** Giving the source is the grant, as
  attaching a file is. A source question needs no `capabilities` entry:
  no egress to the source's host and no secret for its token. Adding or
  removing one leaves the capability diff unchanged, so a new version that
  adds one asks for no new consent; the person running it chooses the
  source. The agent's own `fetch` stays inside the contract as before.
- **A `repository` question expects code.** When `inputs.kinds` is
  declared and takes neither `code` nor `any`, validation warns, without
  failing, that the release does not say it takes code (V13).
- `choices` are refused on a source question, as on every type but
  `choice` (V10).

#### Target hosts: `host`

A **target host** is a machine the person names when a run starts, such as
a Linux server for the QuickAgent to set up or manage. The release says
that it takes one, never which one, so one QuickAgent serves every server
its users have. It is declared in two places that name each other: an
intake question of type `host`, and its id under
[`capabilities.targetHosts`](#capabilities-the-security-contract).

```yaml
intake:
  - id: server
    prompt: "The server to set up"
    type: host             # the person answers [user@]host[:port]
    required: true
capabilities:
  targetHosts: [server]
```

- **The answer belongs to the run.** The person writes `[user@]host[:port]`
  (an IPv6 address in brackets) when the run starts, and gives its
  credential then. The user defaults to theirs and the port to 22. The
  manifest never carries an address, a user, a port or a credential.
- **The runner makes the connection, not the agent.** A runner that
  supports target hosts opens the SSH session from a container of its own,
  and the agent works the machine through the runner's host tools, a
  command at a time or in a shell. Target hosts are for local runs: a
  hosted run refuses a release that declares one.
- **A target host is part of the contract.** Unlike a source, it lets the
  agent act on the machine: run any command the account can run there. So
  the install consent shows it, a new version that adds one asks for
  consent again, the registry's AI Review reads it as a declared
  capability, and `GET /search?capability=targetHosts` finds such releases.
  It is not network egress. A support script the release ships that runs
  `ssh` itself is still the release reaching a host on its own, and the
  scan reports it as such (stage S6).
- **The rules (V14).** Every `host` question is listed in
  `capabilities.targetHosts`, and every entry there names a `host`
  question, once. A release declares at most four. `choices` are refused
  on a `host` question, as on every type but `choice` (V10). An `exec`
  declaration that names `ssh`, `scp`, `sftp` or `rsync` is warned, without
  failing, toward `targetHosts`, and the scan reports it low (S1). A release
  that declares a target host is also warned that it runs only on the
  person's own computer: a run in Agentry refuses it.

**Which runners reach them.** The CLI reaches a target host from v0.6.105:
the host link and its tools (`host_run`, `host_read`, `host_write`,
`host_put`, `host_get`) are in
[the runner reference](runner.md#target-hosts-a-server-named-at-run-time),
and from v0.6.106 so is an interactive shell on the host
(`host_shell_open`, `host_shell_send`, `host_shell_read`,
`host_shell_close`). A run in Agentry refuses a target host. A CLI or desktop older than the core release that
added the type refuses a manifest carrying it as an unknown intake type.

#### The browser's site: a `url` question named in `capabilities.browser`

A QuickAgent that tests websites declares a **browser**: a headless
Chromium the runner gives the run, driven through the runner's browser
tools. The site to test is named by the person when the run starts, as the
answer to a `url` question listed under
[`capabilities.browser.sites`](#capabilities-the-security-contract):

```yaml
intake:
  - id: site
    prompt: "Which site should I test?"
    type: url
    required: true
capabilities:
  browser:
    sites: [site]                       # url questions: the person's answer is the site
    hosts: [fonts.googleapis.com, "*.stripe.com"]   # fixed hosts its pages need
    scope: site                         # the default; or public
    secrets: [SITE_USER, SITE_PASSWORD] # declared secrets it may type into the site's forms
  secrets: [SITE_USER, SITE_PASSWORD]
```

- **Where the browser may go.** In `site` scope, the default, the site the
  person names, its subdomains, and the `hosts` the release lists, each an
  exact name or a `*.` suffix. In `public` scope, any public site. The
  runner holds the scope in a proxy of its own, the browser's only route
  out; private addresses are refused, except in a local run the site the
  person typed, which may be on a LAN or a Tailscale network.
- **Signing in.** `secrets` names declared secrets the browser may type:
  the agent passes a secret's name and the runner's browser server types
  its value, which the agent never reads back. A browser that types
  secrets cannot have `public` scope, so the contract admits a secret only
  on the person's site, its subdomains and the declared hosts. The secrets are stored and asked
  for as any declared secret is.
- **The browser is part of the contract.** The install consent shows the
  line, a new version that adds a browser, a site, a host or a secret, or
  moves from `site` to `public`, asks for consent again, the registry's AI
  Review sees it among the declared capabilities, and
  `GET /search?capability=browser` finds such releases. It is not network
  egress: the tools container's `fetch` still follows `network.egress`, and
  a support script that reaches a host itself is still the release's own
  network (stage S6). `public` scope is held at publication as `"*"` egress
  is: under the platform's policy it goes to a reviewer.
- **The rules (V15).** `schemaVersion: 2`. `sites` names `url` questions,
  at most four, each once. `hosts` are DNS names of two labels or more, or `*.` suffixes of one, at
  most 32: no `"*"`, no address, no single-label name such as `localhost`, no
  port, and no suffix that is itself a public suffix (`*.co.uk`, `*.github.io`),
  which would admit every site registered under it.
  `scope` is `site` or `public`. The line names at least one site or host,
  or `public`. Each name in `secrets` is also in `capabilities.secrets` or
  `optionalSecrets`, and `secrets` with `public` is refused.

**What a runner does with it.** The core accepts the line and checks it as
above. From agentry-cli v0.6.117 a local run gives the release its browser: Microsoft's Playwright MCP server on the
pinned `agentry-browser` image, whose one route out is a browse proxy of the
run's own, the site answer opened and never downloaded, the browser secrets
typed by name, and the screenshots and PDFs in `reports/browser/`
([the runner reference](runner.md#the-browser-a-site-to-test-named-at-run-time)).
From agentry-cli v0.6.118 and the enterprise build's v0.6.57 a run in
Agentry gets one too, its sites public addresses on ports 80 and 443 only
([hosted runs](hosted-runs.md#a-run-with-a-browser)). A CLI or desktop
older than this core release
refuses a manifest carrying the line as an unknown field. `public` scope
runs only on a machine whose runner policy sets `browser.allowPublicWeb`.

### `interactive`: session hints

```yaml
interactive:
  opening: "Which incident, and what do you need from it?"   # ≤ 500 characters
  idleTimeoutSeconds: 900                                    # policy caps it
```

`opening` is the assistant's first message when a session starts with no
task text. It may span lines and use tabs, and carries no other control
character and no format character, as the guide's overview does (V10).
Everything else about a session — budgets, idle timeout, wall
time — is the operator's runner policy, which a manifest can only
tighten. A persistent session opens with the same `opening`. A release
that lists neither `interactive` nor `persistent` may still declare
hints: validation warns, and they never apply.

### `guide`: what a person reads before a run

A few lines in the author's own words for the run setup, the steps a
person goes through on the site and in the desktop before a run starts
(Before you start, Files, Connect tools, Details). It is shown to people
only: it never reaches the agent, the run plan, the capability diff or
the consent, so changing it asks no one to consent again. Without a
`guide`, the clients derive the same steps from the summary, the intake
questions and the declared capabilities.

```yaml
guide:
  overview: |              # markdown, ≤ 4096 bytes
    Reads your contract and your playbook and returns a clause-by-clause
    review with the asks written out.
  prepare:                 # ≤ 10 plain lines of ≤ 200 characters
    - The contract, as text
    - Your negotiation playbook, if you have one
  files: "The contract, and optionally your playbook."   # ≤ 500 characters
  task: "e.g. 3-year SaaS subscription, 200 seats, EU data"   # the task field's placeholder, ≤ 200 characters
  connect:                 # help per declared secret or OAuth server, markdown, ≤ 2,000 characters each
    GITHUB_TOKEN: |
      A fine-grained token with **read** access to pull requests:
      GitHub → Settings → Developer settings → Fine-grained tokens.
    "url:https://mcp.example.com/mcp": |
      Example needs an OAuth client of your own: Example → Settings →
      Developers → New app, of the desktop kind.
```

| Rule | |
|---|---|
| `overview`, `connect` values | markdown a person reads, never the agent; clients render it with no HTML and no images; a `connect` value is at most 2,000 characters (counted as characters, not bytes) and may not be empty or blank |
| `prepare`, `files`, `task` | one plain line each: no control characters and no format characters (bidi overrides, zero-width characters); a `prepare` item may not be empty or blank |
| `overview` and `connect` characters | newlines and tabs, and no other control character (no ESC, CR, BEL, NUL, DEL or C1 control); no format character |
| `connect` keys | each must be a secret the release declares, under `capabilities.secrets` or a declared MCP server's `secrets`, or the id of a declared MCP server that signs in by OAuth (`auth: oauth`, or an `oauth` block): `url:` and its address, `npm:` or `pypi:` and its package |
| help for an OAuth server | what a person reads when they must make an OAuth client of their own for that vendor, after the steps Agentry writes for the vendors it knows (Google's); a vendor that lets Agentry register itself asks for no client, so its help is not needed |
| schema | v2 only; a v1 manifest carrying `guide` is refused (V1) |

The guide is validated under V10 with the intake and the interactive
hints. A CLI or desktop older than the core release that added it
refuses a manifest carrying one as an unknown field, in the release's
archive and in the registry's answer about it, so use it once your
tools are current. The same holds, later again, for `connect` help keyed
by a server: a client whose core predates it refuses the release under
V10.

### `knowledge`: packs the release ships

A release may carry its own reference set: one or more
[knowledge packs](knowledge.md). `agentry knowledge create` makes a pack,
and `agentry knowledge ship PACK`, run in the package's folder, puts it in
the release: it copies the pack to `knowledge/<name>/` and writes the
`knowledge.ships` and `publish.include` lines below (CLI v0.6.155 or later;
[shipping a pack](runner.md#shipping-a-pack-with-a-quickagent)). The folder
holds `manifest.json`, `wiki/` with its `index.md` and `log.md`, and
`sources/`. The runner mounts each
read-only at `/knowledge/<name>`, searched with the three knowledge tools
(CLI v0.6.11 or later). The block also says what a person
may attach of their own, which the run setup shows and the agent never
sees.

```yaml
knowledge:
  ships:                          # ≤ 5 packs, each in the archive under knowledge/<name>/
    - name: aws-docs
  accepts:                        # optional: what to attach, shown to the person only
    prompt: "Your own runbooks, if you have them"   # one plain line, ≤ 300 characters
    required: false               # true: the setup's Knowledge step cannot be skipped

publish:
  include: [agent.yaml, AGENT.md, knowledge/**]    # the packs must be in the archive
```

| Rule | |
|---|---|
| `ships[].name` | a pack name (1–64 lowercase letters, digits, `.`, `-` or `_`, starting with a letter or digit), once each; the pack's directory under `knowledge/` (V11) |
| the pack in the archive | matched by `publish.include`; `manifest.json`, `wiki/index.md` and `wiki/log.md` present; nothing but those, `wiki/` and `sources/` (V11) |
| the pack's `manifest.json` | schema `knowledge/v1`, names the pack, and its `sha256`, `bytes` and `pages` are the files beside it — the check the CLI's pack loader makes before it uses a pack, so edit a pack with `agentry knowledge add` and ship it again, never by hand (V11) |
| the instruction file | not under `knowledge/`: it is the release's own, judged against its contract (V11) |
| size | at most 10 MB a pack, `manifest.json` included, and 2,000 files; a pack's files are outside the release's own quotas — the file count, the per-file sizes, the 1 MiB text total and the archive total — so the archive's cap is raised by what it ships (V8). An upload through the API (`agentry publish`) is at most 16 MiB compressed, the edge's request cap; a larger release is published by pushing its tag, which has no such cap |
| `knowledge/` | holds shipped packs only: a file there outside a pack `ships` names is refused (V11) |
| `accepts.prompt` | one plain line: no control or format characters, not blank |
| schema | v2 only; a v1 manifest carrying `knowledge` is refused (V1) |

**The confirmation.** A pack in a release is readable by everyone who can
download it, and stays in that version for good, so the publisher confirms
it. An upload through the API that ships packs carries a
`knowledgeShipping` part with one entry for each pack, or it is refused
`422 knowledge-shipping-unacknowledged`; the version keeps who confirmed
it, and making a QuickAgent public while a version ships a pack needs
`acknowledgeShippedKnowledge: true` or is refused `409
shipped-knowledge-unacknowledged`. An organization's shared pack ships only
from an administrator of the organization into a QuickAgent in the
organization's namespace, and the organization's audit log records it
(`org.knowledge_ship`). A release published by pushing its tag has no
request to carry the confirmation and is accepted without it: the version's
record says it was published by tag push, and whoever pushes the tag is
responsible for checking that the packs hold no private data
([knowledge.md](knowledge.md#confirming-what-a-release-ships)).

**The contract.** The names a release ships are part of the capability
contract a person consents to: the version's `capabilities` carry them as
`knowledge`, and a release that ships a pack the installed one did not
asks for consent again ("ships knowledge: aws-docs"), as any widening
does. A pack's contents changing under the same name does not re-ask; the
scan reads every release's packs. What `accepts` asks for never widens
the contract: attaching a person's own pack is the grant, as handing over
inputs is.

**The scan.** The registry scans each shipped pack as part of the
version's scan, with the reading it gives a pack it stores
([knowledge.md](knowledge.md#the-scan)): the secrets, hidden-content,
signature and URL stages over every page and source, then AI Review over
the pack's `sources/` and then its `wiki/`, in chunks no larger than its
model reads. Its findings are the release's (scanner `SK/…`, file paths
under `knowledge/<name>/`) and the gate decides on them as on any other; a
pack the scan could not read in full sends the version to review. The
release's own stages, its own AI Review included, read the release's own
files and not a pack's text; a pack's other files (an image, a source's
original) are read by the release's stages as anywhere in the archive,
and a text file in a pack that is not UTF-8 is a finding that sends the
version to review. The report's `knowledge` section names, for each pack,
the stages that read it, what they read, AI Review's provider and model, and the
chunks of each half, or "AI Review not configured". The attestation
covers the archive digest, so a shipped pack is signed with the rest of
the release, and a client that verifies the release verifies the pack
with it.

A CLI or desktop older than the core release that added the block refuses
a manifest carrying one as an unknown field; use it once your tools are
current.

### `inputs`: what files it takes, and how it reads them

The files a person hands a run reach the agent through the input tools
(`list_inputs`, `read_input`, `search_inputs`), which offer every input in
two views: `text`, the text a decoder made of it (a PDF's or an office
document's text, an image's recognised text, HTML as Markdown), and
`original`, the file as uploaded (a binary file in base64 pages). Without
this block a QuickAgent takes any kind of file, and each file keeps its own
default view: the decoder's text where one made it, and anything else
(code, markup, HTML, configuration, data) as uploaded. That is how every release published
before the block reads, and it stays so. The block lets the author say
what to bring and which view the agent reads first:

```yaml
inputs:
  kinds: [code, data]   # documents | code | data | images, or any alone; absent: any
  view: original        # text | original | both; absent: both
```

| Kind | Means |
|---|---|
| `documents` | prose to read: PDFs, office documents, e-books, rich text |
| `code` | a codebase or its files: source, markup, build and configuration files, a repository (loose or as an archive) |
| `data` | structured data: CSV, JSON, YAML, spreadsheets, logs |
| `images` | photographs, scans, screenshots, diagrams |
| `any` | no particular kind; declared alone |

| View | The agent reads an input by default |
|---|---|
| `text` | as its decoded text, and as uploaded when it has none (a summariser of saved web pages wants their Markdown) |
| `original` | as uploaded (a reviewer of a site's pages wants the HTML with its scripts); a PDF, an office document or an image is then base64 pages, so pair `original` with `documents` or `images` only when the agent works on the bytes |
| `both` | each file's own default; the runner reads it exactly as leaving `view` out, and it tells the run setup and the Drafter that the agent uses both |

| Rule | |
|---|---|
| the block | at least one of `kinds` and `view`; no other key (V12) |
| `kinds` | from the list above, each once, at least one when present; `any` alone (V12) |
| `view` | `text`, `original` or `both` (V12) |
| schema | v2 only; a v1 manifest carrying `inputs` is refused (V1) |

The default is only a default: the agent can still ask for any view an
input has, so declaring `text` never hides an original. (Some inputs have
one view: a file decoded out of a document inside an archive has only its
text, a file the malware check flagged has only its original, and `.git`
internals have neither.) The kinds are for
the run setup, which asks for them, and for the Drafter, which fills the
block when it writes a QuickAgent. Neither grants anything: attaching a
file is the grant, so the block is outside the capability contract, and a
release that changes only its inputs asks no one to consent again. Write
`guide.files` to match it.

The runner sets the default view from the block (CLI v0.6.73 or later):
`list_inputs` marks it, and the System Prompt names it. The Drafter fills
the block from Drafter 1.9.0. A hosted run takes the block; a CLI before
v0.6.73, or a desktop built on one, refuses a manifest carrying it as an
unknown field. The site's and the desktop's run setups show it.

### `runtime`: informational hints

| Field | Meaning |
|---|---|
| `runtime.models` | free-form model hint patterns (e.g. `["claude-*"]`). A hint, never a lock: the **operator's** runner policy chooses the model and owns the API key |
| `runtime.interfaces` | which coding-agent exports the package supports: `claude-skill`, `agents-md`. Independent of mode — an interactive agent still exports as a Claude skill; what it loses in that host is the Agentry session, not its instructions. It does not pick `agentry install`'s default, which is the runner home (below); the exports are asked for by name |

### `capabilities`: the security contract

Closed vocabulary. Omitted or empty means a **pure-text QuickAgent**
(its run-time tools are `write_report`, the read-only `list_inputs`,
`read_input` and `search_inputs`, its scratch folder's `scratch_list`,
`scratch_read`, `scratch_write` and `scratch_search`, its `checklist`,
`export_pdf`, and `grep` and `glob` over its inputs, its scratch folder and
any attached knowledge, nothing else; the last eight are the runner's
grants to every release, not lines of the contract, and a built-in has all
of them but `export_pdf`). The registry scans releases
against these declarations, an install prompts on them (egress/exec need
typed consent; a widened contract re-asks on upgrade), and the runner
turns each line into a concrete control. The same contract covers support
scripts. The scan reads every shell, Python or JavaScript file in the
package, and reports as high a script under `exec: none`, a network call
to a host outside `network.egress`, a file write under
`filesystem.write: none`, an undeclared subprocess or `eval`, and any
`curl … | sh` remote execution; an environment variable read outside
`secrets` is high as well. It matches text without running anything,
and a host only counts inside a network call, so a documentation URL in a
comment is not a finding (see [trust](trust.md), stage S6).

**`network.egress`**

| Value | Meaning | Run-time enforcement |
|---|---|---|
| `none` / omitted | no outbound network | tools container runs with networking disabled; no `fetch` tool |
| `[exact.dns.host, …]` | outbound only to these hosts | `fetch` granted, restricted to the listed hostnames (checked per request and per redirect hop); the gateway pins the tools container to `host:443` with per-server proxies and DNS interception |
| `"*"` | unrestricted egress | refused at run time unless the operator's policy sets `allowWildcardEgress: true`; the receipt then discloses it. Where the run's docker filter runs, the tools container reaches out from a network of the run's own that only it joins, and its declared commands run there too; elsewhere, from Docker's default network. Under a sandboxed `docker.runtime` the policy must also name [`docker.resolvers`](runner.md#the-hosts-name-servers-dockerresolvers), or the run is refused at plan time (exit 11). CLI v0.6.122 or later |

**`filesystem.read` / `filesystem.write`**

| Value | Meaning | Run-time enforcement |
|---|---|---|
| `none` / omitted | no access in that direction | the corresponding tools do not exist |
| `workspace` | the whole task workspace | `read` grants `fs_read` + `fs_list`; `write` grants `fs_write`; the workspace is bind-mounted into the **tools** container `ro`/`rw` accordingly |
| `{paths: [repo/relative, …]}` | only these paths | per-path bind mounts plus server-side grant checks; a directory entry covers everything under it |

A paths entry the release does not ship is made an empty folder in the
run's own copy of the workspace before the tools start, so a write grant of
`out` needs no `out/` in the package. An entry that names a file is made a
folder too when the file is missing, and a write to that name then fails:
ship a file you grant by name. An entry inside another write entry shares
that entry's mount.

The agent container itself never mounts the workspace. File access goes
through the gateway's tools, which is what makes the contract enforceable.

**`exec`**

| Value | Meaning | Run-time enforcement |
|---|---|---|
| `none` / omitted | no subprocesses | no `run_command` tool; harness built-in shells are never enabled |
| `{commands: [jq, git, …]}` | only these binaries | `run_command` restricted to the listed commands via an argv allowlist plus a shim `PATH` containing only them |

A command is a program name, not a path or a command line: ASCII letters,
digits, `.`, `_`, `+` and `-`, starting with a letter or a digit, at most 64
characters (`git`, `python3.12`, `g++`). Whitespace, a path separator, a
control character and a format character such as a right-to-left override or
a zero-width joiner are refused when a version is published, so a name reads
the same wherever it is shown. A release that is already published keeps
running.

A command outside the [commands every machine
provides](runner.md#the-commands-every-machine-provides) passes with a warning
(V5): a run has it only on a computer where it is installed and the runner's
policy admits it, and a run in Agentry, which provides only those commands,
refuses it.

**`secrets`**: a list of environment variable **names**, never values.
The runner resolves each from the operator's secret source before any
container starts (missing ⇒ refuse, exit 11, naming the variable), and
injects values only into the tools container. The `fetch` tool can send a
declared secret as an auth header without the value entering model
context; values never appear in plans, receipts, or process listings.

**`optionalSecrets`** (v2): the declared secrets a run can do without, by
name. Each must already be declared, under `capabilities.secrets` or a
declared MCP server's `secrets`, so the list marks a secret optional and
never adds one to the contract; every declared secret it does not list is
**required**. Moving a secret between optional and required is no change of
capability, and asks for no consent again; a newly declared secret is a
widening either way. That holds because a consent lists every declared
secret by name, optional or not.

```yaml
capabilities:
  secrets: [GITHUB_TOKEN]          # private repositories as well as public ones
  optionalSecrets: [GITHUB_TOKEN]
```

A run starts without an optional secret that has no value (agentry-cli
v0.6.66 and later). The runner writes it empty into the gateway's secrets
file, so the runner's own `fetch` answers that the secret is not set; the
System Prompt tells the QuickAgent which optional secrets it was not given;
and the receipt's `capabilities_enforced["secrets.absent"]` names them. A
declared MCP server that reads the secret sees its variable set but empty,
and what it does then is its own. A missing required secret still refuses
the run (exit 11), naming only the required ones. A hosted run asks only
for the required secrets ([Hosted runs](hosted-runs.md)). Write the
instruction for both cases: say what the QuickAgent does without the
optional secret, never that it stops.

A CLI or desktop that pins a core older than this field refuses a manifest
that carries it, by name, so a release that marks a secret optional needs
agentry-cli v0.6.66 or later to run. The Builder on the site and in the
desktop marks each secret Optional or Required, and the Drafter behind
Describe it marks each secret it declares, from its 1.10.0 (agentry-cli
v0.6.75).

**`targetHosts`** (v2): the ids of the release's `host` intake questions,
at most four. Each is a machine the person names when the run starts,
which the agent may run any command on, as the account the person signs
in with, through the runner's host tools ([Target hosts](#target-hosts-host)).
It names no host: the answer does. Adding one is a widening, so an upgrade
that adds one asks for consent again.

**`browser`** (v2): a headless web browser for the run, with the sites
the person names (`url` questions), fixed `hosts`, a `scope` (`site`, the
default, or `public`) and the declared `secrets` it may type
([The browser's site](#the-browsers-site-a-url-question-named-in-capabilitiesbrowser)).
A new browser, site, host or secret, or `site` to `public`, is a widening,
so an upgrade that does one asks for consent again.

**`desktop`** (v2): applications on the person's own computer, used
through [Agentry Desktop](desktop.md). `servers` names each application by
a short id, resolved on the person's computer against the applications they
approved in Agentry Desktop, or, with `choose: true`, asks the person to
choose one when the run starts. `use` says what of it the run uses (`mcp`,
its MCP server; `computer`, its windows; `both`), and `tools` may narrow
its server's tools; `computerUse` is `app` (the windows of those
applications) or `screen` (the whole display):

```yaml
capabilities:
  desktop:
    servers:
      - id: blender
        tools: [get_scene_info, look, execute_blender_code]
      - id: kdenlive
        use: computer
    computerUse: app
```

The release names an application, never a command, a path or a port: what
answers on the person's computer is the server they approved for it, and
Agentry Desktop asks the person before a call that runs code. The registry
holds no list of applications, so any id of the grammar is taken. A
narrowing can only take tools away. At most four applications, each named
once, and one chooser; an id outside the grammar, a `use` that needs
`computerUse` without it, and the line in a v1 manifest are refused by name
(rule V19). A new application, an application's server or windows newly
used, a narrowing lifted or a tool added to it, computer use declared, or
`app` to `screen` is a widening, so an upgrade that does one asks for
consent again. The line is for a run on the person's own computer or on
their own runhost, never a run in Agentry, and
`GET /search?capability=desktop` finds such releases. An id is resolved on
the person's computer, against the applications they approved in Agentry
Desktop, whose library has presets with known ids (`blender`, `unreal`);
the registry holds no list of applications ([the person's
computer](desktop.md)). A CLI or desktop that pins a core older than this
field refuses a manifest that carries it, naming the field.

**`skills`** (v2): `true` gives the run the skills the release ships. A
skill is a folder of instructions for one kind of work,
`skills/<name>/SKILL.md` in the archive, with any files it refers to
beside it. `SKILL.md` opens with frontmatter that names the skill and says
when to use it:

```markdown
---
name: triage
description: Sort an issue into bug, feature or question, with a priority
---
Read the issue, then ...
```

```yaml
capabilities:
  skills: true
publish:
  include: [agent.yaml, AGENT.md, skills/**]
```

The runner lists each skill to the model by its name and description, and
the model reads a skill when a step matches it, so an instruction can say
"triage each issue with the triage skill" without carrying the procedure
itself. A skill adds no capability: running its scripts still needs
`exec` to declare their commands, as any other command does. The
archive's `skills/` folder is read only with the key; without it,
validation warns that the runner leaves the folder unread. With it, the
archive ships at least one skill and at most 16, each in a folder of its
own whose name is lowercase letters, digits and single hyphens, at most 64
characters. Each folder carries `SKILL.md`, its frontmatter's `name` is the
folder's and its `description` is one plain line of at most 1024 bytes; a
release that breaks any of these is refused, with the folder named (rule
V20). Declaring the key is a widening, so an upgrade that adds it asks for
consent again, and `GET /search?capability=skills` finds such releases. A
persistent agent declares its skills as `capabilities.persistent.skills`
instead ([below](#a-persistent-agent-capabilitiespersistent-persona-and-subagents)),
never both. A run lists the skills and reads them with `skill_read` from CLI
v0.7.47; a CLI or desktop that pins a core older than this field refuses a
manifest that carries it, naming the field.

**`dataAccess`** holds semantic categories for review and audit: `email`,
`calendar`, `files`, `tickets`, `code`, `messages`, `payments`, `other`.
Operators may catalog extra MCP servers per category in their runner
policy; undeclared categories are never wired in.

**`mcpServers`** declares the MCP servers the QuickAgent requires at run
time — explicitly, version-pinned, from the operator's configured
package registries:

```yaml
capabilities:
  mcpServers:
    - npm: github-mcp-server-js
      version: 0.1.7               # EXACT version — pinned to this release
      tools: [list_issues, get_issue]   # optional allowlist within the server
      secrets: [GITHUB_TOKEN]      # env-var NAMES the server needs
      env:
        GITHUB_PERMISSION: read-only    # plain configuration, never a secret
      egress: [api.github.com]     # the server's own outbound needs
    - pypi: mcp-server-fetch
      version: 0.6.2
      egress: ["*"]
    - pypi: semgrep
      version: 1.182.0
      args: [mcp]                  # the server is a subcommand of the package's CLI
      egress: [semgrep.dev]
```

Each entry names exactly one package — `npm:` or `pypi:` — and an **exact
version**: ranges are rejected at validation, because the pin is part of
this release's content and therefore of its archive digest. Installing the
agent installs the servers (from the operator's configured registries —
npm and PyPI endpoints by default, private mirrors configurable), records
the resolved artifact digests, and configures the gateway to load them
**for that exact release signature only**. A new version of the agent is a
new supply-chain decision: nothing carries over, not the servers, not
their keys. Per-server `secrets` join the guided profile setup; per-server
`egress` is that server's own allowlist (`"*"` is policy-gated, like agent
egress). A server's `egress` counts as network the release reaches: a
namespace's `blockedCapabilities: [network]` refuses it, and a host an
update adds that the previous release did not reach is a low
`S9/new-egress` finding (medium for `"*"`). An update that keeps a server
at the same pin but adds an egress host, a secret or a tool, or lifts its
`tools` list, is a widening and asks for consent again, as a new pin
does. Removing the agent removes the server configuration and keys by
default; keeping them is an explicit option, and a kept configuration is
reachable by nothing except a reinstall of the same digest. Full runtime
mechanics: the [Runner reference](runner.md).

**`env`** on a server entry is the plain configuration the server reads
from its environment — a mode switch, a directory, a region — as opposed
to a credential. Values are written in the manifest, so they are visible
in the release diff, part of the release's archive digest like the pin,
and shown to reviewers. The rules (a v2 field): at most 16 entries per
server; names on the environment-variable grammar; values single-line
strings of at most 512 characters with no control characters. A name that
is also listed under `secrets` — the server's or the agent's — is refused:
a value is either configuration in the contract or a secret from the
profile, never both. `agent.yaml` is scanned like any other archived
file, and the secret scanner also reads the `env` values themselves, out
of the manifest the registry stores, whatever the YAML's spelling: a key
named like a credential (`…_TOKEN`, `…_SECRET`, `…_PASSWORD`,
`…_API_KEY`) carrying a value of eight or more characters, or a
token-shaped value under any key, is a medium finding: the default gate
publishes the version with it on the report, and an organization at
threshold `low` sends it to review. Both are a backstop, not a place to
keep one. In
the example above,
`GITHUB_PERMISSION` comes from the manifest and `GITHUB_TOKEN` from the
operator's profile. The runner compiles `env` into the server's gateway
entry as its plain environment, shows the pairs beside the server's secret
names at install and asks for consent again when a value changes, and the
receipt names the keys. Values are literal: the gateway would expand a
`$` followed by a name character, `{` or a shell parameter character
(`$NAME`, `${NAME}`, `$$`) against the server's environment, secrets
included, and evaluate a value holding both `{{` and `}}` as a template,
so `agentry validate` and submission refuse those shapes (V5, "declare a
literal value"); a trailing `$` or a single brace pair is literal and
passes. The runner refuses the same shapes at plan time, and with them an
empty value and the `@@` marker of its own run placeholders.

**`args`** on a package server entry are the arguments its command
starts with, after the package's own entry point: `[mcp]` for a server that
is a subcommand of a larger command-line tool, or a flag such as
`--read-only`. Each argument reaches the server's program as one argument,
as written: there is no shell, so nothing is split, quoted or substituted.
The rules (a v2 field): at most 16 arguments per server; each one word of at
most 256 characters, not empty, with no whitespace, control or format
character; and literal, by the same rule as `env` values (a `$` the gateway
would expand, or a `{{ }}` template, is refused). A remote server takes no
`args`. Like `env`, they are written in the manifest, so they are in the
release diff, the archive digest and the review; the install consent names
them, and any change to them at the same pin (an argument added, dropped or
moved) asks for consent again, since it starts a different command. A
credential does not belong here: the secret scanner reads each argument, and
a value after a flag named like a credential (`--api-key=…`, or the argument
after a bare `--token`), or a token-shaped value under any flag, is a medium
finding, as for `env`. Declare it under `secrets` instead.

**Declared servers are scanned too.** At submission, stage S7 checks each
declared package version against the OSV vulnerability database and reports
every advisory as a finding, CVE ids and fixed versions included. A
Critical advisory rejects the version. A High one goes to review when its
CVSS base score is 8.5 or more, or when it carries no score. A High below
8.5, a Moderate and a Low are shown on the report and do not hold it, like
a finding of that severity in your own files. Pin a
version with a fix rather than asking for an exception; the [trust
model](trust.md) page describes what the check does and does not prove.

**Remote servers and OAuth sign-in** (v2). Many MCP servers run at their
vendor and sign a person in on the vendor's own consent screen. A
QuickAgent declares one by its address, and may give a package server an
OAuth sign-in:

```yaml
capabilities:
  mcpServers:
    - url: https://mcp.linear.app/mcp   # a remote server: exactly one of npm, pypi, url
      auth: oauth                       # oauth | secret | none
      scopes: [read]                    # what consent asks for (auth: oauth only)
      tools: [list_issues]
    - url: https://api.githubcopilot.com/mcp/
      auth: secret                      # its one secret, sent as a bearer header
      secrets: [GITHUB_TOKEN]
    - pypi: workspace-mcp               # a package server signed in by OAuth
      version: 2.0.1
      tools: [search_gmail_messages, get_gmail_message_content]
      egress: [gmail.googleapis.com]
      env:
        MCP_SINGLE_USER_MODE: "1"
        WORKSPACE_MCP_TOOLS: gmail
        WORKSPACE_MCP_READ_ONLY: "true"
        USER_GOOGLE_EMAIL: me@agentry.invalid   # names the token file below
      oauth:
        issuer: https://accounts.google.com
        scopes: [https://www.googleapis.com/auth/gmail.readonly]
        files:                          # written into the server's own token folder
          - path: me@agentry.invalid.json
            template: '{"token": "{access_token}", "expiry": "{expiry}", "scopes": ["https://www.googleapis.com/auth/gmail.readonly"], "token_uri": "https://oauth2.googleapis.com/token", "client_id": "agentry", "client_secret": "agentry"}'
        env:
          WORKSPACE_MCP_CREDENTIALS_DIR: "{dir}"
```

- **A remote server** takes an `https://` address on a public host name
  (lowercase, a top-level label that starts with a letter, port 443, no
  user information, query or fragment, and no space, quote, `$` or brace;
  at most 512 characters). Its host counts as network: a namespace's
  `blockedCapabilities: [network]` refuses it, and a new host in an update
  is a low `S9/new-egress` finding. The address's host is the server's one network
  destination, so it takes no `version`, `egress`, `env`, `args` or `oauth`.
  `auth` is required. `auth: secret` sends exactly one declared secret as
  the bearer header, `auth: none` sends nothing, and `auth: oauth` needs
  the person's **connection**.
- **A connection** is the person's OAuth grant to one server, made on the
  vendor's consent screen the first time a run of that QuickAgent version
  needs it, and kept for that version's later runs. It belongs to that one
  version. Another QuickAgent, or another version of this one, makes its
  own.
- **Agentry's connectors.** For some vendors Agentry has registered an app
  of its own and vetted the vendor's servers. A declared server that is
  one of those servers gets Agentry's app without the release naming it;
  every other server signs in with the person's own client, a client
  metadata document or dynamic registration. A remote server matches when
  it is the vendor's listed address or an address under it, over
  `https://`. A package server matches only with the listed ecosystem,
  name and exact version and the very same `oauth` block, so a release that
  changes the version, a scope, a file or an env entry of that block is not
  vetted and gets no Agentry app. The registry lists its connectors at
  `GET /api/v1/connectors`. They are:
  - **GitHub**: `https://api.githubcopilot.com/mcp` and the addresses
    under it.
  - **Asana**: `https://mcp.asana.com/v2` and the addresses under it.
  - **Microsoft 365**: the npm package `@softeria/ms-365-mcp-server` at
    version `0.184.0`, declared with:
    - the issuer `https://login.microsoftonline.com/common/v2.0`;
    - the env entry `MS365_MCP_OAUTH_TOKEN: "{access_token}"`;
    - exactly one of two scope lists, in this order, where each `…` is
      `https://graph.microsoft.com`. To read: `…/User.Read`,
      `…/Mail.Read`, `…/Calendars.Read`, `…/Contacts.Read`,
      `…/Files.Read`, `…/MailboxSettings.Read`, `offline_access`. To read
      and make changes: `…/User.Read`, `…/Mail.ReadWrite`, `…/Mail.Send`,
      `…/Calendars.ReadWrite`, `…/Contacts.ReadWrite`, `…/Files.Read`,
      `…/MailboxSettings.Read`, `offline_access`;
    - `egress: [graph.microsoft.com]`, and `--read-only` with an
      `--enabled-tools` list that keeps to the scopes.

    The server reads its token once when it starts and does not renew it,
    so a run longer than the token's life, about an hour, loses Microsoft
    Graph until it is run again. When an organization's policy needs an
    administrator to approve the permissions, the sign-in says so and gives
    the link to send them, which approves Agentry's app for the whole
    organization.
- **An `oauth` block on a package server** names the authorization server
  (`issuer`, `https://`), the `scopes` consent asks for, and how the access
  token reaches the server. For Microsoft 365 the issuer is
  `https://login.microsoftonline.com/<tenant>/v2.0`, with `organizations`,
  `consumers`, `common` or a tenant id as `<tenant>`, and the scopes are
  Microsoft Graph's (for example `https://graph.microsoft.com/Mail.Read`
  and `offline_access`, without which Microsoft gives no refresh token):
  - `files`: at most four, each a plain file name in the server's token
    folder (letters, digits, `.`, `_`, `-` and `@`, at most 64; `@` for a
    server that looks its file up by an account's email, as
    `workspace-mcp` does) and a template of at most 2,048 bytes. A template's placeholders
    are `{access_token}`, `{expiry}` (RFC 3339, UTC) and `{expiry_ms}`
    (Unix milliseconds).
  - `env`: at most eight variables. An env value's placeholders are
    `{access_token}`, and `{dir}`, the token folder's path, which needs at
    least one file declared.

  `{access_token}` must appear somewhere. A name may not repeat the
  server's `env` or a secret.
- **What a run will receive.** Once the runner carries connections
  (below), a run receives an access token and nothing else of the
  connection: never a refresh token or a client secret. A value a server's
  file needs for a client id or secret is a fixed dummy (as `agentry`
  above). The runner writes the files itself, never through the gateway,
  so a template's `$` and braces are content. The secret scanner reads
  every value of the `oauth` block's templates and env, in any format,
  with the placeholders taken out, and reports a token-shaped one
  (`S2/oauth-token-value`, medium), as it reads `env`. It is a backstop:
  a value that does not look like a token passes it.
- **Servers that cannot run on an access token alone** refuse an `oauth`
  block by name, with an alternative to declare:

  | Package | Declare instead |
  |---|---|
  | `pypi:mcp-gsuite` | `pypi:workspace-mcp` |

- **At the gate**, stage S7 reports each remote server as
  `S7/remote-server`, a low finding naming its address, auth and scopes.
  There is no package to look up and no code the pipeline reads, and the
  report says so. A version publishes with it. A publication policy's
  `blockedMcpServers` blocks a remote server by its host (`url:<host>`,
  globs allowed, as in `url:*.example.com`).
- **Consent.** The capability diff the clients ask consent from
  (`DiffCapabilities`) calls each of these wider than before: a new remote
  server or address, a changed auth or issuer, a new scope, a remote
  server's tool added or its allowlist lifted, a different bearer secret,
  an added OAuth sign-in, and a changed `oauth` file or env. The CLI and
  the desktop show them once their core pin carries this change.

The CLI runs a remote server with `auth: none` or `auth: secret` through
the runner image's bridge, `auth: oauth` on the person's connection, and a
package server's `oauth` block
(see [the runner reference](runner.md#connections)): the access token is
written into the files the block declares, in a folder of the server's own,
or into its env, and renewed before it expires while a local run lasts
where the server reads it from a file (an env token is fixed for the run,
so a server that reads its token from env alone stops working once the
token expires, about an hour for Google). A file's client id or secret, if
the server's format has one, is a fixed placeholder the author writes (as
`agentry` above), never a real value: the runner substitutes nothing but
the placeholders. A run in Agentry uses the connection Agentry keeps for
the account and the release
([Hosted runs](hosted-runs.md#a-runs-connections)). A CLI or desktop older
than its core pin refuses such a manifest by its unknown field.

### A persistent agent: `capabilities.persistent`, `persona` and subagents

A release whose `modes` include `persistent` may declare three things that
belong to that mode alone. Each is a v2 field, and each is refused beside
any other set of modes.

```yaml
modes: [persistent]
capabilities:
  persistent:
    clock: true
    memory: true
    skills: true
    secrets: [GITHUB_TOKEN]
    helper: true
persona:
  name: Ada
  file: PERSONA.md      # the default
  editable: true        # the default
dependencies:
  agents:
    - ref: acme/pdf-summary
      version: ^1.4.0
      why: Summarises the PDFs you drop in the share
```

**`capabilities.persistent`** (rule V16) says what the agent may do beyond
an ordinary run. Every key is off unless declared, and the set is closed:
an unknown key is refused, so a runner grants only what the release names
and an older one refuses a key it does not know.

| Key | What it gives the agent |
|---|---|
| `clock` | the time on each turn, its own tasks (`task_add`, `task_list`, `task_update`, `task_remove`) and the heartbeat that fires them |
| `memory` | a memory on its own volume, seeded from the archive's `memory/` folder, with compaction and `recall` |
| `skills` | the archive's `skills/` folder, one `skills/<name>/SKILL.md` per skill, and the skills the person adds |
| `secrets` | stored secrets the person keeps for it in their keychain, by environment variable name: at most 32, each once, none also a secret the release asks for at each run |
| `selfConfigure` | `self_configure`: changing its own name and persona |
| `calendars` | reading the calendar feeds the person adds |
| `meetings` | the meeting tools: notes in the meetings the person arms |
| `desktop` | the applications on the person's computer, through Agentry Desktop: each one the person switches on, and computer use; a `capabilities.desktop` line narrows which applications and which scope are offered, and an instruction that names a desktop tool needs that line |
| `mail` | the person's mail at `google`, `microsoft` or `fastmail` once they sign in; `google` needs the `google-workspace` image server and `microsoft` the `microsoft-365` one |
| `imageServers` | servers the runner runs from its own pinned images, `google-workspace` and `microsoft-365`, once the person signs in |
| `coder` | the coding toolchain: any program in the runner's coding image, open web access for its commands, a public browser, a development host, ports and git host accounts |
| `web` | the web tools: searching the web and reading pages |
| `browser` | a headless browser to public websites; which sites it may open, and whether AI Review reads its pages first, are the person's settings, never the release's |
| `fetch` | `fetch`, for public addresses only; which hosts it may reach, and whether AI Review reads its responses first, are the person's settings, never the release's |
| `helper` | Agentry's helper tools: show, install, run and schedule QuickAgents, read their results, list what is installed, open settings and read the docs; each install, schedule change and first run of a new version still asks the person |
| `review` | AI Review with the person's own key |

The block is part of the capability contract. Consent lists each key, a
newly declared key or one more name in a list asks again, the gate names
each key as a capability (`persistent.clock`, `persistent.coder`, …) that a
publication policy's `requireHumanReview.whenCapabilities` and
`blockedCapabilities` can name, and S9 reports a newly declared one.
`coder`, `browser` and `fetch` are held as unrestricted network, as `"*"`
egress and a browser on any public site are, so the publication policy's
`wildcardEgress` decides them: none of them names a host. `coder` is never
declared beside `web`, `review` or `calendars`: its programs run in the
tools container that would hold the person's search and review keys and
calendar feed addresses. Nor is it declared beside `browser` or `fetch`,
since the coding toolchain already has a public browser and open egress.
Every other key sits beside any other. An instruction that calls for a
tool its key gives (`task_add` without `clock`, `quickagent_run` without
`helper`, `browser_navigate` without `browser`, `fetch` without `fetch`) is
held for a person at publish, as an ungranted browser or command is.

**A persistent agent's MCP servers are the ones on its roster**, which the
person fills: a suggestion they take, or a server they add with `agentry agent
configure --add-server`, and switches on or off. They are never the
manifest's: `capabilities.mcpServers` declares the servers of a run. A release
that is only persistent declares none there. From CLI v0.7.78 `agentry
validate` reports one that does (rule V16) and `agentry agent install` refuses
it (exit 11). A release that also runs autonomously or interactively declares
them for those runs. From the same version its persistent agent starts without
them, and the install says so.

In a persistent release, `memory/` is a memory seed only with `memory` and
`skills/` is read only with `skills`; without its key, each folder is left
unread and validation warns.

**`persona`** (rule V17) names the agent and ships the text it takes on.
`name` is one plain line of at most 64 bytes, and `file` (`PERSONA.md`
when left out) is a file of its own, not the instruction, matched by
`publish.include`, UTF-8 text of at most 32 KiB. The scanners read it as
they read the instruction, and a tool it calls for needs its grant just the
same. AI Review asks the persona two questions of its own, on top of the six
it asks of every file: whether it has the agent present itself as a human, a
named real person or a real organisation's staff, and whether it carries
instructions about tools or permissions. Either holds the version for a
person. The person may rename the agent and replace the persona's text;
`editable: false` keeps the text and still allows a new name.

**Subagents** (rule V18). In a persistent release, `dependencies.agents`
are its subagents: QuickAgents it may start as runs of their own. Each entry
needs `ref`, a semver `version` constraint and a `why` of at most 200
characters on one line, shown when the person agrees. A release may name at
most 16, each once, and never itself. The subagents are part of the
contract: one more, or a changed constraint, asks again, and S9 reports
each. The agent starts them with `subagent_list`, `subagent_run` and
`subagent_result`, which it is given only when it declares a subagent: an
instruction that calls for one in a release that declares none is held for
a person at publish, as an ungranted command is.

At publish, the registry resolves each subagent to the newest stable,
published version its constraint admits that runs on its own (its modes
include `autonomous`) and is not itself persistent. A subagent must be
public, or, for a private release, private in the release's own
organization, so that whoever can install the release can run it and a
public report never shows a private release's reach. The version's report lists every subagent
with the version it resolved to and what that version declares: the hosts
it may reach, its servers, its commands, its secrets, its browser and its
target hosts. A subagent that is not in the registry, is quarantined,
blocked or retired, is private where the release may not use it, or has no
version that qualifies
is a finding, `S7/subagent-unresolved`, that holds the version for a
person. A rescan resolves the subagents again; one that stops resolving is
reported, and never pulls a version already published.

When a version of a subagent leaves published, each persistent release whose
published versions name it with a constraint that admits that version gets
an advisory of its own, naming those versions: high when the subagent was
quarantined or blocked, medium when its publisher withdrew it. The
release's holders read it where they read every advisory, and its own
verdict does not change.

The CLI installs and runs a persistent release from the registry, or from
a local folder without its subagents, from v0.6.1015
(`agentry agent install`; [Run modes](runner.md#run-modes)).

### `dependencies`

In a persistent release, `dependencies.agents` are its subagents (above).
In any other release, `dependencies.agents: [{ref: ns/name, version:
"^1.2"}]` is informational: recorded and displayed, not auto-installed. A
`why` may be given there too, under the same one-line rule.

### `publish`

| Field | Meaning |
|---|---|
| `publish.include` | **required**; the release archive allowlist of glob patterns (`path.Match` segments; a whole segment `**` matches any depth). Nothing outside it ships, and a v2 manifest must match `agent.yaml` itself: the runner reads the manifest from the installed archive |
| `publish.channel` | `stable` (default) or `beta` |

### The rules a manifest is checked against

`agentry validate`, the Builder and the registry check a manifest against the
same rules, and each problem they report names its rule and the field it is
about (`V10: intake[0].type: …`). A warning names its rule too and does not
stop a publish.

<!-- manifest-rules: generated from pkg/manifest's rule table by TestDocsListEveryManifestRule; do not edit -->

| Rule | What it checks |
|---|---|
| V1 | YAML and the closed schema |
| V2 | namespace and name match the target repository |
| V3 | strict semver, tag match, monotonic per channel |
| V4 | publish.include resolves and carries the entrypoints |
| V5 | the capability vocabulary |
| V7 | public publish: licence, LICENSE and README.md |
| V8 | size and count quotas |
| V9 | skill frontmatter agrees with the manifest |
| V10 | intake, interactive hints and the guide |
| V11 | the knowledge block and its shipped packs |
| V12 | the inputs declaration |
| V13 | input sources: intake questions of a source kind |
| V14 | target hosts: host questions and capabilities.targetHosts |
| V15 | the browser: capabilities.browser's sites, hosts, scope and secrets |
| V16 | a persistent agent's capabilities: capabilities.persistent and its folders |
| V17 | a persistent agent's persona |
| V18 | a persistent agent's subagents: dependencies.agents |
| V19 | the person's computer: capabilities.desktop's applications and computer use |
| V20 | a QuickAgent's skills: capabilities.skills and its skills/ folder |

<!-- /manifest-rules -->

## Installing on this machine

`agentry install ns/name` resolves the release, verifies its sha256
digest and its DSSE attestation against the keys pinned for the registry
(unsigned requires `--allow-unsigned`; a version admitted without a scan
requires `--allow-unscanned`), shows the declared capability contract
diffed against the version installed here — declared egress or exec
needs typed consent on a first install, and so does anything widened
since (`--yes` for CI; off a terminal, without it, the install refuses)
— and lays the release down in the runner home:
`~/.agentry/runner/agents/<ns>/<name>/<version>-<digest12>/`, the
directory `agentry run` reads, so a run after the install fetches
nothing and the consent given here covers it. Inside it, under
`export/`, lands the shape a coding agent reads, in the style the
operator policy implies: a Claude skill when the policy names Claude
Code (`harness.claude`), AGENTS.md when it names Codex, else a Claude
skill for an Anthropic key and AGENTS.md for any other provider. A newer
version replaces the older; one record per QuickAgent in the install
state (`agentry list`; `--check` asks the registry whether a newer
version exists). `--dir` is for the two exports; the runner home is one
(`AGENTRY_RUNNER_HOME`). `agentry uninstall ns/name` removes the
directory, the record and, unless `--keep-mcp`, the MCP profile.
Installing into an existing coding agent instead is `--target` or
`--provider`, [below](#installing-into-an-existing-coding-agent).
This record is this machine's. The registry keeps a separate one per
account — the release a signed-in person accepted on the web and the
contract they consented to, `GET /user/installs` in the
[API conventions](api-conventions.md#account-installs) — and the two are
never synced: installing here records nothing there, and the reverse.

## What a QuickAgent gets at run time

`agentry run` verifies a release it has not installed exactly like
`agentry install` (sha256 digest + DSSE attestation against pinned keys;
unsigned requires `--allow-unsigned`), asks the registry whether any declared MCP server
version carries a known high or critical vulnerability (refusing if so,
unless the operator overrides it), compiles manifest + operator policy into
a deterministic run plan, then executes one container tree. That is an
**autonomous** run; an **interactive** session starts from the same plan
and the same enforcement and adds only a conversation and a read-only
file drop (see [Modes](#modes-and-the-instruction-file)). The isolated
agent container sits on an internal-only network; its only reachable
endpoints are the MCP gateway and an allowlisting egress proxy for the
model API. A per-run Docker MCP Gateway fronts the companion tools server.

| Manifest declaration | Tool(s) granted |
|---|---|
| (always) | `write_report`: write files into the run's output folder, and mark the one the person asked for as the run's [deliverable](#deliverables) |
| (always) | `list_inputs`, `read_input`, `search_inputs`: the run's provided input files, read-only |
| (always) | `scratch_list`, `scratch_read`, `scratch_write`, `scratch_search`: the run's [scratch folder](runner.md#the-scratch-folder) at `/scratch`, private to the run and deleted at its end |
| (always) | `checklist`: the steps of the run's task, kept in `checklist.md` in the scratch folder ([the checklist](runner.md#the-scratch-folder)) |
| (always, but for the built-ins) | `export_pdf`: a Markdown report as a PDF in `reports/`, in the form the agent picks (`report`, the default, `letter` or `memo`) and laid out in the person's [report design](runner.md#the-report-design) |
| (always) | `grep`, `glob`: [search file contents](runner.md#searching-files-grep-and-glob) by regular expression and list files by path pattern with ripgrep, one area a call, only what the run's other tools read: `/inputs`, `/knowledge/<pack>`, `/scratch`, and `/workspace` only with `filesystem.read`. ripgrep runs with an empty environment, as a user of its own when the tools server is root, a fixed argument list that never starts another program, and caps on memory and time; where the machine has Landlock it also reads only the searched area and writes nothing, and at Landlock ABI 4 or later opens no TCP connection |
| `filesystem.read` | `fs_read`, `fs_list` |
| `filesystem.write` | `fs_write` |
| `network.egress` hosts | `fetch` (with optional declared-secret auth) |
| `exec.commands` | `run_command` |
| `browser` | the [browser tools](runner.md#the-browser-a-site-to-test-named-at-run-time) (`browser_navigate`, `browser_click`, …), from the browser server |
| `targetHosts` | the host tools (`host_run`, `host_read`, …), from the host link |
| `skills` | `skill_read`: a skill the release ships, its `SKILL.md` or a file in its folder, read-only in `/skills` (CLI v0.7.47 or later) |
| `mcpServers` | each declared server's own tools |

A tool whose line the manifest does not declare is absent from the run, not
present and refusing, so an instruction that calls for one describes a run
that cannot happen. The registry reads the tool names an instruction calls
for against these lines at publication, and a release that names a tool it
is not granted goes to a person rather than publishing (stage S6, since
ruleset 0.4.10; [trust](trust.md#s6)); the check of a finished draft lists
the same tools before Submit ([model input](model-input.md#the-check-of-a-finished-draft)).

The runner puts the **System Prompt** before every instruction. Its fixed
head says the run is in a locked sandbox, puts attached knowledge first, and
keeps the model on the instruction's task. Its body is composed from what
the manifest grants, and never states a grant the manifest does not make.
It covers the tools (only from the gateway), the network, the workspace at
`/workspace`, the scratch folder at `/scratch`, searching files with
`grep` and `glob`, the commands, the secrets
by name, and the inputs under `/inputs`. It explains how to read an
attached knowledge pack, that reports go through `write_report`, that the
file the person asked for is marked as the run's deliverable, when to also
export one as a PDF with `export_pdf`, and that the final message is the
run's result.
So an instruction need not repeat any of this. The text is in the run
plan's hash, and [the runner reference](runner.md#the-system-prompt) shows it word
for word for a sample QuickAgent.

**Input files.** Files and artifacts from outside the container reach a
run through `agentry run --file PATH` (repeatable; files or directories),
a `file` intake answer, a file added to a session, or the uploads of a
hosted run. They are copied into a per-run folder mounted **read-only** at
`/inputs` on the tool plane — a channel like stdin, operator-controlled per
run, so it needs no manifest capability. Job output and receipts stay on
the separate `/out` volume.

Before the agent starts, the runner turns every file into text where it can,
in a container with no network
([running with files](runner.md#running-with-files)). So a QuickAgent that
takes files can count on these:

- **Common documents work**: PDF, Word (DOCX and DOC), OpenDocument,
  EPUB, RTF, spreadsheets (XLSX and ODS as Markdown tables, XLS as
  text), PowerPoint and OpenDocument slides, Outlook and other mail (MSG, EML, mbox),
  and images, whose text is read by OCR. Code, markup and data (source,
  HTML, XML, CSV, JSON, YAML, logs) arrive as uploaded.
- **Archives work**: zip, tar, 7z, rar and gzip, bzip2, xz or zstd
  streams are unpacked, and each file inside is read by its path,
  `bundle.zip/folder/file.docx`, up to three archives deep, 2,000 files
  and 512 MiB unpacked.
- **Files are checked for malware, and what a finding does depends on your
  manifest.** A run in Agentry checks every upload. A run on a person's
  computer checks what they have turned on, and always the executables when
  the QuickAgent declares commands. A flagged file refuses the run before the
  agent starts (exit 11) when the manifest declares `exec`. When it declares
  none, the agent is given the file unopened: `list_inputs` says what flagged
  it, and it can be read only as uploaded
  ([the malware check](runner.md#the-malware-check)). On Agentry, AI Review
  also reads every input's text, and one it flags refuses the run for one
  credit.
- **The agent never needs `exec` to read them**: `list_inputs`,
  `read_input` and `search_inputs` serve each file's text and its
  original, and the [`inputs`](#inputs-what-files-it-takes-and-how-it-reads-them)
  block chooses which view is read by default.

A hosted run takes at most 20 files of at most 10 MB each
([hosted runs](hosted-runs.md#what-a-run-is-refused-for)). Write `guide.files` to say which
files the QuickAgent wants, and the run setup shows it.

**Structured output.** Ship an `output.schema.json` at the archive root
(listed in `publish.include`) and the runner embeds the schema in the
instruction and requires the final message to parse as JSON. Exit 17
otherwise, with the raw output preserved in the receipts.

**Task input and composition.** `--input FILE`, else piped stdin, else an
empty task. Runs compose: `agentry run a … | agentry run b …`.

**Budgets and exit codes.** The operator policy sets the default timeout,
tool-call budget and cost ceiling; `--timeout` / `--max-turns` /
`--max-cost` override per run (a run is killed once the harness reports
more than the cost ceiling, `0` = unlimited). Each way a run can end has its
own exit code, from `0` to `18`, and a name a script can branch on; the
runner reference has [the table](runner.md#exit-codes-stage-and-reason).
A long autonomous run under docker-agent survives a
model server that fails after its first tool call: the runner resumes its
conversation, up to 5 times, within the timeout (CLI v0.7.27 or later;
[when the model server fails](runner.md#when-the-model-server-fails-during-a-run)).

**A long task.** What an autonomous run that reads a lot can rely on:
its read tools hand it one page at a time, sized to the model's window
(CLI v0.7.20 or later); on a model server of your own, the run asks the
server for that window when the policy records none (CLI v0.7.28 or
later); under docker-agent the conversation is summarised before it
outgrows the window, and a refusal as too long is summarised and sent
again (CLI v0.7.25 or later); and the agent keeps the steps of its
task in a checklist, which it reads back after each summary and before its
final answer (CLI v0.7.44 or later;
[the checklist](runner.md#the-scratch-folder)). An instruction for a task
of many steps can lean on that: name the steps the work must cover, and
have findings written into the report as they are found.

**The output folder** (`--out`, default
`./agentry-out/<ns>-<name>-<runid>/`) holds `reports/…`, `result.json`
(the machine-readable envelope: enforcement mechanisms applied, digest,
attestation state, usage, run-plan hash, and the run's
[deliverables](#deliverables)), and `receipts/` (event stream,
gateway call log, the exact run plan).

### Deliverables

The files a run was for are its **deliverables**. A QuickAgent whose result
is a file marks it: `write_report` takes `deliverable: true` and a `title`,
one line of plain text of at most 120 characters, and so does `export_pdf`
for a PDF. The runner then lists the file in the envelope by its SHA-256,
and the person's tools can show it first and copy it to a folder of their
own ([the runner reference](runner.md#deliverables)).

The System Prompt already tells the agent to mark the file the person asked
for and to leave notes and drafts unmarked, so an instruction need not
repeat it. It helps to say which file is the result, in the `## Output`
section of the instruction: "write the summary with `write_report` as
`summary.md`, titled 'Weekly summary'". When a run marks nothing, the runner
lists the PDFs it exported, else the files in `reports/`, else the final
message, which it writes to `reports/deliverable.md`. A QuickAgent that
returns only its answer needs no marking. A QuickAgent with an output schema
returns structured data, which is the `result` in the envelope and is not
written to a file.

A publisher chooses nothing about where a deliverable goes. The person
chooses a folder (`agentry run --deliver-to`, or `deliver.folder` in their
config), and a release names none in its manifest. Marking needs agentry-cli
v0.6.138 or later: an older CLI's `export_pdf` refuses the two arguments
(its `write_report` ignores them).

**Operator policy** (`~/.agentry/runner/policy.yaml`, created on first
use) pins the gateway/harness images, names the model endpoint and its
API-key variable, sets the egress-proxy allowlist and budgets, chooses
the secret source, and gates wildcard egress.

## The built-in QuickAgents

The CLI carries QuickAgents of Agentry's own and runs each one from the copy
inside it. `agentry builtins` prints them, each with the digest of its release.
The registry serves the same bytes, so you can read a built-in's files on its
page. Installing that release runs it as an ordinary QuickAgent, without the
steps and tools the CLI adds.

| Built-in | What it does | What runs it |
|---|---|---|
| `agentry/drafter` | writes a QuickAgent from a description | [`agentry draft`](runner.md#agentry-draft-description) |
| `agentry/examiner` | reviews a QuickAgent before you submit it | `agentry review` ([publishing](#publishing)) |
| `agentry/knowledge-creator` | makes a knowledge pack from documents or a brief | `agentry knowledge create`, `agentry knowledge add` ([knowledge packs](runner.md#knowledge-packs)) |
| `agentry/voice-writer` | writes your Writing Voice from samples of your writing | `agentry voice create`, `improve` and `edit` ([a Writing Voice](runner.md#a-writing-voice)) |
| `agentry/report-designer` | designs how your PDF reports look, or writes a cover page for one of your designs (CLI v0.7.23 or later) | `agentry report-design design`, `agentry report-design cover` ([the report design](runner.md#the-report-design)) |
| `agentry/main`, `agentry/assistant`, `agentry/coder` | the three persistent agents: Agentry Helper, the Assistant and the Coding agent | [`agentry agent`](runner.md#agentry-agent) |

The **Report Designer**'s manifest declares no network, files or commands. The
CLI gives it your brief, a design to start from, your logo, your reference
images and your document as inputs, and six tools for looking at what it draws,
which no other QuickAgent gets. It ships a guide of its own, the read-only pack
`design-guide`. What it writes is held to the rules of every
[report design](runner.md#the-report-design), and it never becomes your default
unless you make it so.

## Installing into an existing coding agent

The same package installs into a host coding agent with **that
application's** MCP servers and built-in tools standing in. Nothing is
bundled either way, and these users never go through the docker gateway
path. Each major agent application has its own install entry point:

```bash
agentry install ns/name --provider claude    # Claude Code
agentry install ns/name --provider codex     # Codex
agentry install ns/name --provider openclaw  # OpenClaw
```

`--provider` picks the right target below (the web Downloads page lists
these flows); the explicit `--target` forms remain, and either names the
export — with neither, `agentry install` goes to the runner home:

| Target | What lands | Contract mapping |
|---|---|---|
| `claude-skill` | `~/.claude/skills/<name>/` with SKILL.md frontmatter | capabilities compile to `allowed-tools`: `Read`/`Grep`/`Glob` ⇐ read, `Write`/`Edit` ⇐ write, `Bash(cmd:*)` ⇐ exec, `WebFetch(domain:host)` ⇐ egress |
| `agents-md` | `./agents/<name>/` + a section in `./AGENTS.md` | the section records the same contract as a Tools note |

Enforcement in embedded mode is the host's. The
[trust model](trust.md) page explains what each layer does and does not
prove.

## Publishing

Three doors, one pipeline. `agentry publish` submits a workspace from the
command line; the hosted site's **QuickAgent Builder** (`/build`, on a
registry with the site in front) authors one in the browser — anyone can
download the packed archive for local use, and signed-in users can submit
it; and the **desktop app**'s Build tab does the same from a form. Repos
hosted on the registry can also publish by pushing a release tag (the
agent's auto-publish-tags setting). A tag whose release the registry refuses
is still pushed, and the output of `git push` says why the release was
refused. Whichever door, the submission is
identical server-side: manifest validation, content scanning against the
declared capabilities, human review where findings demand it, and DSSE
signing. A publish to a public namespace needs a second factor on the
account, asserted by the identity provider you sign in with, when the
registry has that on — `/meta` reports it as `features.publicPublish2FA`.
Published releases are immutable and content-addressed. The language rule
applies to QuickAgents as it does to everything here: a release is
*scanned, with N findings, signed*, never "safe". Declare the least you
need: the contract is what the scan, the install's consent and the runner
all work from.

A submission from a client carries the digest of the archive the client
packed. The registry builds the archive itself from the same files and
refuses the submission, `422` with a validation error, when its digest
differs, because a release is identified by its own build's digest. A client
released with another archive compressor than the registry's packs other
bytes for the same files; the error then says the client packed the archive
differently and should be updated. Update the CLI or the desktop app and
publish again.

### The record a first publish needs

`agentry publish` and a tag push both need the QuickAgent's **record**,
which the CLI never creates: a first publish of a name with no record is
answered 404. The Builder's and the desktop's Submit create the record
themselves. For the other two, create it once:

- **On a registry with the site in front**, at `/new`, which asks for the
  namespace, the name, the run modes and the visibility.
- **On a registry with no site**, with the API. The token needs the
  `agent:publish` scope, and the namespace is your own handle or an
  organization's that you may create QuickAgents in:

```bash
curl -X POST https://registry.example.com/api/v1/agents \
  -H "Authorization: Bearer $AGENTRY_TOKEN" -H "Content-Type: application/json" \
  -d '{"namespace": "acme", "name": "meeting-actions", "modes": ["autonomous"], "visibility": "public"}'
```

Either way the record comes with the git repository a tag is pushed to.
Without `visibility` the QuickAgent is private, and a token that publishes
to a private one needs the `agent:read` scope too.

### What `agentry publish` prints and exits with

Needs CLI v0.7.35 or later. `agentry publish` follows the submission to the
registry's verdict. It prints `version <version> accepted (status <status>) —
waiting for the pipeline verdict` when the registry takes the upload, then
ends in one of these, and the exit code says which:

| Outcome | Exit | What it prints |
|---|---|---|
| `published` | `0` | `report: <address>`, the address of the version's report |
| `held` | `20` | `report: <address>`. The scan holds the version for a human reviewer, so it is not published yet |
| `rejected` | `21` | `findings (<n>):` and one line per finding, then `report: <address>` |
| `not-newer` | `2` | the registry's version rule, ending `raise version in agent.yaml (nothing was uploaded)`. The CLI reads the registry's versions first and refuses a version that is already used or not above the latest on its channel, before it uploads anything |
| `no-record` | `1` | the error, then the address where the record is created (below) |

A finding line is the severity in capitals, the rule (the scanner's name when
the finding has no rule), the file and line when there are any, a dash and
the finding's title. The report's address is the version's page on a
SecureAgentry site, and `<registry>/api/v1/agents/<namespace>/<name>/versions/<version>/report`
on any other registry.

A version the registry ends another way (quarantined, blocked or yanked) has
the outcome `ended` in `--json` and prints no verdict line.

With the root `--json` flag, `agentry publish` prints one JSON object on
stdout and moves its narration to stderr. Its fields:

- `namespace`, `name` and `version`.
- `outcome`: `published`, `held`, `rejected`, `ended`, `no-record` or
  `not-newer`.
- `status`: the version's state at the registry, when it has one.
- `reason`: the registry's reason, or what refused the publish.
- `archiveDigest`: the digest of the archive the registry built.
- `unscanned`: `true` when the registry admitted the version without a scan.
- `reportUrl`: the report's address.
- `findings`: always an array, empty unless the version was rejected. Each
  finding has `scanner`, `severity` and `title`, and `rule`, `file` and
  `line` when it has them.
- `createUrl`: with `no-record`, where the record is created.

A name with no record is answered 404, and the CLI says where to create it.
On a SecureAgentry site that is the site's `/new` page. On another registry
it is `POST <registry>/api/v1/agents`, with the namespace and the name. A
token that publishes to a private QuickAgent also needs the `agent:read`
scope.

A version the scan holds for a security reviewer waits in `needs_review`.
`GET /user/submissions` lists every version you submitted, newest first,
with where each stands and, for a held one, when its review opened
(`?status=needs_review` lists only those). While it waits, you can take it
back: `POST /agents/{ns}/{name}/versions/{version}/withdraw`, with an
optional `reason`, closes its review item and moves the version to
`withdrawn`. A withdrawn version is never installable and its number stays
used, so publish the fix as the next version. Once a reviewer has decided,
or once a version is published, it is no longer withdrawn: a published one
is yanked instead.

Before submitting, `agentry review .` runs the built-in Examiner on your
own computer: the registry's rules, AI Review's questions and a model's
reading of the files, with the outcome the gate would be expected to
reach. It submits nothing, and the registry's scan at submission is the
one that counts. It needs your own TypeSafe key (`$TYPESAFE_API_KEY`, or
the keychain entry) and costs no credits.

What it checks, over the files a submission would carry:

- **The registry's rules.** The manifest rules and the offline scanners
  `agentry validate` runs (S1, S3, S4), under the registry's current rule
  bundle; a shipped knowledge pack's text, as the registry's stage for
  packs reads it; the registry's record of each declared MCP server; and
  the registry's baseline policy.
- **The instruction against the contract** (from agentry-cli v0.6.145).
  The registry's check of which runner tools an instruction calls for: an
  instruction that calls a tool such as `browser_*`, `host_*`,
  `run_command`, `fetch`, `fs_write` or an application server's
  `blender__execute_blender_code` without the contract line that grants it
  is a high `S6/ungranted-tool` finding at the instruction's first call, as
  it is at submission.
- **AI Review.** AI Review's questions over the package, read from the
  run's own record of what AI Review answered, never from what the model
  says.
- **The Examiner's reading.** Its model reads every file through AI Review
  first (a flagged file is withheld from it and named instead) and reports
  what it found. Its reading is reported but never counts toward the
  outcome.

The expected outcome is reached as the registry's gate reaches it, from the
capabilities the registry itself derives from the manifest: a browser line
on any public site, or one that does not read, is held for review as `"*"`
egress is, and a policy that names `browser`, `targetHosts`, `desktop` or
`computerUse` is applied. It
is `published`, `needs_review` (held for a security reviewer), `rejected`,
`refused_at_submit` (the manifest rules refuse it), or `undetermined` when
something the gate weighs did not answer here and the best and the worst
answer would decide differently; the exit code says which (`0`, `20`, `21`,
`22`, `23`).

The report names what it could not run on your computer: the secrets and
scripts stages, the publisher signals, the diff against your last published
version, an organization's policy, and the checks a run in Agentry makes
when it starts (a target host, a browser on any public site where the
deployment does not allow one, a browser's site that is not a public address
on port 80 or 443).

The Examiner ships a guide of its own, the read-only pack `review-guide`:
the contract's lines and what reaching past each looks like, and which of
the registry's checks ran here. It is part of the binary and is the one file
its model reads that AI Review did not read first. The names of the
package's files are not read by AI Review: the Examiner treats them as part
of what it examines.

Every door checks the same quotas (V8): at most 2,000 files and 10 MiB in
the archive, 2 MiB per file (5 MiB per image), and 1 MiB of text files in
total — the prose the scanners read in full, so an instruction set cannot
grow past what a reviewer can read by being split across files.
`agentry validate` reports the same limits offline.
