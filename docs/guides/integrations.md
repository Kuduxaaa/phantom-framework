# Slack and Linear

Ask Phantom about your findings from where the team already talks:

- **Slack**: `@Phantom which projects use the affected dependency?` in a
  channel is answered in a thread that everybody there reads.
  `/phantom ask <question>` is answered to you alone.
- **Linear**: `@Phantom why should this be our next fix?` in a comment is
  answered below it. Phantom also creates Linear issues from findings.

Phantom can only look things up there. It cannot scan, send requests or
change anything, whoever asks and whatever the message says.

## Before you connect

- You need a [model provider](../agents/model-providers.md) with a model: it
  writes the answers. Questions and what Phantom looks up for them go to it.
- Everybody in the channels and teams you choose can ask about **every**
  finding, target and scan of the workspace. Choose places where all members may
  know them.
- Phantom answers while it is running. It opens no port and needs no public
  address.

## Connect Slack

Everything is set up in **Settings**; nothing needs a file, an environment
variable or a restart. Phantom shows a ready app manifest to copy (`GET
/integrations/slack/setup`): it holds the permissions, the event, the `/phantom`
command and Socket Mode.

1. On [api.slack.com/apps](https://api.slack.com/apps) choose **Create New App ›
   From a manifest** and paste it.
2. **Install App**, and copy the **Bot User OAuth Token** (`xoxb-…`).
3. **Basic Information › App-Level Tokens**: create a token with the scope
   `connections:write` and copy it (`xapp-…`).
4. Give both to Phantom, choose the model, and confirm what is shared.
5. In Slack, invite the app to the channel: `/invite @Phantom`. Then choose the
   channel in Phantom.

## Connect Linear

1. In Linear, create a personal API key (`lin_api_…`) under **Settings ›
   Security & access**. It has to read, create issues and create comments.
2. Give it to Phantom, choose the model, confirm what is shared, and choose the
   teams.

With a personal key Phantom's comments and issues carry the name of the key's
owner; its answers then begin with **Phantom:**. To have them come from an app,
create a Linear OAuth application, authorize it with `actor=app` and give Phantom
its access token.

New comments are looked up every 20 seconds, so an answer takes a little longer
than in Slack.

## From a finding to a Linear issue

Phantom drafts the title, description and priority; you review and edit them, and
only then the issue is created. It is linked to the finding, so a question in its
comments is answered from that finding. Credentials are masked in the draft and
again as it is sent. Issues go to the default team unless you pick another one.

While Linear is connected, Phantom looks every five minutes whether the issues
made last (100 of them) are done or cancelled there and shows it on their
findings. The finding itself never changes. An issue that moved to a team you did
not allow keeps the state it had.

A section such as "how to reproduce" is part of the draft:
remove what the team should not see.

## What leaves Phantom

| | |
| --- | --- |
| Sent | The answer, and for each finding it names: title, severity, place without query, scan and finding number |
| Never offered to the model there | Proofs of concept, evidence, captured requests and responses, scan settings, session accounts |
| Removed from answers | Credentials, images, link targets, mentions of a whole channel |

Masking finds credentials by their form and their name. It does not recognise a
password written as an ordinary word, a key without a colon or an equals sign
before it, or a token in the path of an address. Do not write credentials into
the title or description of a finding.

Links to findings appear when you set the address people can open this Phantom
at. Leave it empty when nobody else can.

## When Phantom does not answer

Every question is listed with its answer, or with the reason there is none:

| Reason | Meaning |
| --- | --- |
| `place_not_allowed` | The channel is not chosen. The question itself is not stored |
| `other_organisation` | The asker is from another Slack organisation |
| `emergency_stop` | The emergency stop is on |
| `hourly_limit` | 30 questions were answered within the hour |
| `busy` | 20 questions are waiting already |

Otherwise the reason is what went wrong, for example with the model. The channel
only reads that Phantom could not answer. The audit trail has each question
(`integration_question`) and each lookup made for it.

Disconnecting forgets the tokens and stops listening at once. Also remove the app
in Slack, or the key in Linear, when you no longer need them.

## API

`/api/v1/integrations`, for the user only: agents are refused. The routes are in
the [design](../design/integrations.md) and in the API's own documentation at
`/docs`.
