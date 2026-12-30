# Slack and Linear

People ask Phantom from where they already work: `@Phantom` in a Slack
channel or `/phantom ask` for a private answer, and `@Phantom` in the comments
of a Linear issue. Phantom also creates Linear issues from findings.

## How messages get in

Phantom runs on the user's machine, on `127.0.0.1`. Nothing outside can call
it, and it opens no port for this.

| Service | Way in | What it costs |
| --- | --- | --- |
| Slack | Socket Mode: Phantom opens a WebSocket to Slack | The Slack app needs a second, app-level token. Nothing is heard while Phantom is not running |
| Linear | Polling: Phantom asks for new comments that mention it, every 20 seconds | An answer starts up to 20 seconds late. About 180 requests an hour of the 2,500 a personal key has |

Linear can only push to a public URL. A tunnel to the workstation would expose
it for the sake of 20 seconds, so there is no webhook receiver. If one is added
later it has to verify Linear's signature and timestamp. Today there is no
inbound request to verify: a Slack envelope arrives on the TLS connection
Phantom opened with its own token, and a Linear comment is the answer to
Phantom's own authenticated request.

Both are owned by the background supervisor, which starts them again when they
fail.

## Setting it up

Everything is entered in Settings, kept in the database and takes effect at once:
a change wakes the listener, which reads its connection again. There is one way
in per service and so no mode to choose. `GET /integrations/{kind}/setup` gives
the page what the user has to create at the other side, built from the constants
the listener uses.

## What answers

The model provider the user picked for the integration answers, as one turn of
the same runtime that answers in Phantom. It runs with a role of its own, in a
conversation that is archived afterwards, so the user can read how an answer
came about and an outsider's text never becomes part of a conversation the user
goes on with.

The text of a message is untrusted. What it can reach does not depend on what
it says:

- The role's grants are fixed: reading findings, targets and scans. They are cut
  from what the user granted the model, never added to it.
- The model is offered four functions: list findings, read one finding, list
  targets, list scans. Reading a finding here leaves out its proof of concept and
  its evidence, which hold requests and responses.
- It cannot call other agents, ask for approvals, send a request, start a scan
  or change anything.

## What leaves

- Nothing until the user connects a service, confirms the sharing, picks a model
  and names the channels or teams.
- A question from anywhere else gets no content and is recorded as refused,
  without its text.
  The same holds for people of another Slack organisation in a shared channel.
- Answers go through the redaction that exports use and a stricter one for
  credentials quoted inside a sentence. They lose their images and link targets,
  and cannot notify a whole channel. What the model reads is masked the same way,
  since it could be asked to spell a credential backwards. An image or a link could otherwise
  carry data to an address an attacker chose.
- Links to findings appear only when the user sets the address at which readers
  can open this Phantom.
- Calls use the egress guard, to `slack.com` and `api.linear.app` only.

Tokens are encrypted with the configuration key, never returned and never
logged. Each question is stored with its answer, and is in the audit trail with
every function the model called for it.

## Limits

- A Slack event or Linear comment is answered once: its id is stored before the
  work starts. One that is older than five minutes is dropped, so nothing is
  answered long after it was asked.
- Two questions are answered at a time, twenty wait, and thirty an hour are
  answered per service. The model costs money, and a channel has many people.
- An answer has three minutes. After that, or when the model fails, the asker
  reads that Phantom could not answer; the reason stays in Phantom.
- While the emergency stop is on nothing is answered, also not what was waiting.
- An answer is stored before it is sent. When the service does not say whether it
  took it, the question is marked as failed with its answer kept, and no apology
  follows it.
- The newest 1,000 answered or failed questions and 1,000 refused ones are kept
  for each service, apart, so that nobody can push the log out with questions
  that are refused.
- A failed connection is tried again after 2 seconds, then after twice as long
  each time up to 5 minutes, and at once when the user changes something.

## Linear issues

An issue is drafted, reviewed by the user and only then created, like every
other ticket ([Issue trackers](../guides/trackers.md)). It is stored as a ticket
of the finding, which is how a comment on it is matched to the finding. The
priority follows the severity: critical is urgent, high is high, medium is
medium, low and info are low.

The Linear tracker of the issue trackers stays as it is; it needs no
connection and answers nothing.

`closed` of a Linear ticket is kept current by the poller: every five minutes one
request reads the 100 issues made last, by number and allowed team. It covers
tickets the Linear tracker made too, when they are in the same Linear workspace.

With a personal API key Phantom writes as the owner of the key. To write as an
app, the user creates a Linear OAuth app and gives its token.

## Not done

- No messages Phantom starts by itself. Webhooks already send notifications to
  Slack.
- No answers in direct messages: there is no channel the user allowed.
