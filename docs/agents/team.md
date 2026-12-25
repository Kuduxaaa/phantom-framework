# Your agents

Agents you can call for one piece of work: a second pair of eyes on a
result, or a question you want looked into on the side. Each has a name, a
role, a system prompt, an icon and skills, and you decide all of it.

## The agents

Open **Settings → AI & Agents → Agents**. Phantom starts with two:

| Role | What it does | Can it send requests |
|---|---|---|
| **Researcher** | Looks into one question and comes back with proof | If you allow it |
| **Verifier** | Takes a claim, repeats it and tries to break it | If you allow it |

You can change, switch off, delete and add agents (up to 30), and give an
agent its own model. **Reset the starters** brings the originals back.

A role is a ceiling. What an agent may really do is the least of three
things: what the conversation that calls it may do, what its role allows,
and the access you chose for it. No agent can widen its own rights or
another's.

## Call one in a conversation

Write `@` in a conversation and pick an agent. It gets your message and
the last few messages of the conversation. The agent you are talking to
sees the others as well and can call one when it helps; then the called
agent gets only the task it is given, which makes for a more independent
check.

The called agent works in a conversation of its own, shown inside the step
that called it, and gives its answer back. It cannot call others. Calls
that need your approval ask in the conversation you are in, and stopping
that conversation stops the agent too. [Scope](../guides/workspace.md),
engagement rules and the emergency stop apply as always.

## REST

| Route | Does |
|---|---|
| `GET`, `POST /api/v1/team/agents` | List or add agents |
| `PATCH`, `DELETE /api/v1/team/agents/{id}` | Change or delete one |
| `POST /api/v1/team/agents/restore` | Bring the starters back |

All of these are the user's: agent tokens are refused.
