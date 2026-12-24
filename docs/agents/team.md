# Agent team

Several agents work on one goal and check each other. Each has a name, a
role, a system prompt, an icon and skills, and you decide all of it.

## The agents

Open **Settings → AI & Agents → Agents**. Phantom starts with four, one for each role:

| Role | What it does | Can it send requests |
|---|---|---|
| **Coordinator** | Splits the goal into tasks and may hand out more after a first look | No |
| **Researcher** | Works on a task and makes claims, each with evidence | If you allow it |
| **Verifier** | Repeats a claim from its evidence and steps alone, and confirms or refutes it | If you allow it |
| **Reporter** | Writes the report from what was verified | No |

You can change, switch off, delete and add agents (up to 30), and give an
agent its own model. **Reset the four starters** brings the originals
back.

A role is a ceiling. What an agent may really do is the least of three
things: what you granted the model, what its role allows, and the access
you chose for it. No agent can widen its own rights or another's.

## Work on a goal

Open **Team**, write the goal and start. A run has four parts:

1. **Plan**: the coordinator hands out tasks.
2. **Research**: researchers work, two at a time, and message each other.
3. **Verify**: each claim goes to a verifier that sees the claim, its
   evidence and its steps, and not the researcher's reasoning.
4. **Report**: the reporter writes it up.

You watch the conversation live, write to the team while it works, and
can stop it at any time. A claim becomes a finding when you record it.

There is no token limit unless you set one. Up to two runs work at once.
Calls that send or change something wait for your approval, unless you
let that run go on by itself. [Scope](../guides/vaults.md), engagement
rules and the emergency stop apply to every agent.

## Call an agent in a conversation

Write `@` in a conversation and pick an agent. The agent you are talking
to sees the others as well and can call one when it helps. The called
agent works in a conversation of its own, shown inside the step that
called it, and gives its answer back. It never gets more rights than the
one that called it, and cannot call others.

## REST

| Route | Does |
|---|---|
| `GET`, `POST /api/v1/team/agents` | List or add agents |
| `PATCH`, `DELETE /api/v1/team/agents/{id}` | Change or delete one |
| `POST /api/v1/team/agents/restore` | Bring the four starters back |
| `GET`, `POST /api/v1/vaults/{id}/team/runs` | List runs, or start one: `{goal, provider_id, agents?, token_limit?, unattended?, confirm_sharing}` |
| `GET`, `DELETE /api/v1/vaults/{id}/team/runs/{run}` | Read or delete a run |
| `POST …/runs/{run}/messages` | Write to the team |
| `POST …/runs/{run}/stop` | Stop it |
| `POST …/runs/{run}/claims/{claim}/finding` | Record a claim as a finding |

All of these are the user's: agent tokens are refused.
