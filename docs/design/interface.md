# Interface

How Phantom looks and why, for anyone who changes a screen. The values
live in `frontend/src/styles`; this page holds the reasons.

## What it should feel like

A tool someone keeps open all day. The work is the loudest thing on the
screen: the finding, the request, the host. The interface around it is
quiet, dense enough to compare things, and always in the same place.

## Rules

**Vermillion means one thing.** It belongs to the torii mark and to what
waits for the user: an approval, a held request, an unread notice, a
required field. Buttons, selections, progress and hovers are neutral. If
two things on a screen are vermillion, both need the user now.

**What goes over the wire is mono.** Hosts, addresses, paths, headers,
payloads and code use Geist Mono wherever they show, titles included
(`.p-wire`). What Phantom says about them uses Geist. The reader can
tell evidence from commentary without reading either.

**Severity has five colours and a shape.** Text takes `--sev-*`, areas
of colour take `--sev-*-fill`. `PSeverityMark` says the same with bars,
for anyone who can't tell the colours apart. Severity colours are never
used for status; that is `--ok`, `--warn`, `--err` and `--note`.

**Amber marks evidence.** The part of a request or response that proves
something, a matched word and a hit all use the same highlight.

**Space before lines, lines before boxes.** Parts of a page are held
apart by space, then by a hairline. A box is for something that lifts
off the page (a menu, a dialog, a panel) or acts as one object (the
latest scan, a group of settings). There is never a box in a box.

**Pages start at one corner.** Every page takes `--page-top` and
`--page-x` and grows to the right, so a title stays where it was when
the page changes. Reading columns (agent, notes, a report, a file) are
the exception and stay centred.

## Scales

| What | Tokens |
|---|---|
| Text | `--t-xs` 11 to `--t-4xl` 28; `--t-base` 13 is the default, `--t-read` 15 is for long prose |
| Corners | `--r-1` 4 for chips, `--r-2` 6 for controls and rows, `--r-3` 8 for fields and blocks, `--r-4` 10 for panels |
| Controls | `--ctl` 34 and `--ctl-sm` 30; both grow for touch |
| Page | `--page-list` 1320 for lists and tables, `--page-text` 860 for forms and prose |
| Motion | `--dur-fast` for hover, `--dur` for state, `--dur-slow` for something entering |

## States

- **Hover** adds a fill. **Press** changes tone; nothing shrinks or moves.
- **Focus** is a ring in `--focus`, on the keyboard only.
- **Disabled** loses its fill and turns `--fg-disabled`, so it can't be
  taken for a dimmer active control.
- **Empty** says what is missing and offers the step that fills it. A
  tool page opens on its field (`.p-start`), not on a description of
  itself.
- **Failed** says what failed in its own words and offers a retry.

## Words

Name the thing and what happened: "Failed", "3 of 8 steps", "No issues".
No jokes about the target, no selling a feature to someone already using
it, no second title that repeats the first. A hint earns its line only
if the user would act differently after reading it.

## What is checked

`contrast.spec.ts` holds both themes to WCAG AA, and `interface.spec.ts`
fails on raw text sizes, raw corners, blurred glass, tokens that don't
exist and new uses of the accent. A new place that waits for the user is
added to the list in that test.
