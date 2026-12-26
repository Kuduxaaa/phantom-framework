# Notifications

The bell at the foot of the sidebar carries a dot while something is
unread. Notifications tell you about changes Phantom found while you were looking elsewhere. Open
the bell to see the list. Click a notification to go to its scan,
finding or assets, in the right workspace, and to mark it read. The check
at the top marks all of them read.

## What raises one

- **New findings**: a scan finished and created findings. Each scan has its
  own notification.
- **Regression**: a scan observed an issue again on a finding you marked
  resolved. The finding is not reopened for you. Retest it, then reopen
  it.
- **Scan failed**: a scan ended with an error. Cancelled scans raise
  nothing.
- **Scope widened** or **Scope changed**: a watched bug bounty program's
  scope changed when it was refreshed. Widened scope waits to be
  adopted ([Programs](programs.md), API only). A narrower scope is applied to the
  program's workspace, and the notification says so.
- **New assets**: the scheduled asset sync found assets in your recorded
  research that the inventory did not have. Review them in Assets.

## Repeats and retention

The same change repeating within an hour updates one unread
notification instead of adding another. Its text becomes the latest
one and it shows the count (for example, ×3). Once a notification is
read, the next change starts a new one. Read notifications are kept for
30 days and unread ones for 90.

## Quiet hours

The moon at the top of the list pauses notifications for 1, 8 or 24
hours, or turns on **Quiet every day** with a start and an end time in your
time zone (an end before the start runs past midnight). A notification
raised meanwhile is held: it is recorded, but not shown or counted until
the quiet period ends. Ending it early shows them at once. Changing quiet hours is for you only
(`GET|PUT /notifications/quiet`).

Notifications are for you only. Agents and requests with agent headers
are refused (`GET /notifications`, `GET /notifications/unread-count`,
`POST /notifications/read`).
