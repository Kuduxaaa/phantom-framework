/**
 * English: reading a finding and the list beside it.
 */

const findings = {
  list: {
    label:   'Findings',
    search:  'Name, CWE or address',
    none:    'Nothing matches.',
    back:    'All findings',
    places:  '{count} place | {count} places',
  },

  confidence: {
    tentative: 'Tentative',
    firm:      'Firm',
    certain:   'Certain',
  },

  read: {
    recorded:        'recorded {ago}',
    crossReference:  '{name}: {title} (a cross-reference, not a compliance statement)',
    input:           'Input',
    triage:          'Triage',
    status:          'Status',
    confidence:      'Confidence',
    confidenceSaved: 'Confidence: {value}',
    duplicate:       'Duplicate of finding',
    split:           'Split out',
    splitDone:       'Split out. Its status is {status} again',
    retesting:       'Sending its request again…',
    openRequest:     'Open request',
    meaning:         'What it means',
    meaningEmpty:    'No description recorded.',
    meaningHint:     'What is the issue, where, and what can an attacker do with it?',
    meaningSaved:    'Description saved',
    fix:             'How to fix it',
    fixEmpty:        'No fix recorded.',
    fixHint:         'How should the team fix this? Specific, testable steps.',
    fixSaved:        'Remediation saved',
    references:      'References',
    details:         'Details',
    detailsHint:     'Source and CVSS',
    history:         'History',
    cvssSaved:       'CVSS saved',
  },

  proof: {
    title:        'Proof',
    shown:        '{shown} of {count}',
    more:         'Show {count} more request | Show {count} more requests',
    none:         'No proof was kept with this finding.',
    sent:         'Sent',
    answered:     'Came back',
    request:      'Show request',
    hideRequest:  'Hide request',
    curl:         'Copy as cURL',
    curlCopied:   'Copied cURL command',
    curlCopiedBut: 'Copied cURL command ({notes})',
    binaryLeft:   'binary body left out',
    redacted:     'secrets redacted',
    limits:       'What this check cannot tell',
    reproduction: 'Reproduction',
  },

  linked: {
    title:       'Linked requests',
    bundle:      'Evidence bundle',
    bundleHint:  'The finding, these requests, their captions and attached files as a ZIP, credentials masked',
    changed:     'The stored request no longer matches what was linked. Link it again to accept the change.',
    kept:        'SHA-256 {hash} when linked',
    keptBy:      'SHA-256 {hash} when linked with Phantom {version}',
    agent:       'agent',
    you:         'you',
    caption:     'Caption',
    captionHint: 'What this request shows',
    urlCopied:   'URL copied',
    unlinked:    'Request unlinked. It stays in the history',
    missing:     'This request is no longer in the history.',
    message:     'Message',
    request:     'Request',
    response:    'Response',
    noResponse:  'No response was recorded',
    open:        'Open in Proxy',
  },

  origin: {
    source:   'Source',
    recorded: 'Recorded with Phantom {version}',
    scan:     'Scan',
    signature: 'Signature',
    scope:    'Scope',
  },

  act: {
    ask:           'Delete this finding and its evidence?',
    retest:        'Re-test',
    rescan:        'Scan the target again…',
    prove:         'Prove it in the browser',
    proving:       'Opening it in the browser…',
    proven:        '{message}. The picture is with the finding.',
    writeReport:   'Write report',
    writeReportEll: 'Write report…',
    markReported:  'Mark reported',
    reported:      'Finding marked as reported',
    remove:        'Delete finding…',
    validate:      'Mark as validated',
    validateHint:  'Records that you checked it yourself. To send its request again, use Re-test.',
    validated:     'Finding validated',
    severitySaved: 'Severity updated',
    statusSaved:   'Status updated',
    removed:       'Finding deleted',
  },
}

export type FindingsMessages = typeof findings

export default findings
