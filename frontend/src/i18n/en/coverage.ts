/**
 * English: what a scan reached, what it left out and what to do about it.
 */

const coverage = {
  tab:       'Coverage',
  missed:    'Not covered',
  stages:    'Stages',
  numbers:   'All numbers',
  whole:     'Nothing was left out',
  wholeText: 'Every stage this scan was asked to run has finished.',
  gaps:      '{count} gap | {count} gaps',

  split: {
    answers:   'How the site answered',
    status2:   'Answered',
    status3:   'Redirected',
    status4:   'Refused or not found',
    status5:   'Server error',
    checks:    'Signature checks',
    succeeded: 'Completed',
    skipped:   'Skipped',
    failed:    'Failed',
  },

  nothing: {
    title:      'No findings',
    soon:       'No findings yet',
    live:       'They appear here as the scan records them.',
    limited:    'This does not show that the site is safe. The scan left something out:',
    clean:      'The checks that completed found nothing on the pages they reached.',
    recorded:   'Its findings have been deleted since.',
    stopped:    'It stopped before it recorded anything.',
    discovery:  'This run only mapped the site and tested nothing.',
    unknown:    'This run kept no record of what it covered.',
  },

  action: {
    newScan:    'New scan…',
    signIn:     'Scan signed in…',
    accounts:   'Open accounts',
    addAccount: 'Add an account',
    browser:    'Open the browser',
    callbacks:  'Set an address',
    signatures: 'Open signatures',
    scope:      'Open scope',
    activity:   'See the log',
  },

  gap: {
    session_rejected: {
      title: 'The account was refused',
      text:  'The site stopped accepting the sign-in, so what followed ran signed out. Refresh the account, then run again.',
    },
    authentication_response: {
      title:   '{count} address asked for a sign-in | {count} addresses asked for a sign-in',
      text:    'The scan was signed out there, so nothing behind it was tested. Choose a saved account in a new scan.',
      refused: 'The account of this scan was not accepted there. Check that it still works, then run again.',
    },
    redirect_to_password_page: {
      title: 'Pages led to a sign-in form',
      text:  'What lies behind the form was not tested. Choose a saved account in a new scan.',
    },
    no_crawl_responses: {
      title: 'No page could be read',
      text:  'The site gave no usable answer, so there was nothing to test. Check that the address opens.',
    },
    session_unverified: {
      title: 'The sign-in could not be checked',
      text:  'Pages looked the same with the account and without it, so the scan may have run signed out.',
    },
    no_crawler_endpoints: {
      title: 'No parameters to test',
      text:  'The crawl found no address with a parameter, so the checks only tried usual addresses. Use the site in the browser first, then scan it again.',
    },
    browser_unavailable: {
      title: 'Pages were not opened in a browser',
      text:  'Addresses that exist only once JavaScript has run may be missing.',
    },
    crawler_address_limit: {
      title: 'The crawl reached its page limit',
      text:  'Some addresses it knew about were not read. Raise the limit in a new scan.',
    },
    form_inventory_limit: {
      title: 'Too many forms to list',
      text:  'All were counted, but the saved list is not complete.',
    },
    no_successful_signature_checks: {
      title: 'No signature check completed',
      text:  'The known problems signatures look for were not tested. The log says why.',
    },
    signature_checks_skipped: {
      title: '{count} signature check skipped | {count} signature checks skipped',
      text:  'They did not apply or were missing something they need. The log says what.',
      blind: 'Blind checks such as SSRF wait for the target to call back. Set a callback address and they run too.',
    },
    signature_checks_failed: {
      title: '{count} signature check failed | {count} signature checks failed',
      text:  'What they look for was not tested. The log says why.',
    },
    signature_preparation_skips: {
      title: 'Some signatures could not be loaded',
      text:  'They are invalid or need a payload collection that is missing.',
    },
    research_incomplete: {
      title: 'Research did not finish',
      text:  'Ideas it had not tested yet stay open.',
    },
    access_skipped: {
      title:       'Access control was not tested',
      no_accounts: 'It repeats your requests as another user, so it needs a saved account.',
      no_requests: 'It repeats requests you captured, and there are none yet. Use the site in the browser first.',
      text:        'This run could not repeat your requests as another user.',
    },
    access_stopped: {
      title: 'Access control stopped early',
      text:  'Not every request was repeated as your other accounts.',
    },
    access_not_reported: {
      title: 'Access control gave no result',
      text:  'It was asked for, but nothing came back from it.',
    },
    transport_errors: {
      title: 'Some requests got no answer',
      text:  'The site was slow or dropped the connection. A lower rate in a new scan is gentler on it.',
    },
    crawler_auth_parse_errors: {
      title: 'Some pages could not be read for a sign-in form',
      text:  'The scan may have missed that they ask for one.',
    },
    history_write_error: {
      title: 'Some requests were not saved',
      text:  'They were sent, but they are missing from HTTP history.',
    },
    cancelled: {
      title: 'The scan was cancelled',
      text:  'The stages after that point did not run.',
    },
    refused: {
      title: '{count} host outside the scope | {count} hosts outside the scope',
      text:  'The site leads to them and nothing was sent there: {hosts}',
    },
  },

  number: {
    tried:            'Addresses tried',
    read:             'Addresses read',
    forms:            'Forms seen',
    formsSaved:       'Different forms',
    fields:           'Form fields by method',
    inputs:           'Inputs found',
    getInputs:        'GET inputs',
    endpoints:        'Addresses with parameters',
    scripts:          'Scripts read',
    files:            'Files to look at',
    exchanges:        'Requests sent',
    statuses:         'Answers by status',
    repeated:         'Repeated requests',
    atLeast:          'At least {count}',
    authResponses:    'Answers asking for a sign-in',
    authParse:        'Pages not checked for a sign-in form',
    authRedirects:    'Addresses leading to a sign-in form',
    selected:         'Signatures chosen',
    attempted:        'Signature checks run',
    succeeded:        'Signature checks completed',
    failed:           'Signature checks failed',
    skipped:          'Signature checks skipped',
    skipReasons:      'Why they were skipped',
    errorStage:       'Stage that failed',
    invalid:          'Signatures that are invalid',
    collections:      'Payload collections missing',
    access:           'Access control left out',
  },
}

export type CoverageMessages = typeof coverage

export default coverage
