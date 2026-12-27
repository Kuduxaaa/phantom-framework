/**
 * Build a static document from a captured HTTP body, which is untrusted.
 * Parse in an inert template before transferring anything to the preview
 * frame. Keep text and local styling while removing document actions.
 */

const HTML_NAMESPACE = 'http://www.w3.org/1999/xhtml'
const DOCUMENT_ACTIONS = 'applet, base, embed, frame, frameset, iframe, link, meta, noembed, noframes, noscript, object, portal, script, template'
const FORM_CONTROLS = 'button, input, select, textarea'
const URL_ATTRIBUTES = new Set([
  'action', 'attributionsrc', 'background', 'formaction', 'href', 'longdesc',
  'manifest', 'ping', 'poster', 'src', 'srcdoc', 'srcset', 'usemap',
])
const EMBEDDED_IMAGE = /^data:image\/(?:avif|bmp|gif|jpeg|png|vnd\.microsoft\.icon|webp|x-icon);base64,/i
const POLICY = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'"

export function offlinePreview(html: string): string {
  const source = document.createElement('template')
  source.innerHTML = html

  for (const element of source.content.querySelectorAll('*')) {
    if (element.namespaceURI !== HTML_NAMESPACE || element.matches(DOCUMENT_ACTIONS)) {
      element.remove()
      continue
    }

    if (element.matches(FORM_CONTROLS)) {
      element.setAttribute('disabled', '')
    }

    for (const name of element.getAttributeNames()) {
      if (name === 'src' && element.localName === 'img' && EMBEDDED_IMAGE.test(element.getAttribute('src') ?? '')) {
        continue
      }
      if (URL_ATTRIBUTES.has(name) || name.startsWith('on')) {
        element.removeAttribute(name)
      }
    }
  }

  // The policy precedes any captured markup, including CSS with resource URLs.
  return '<!doctype html><html><head>'
    + `<meta http-equiv="Content-Security-Policy" content="${POLICY}">`
    + '<meta name="referrer" content="no-referrer"></head>'
    + `<body>${source.innerHTML}</body></html>`
}
