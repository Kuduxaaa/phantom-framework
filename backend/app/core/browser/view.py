"""
What a page looks like to an agent (`docs/guides/research-browser.md`).

A view is the page's readable text, its forms and the elements that can
be acted on, each with a short reference (`e12`) that stays valid until
the page changes. It is read in the driver's private JavaScript world, so
the page cannot see or change the reading. Typed passwords and the values
of hidden fields are never read. Everything here is written by the site:
it is data, never instructions.
"""

from typing import Any, Final


MAX_ELEMENTS: Final = 200

VIEW: Final = r"""
(limits) => {
  const clean = (text, size) => (text || '').replace(/\s+/g, ' ').trim().slice(0, size);
  const refs = new Map(); globalThis.__refs = refs;
  const roles = {A: 'link', BUTTON: 'button', SELECT: 'select', TEXTAREA: 'textbox', SUMMARY: 'button'};
  const kinds = {checkbox: 'checkbox', radio: 'radio', submit: 'button', button: 'button', reset: 'button', image: 'button', file: 'file', range: 'slider'};
  const nameOf = (el) => {
    const label = el.getAttribute('aria-label'); if (label) return label;
    const by = el.getAttribute('aria-labelledby');
    if (by) { const found = by.split(/\s+/).map(id => document.getElementById(id)?.innerText || '').join(' '); if (found.trim()) return found; }
    if (el.labels && el.labels.length) return Array.from(el.labels).map(l => l.innerText).join(' ');
    if (el.tagName === 'INPUT') return ['button', 'submit', 'reset'].includes(el.type) ? (el.value || el.type) : (el.placeholder || el.name || el.type);
    if (['TEXTAREA', 'SELECT'].includes(el.tagName)) return el.getAttribute('placeholder') || el.name || '';
    return el.innerText || el.getAttribute('title') || el.querySelector?.('img[alt]')?.alt || el.id || '';
  };
  const pick = 'a[href], button, input:not([type=hidden]), select, textarea, summary, [role=button], [role=link], [role=tab], [role=menuitem], [role=checkbox], [role=switch], [role=option], [contenteditable=""], [contenteditable=true], [onclick]';
  const elements = []; let more = 0;
  const visit = (root) => {
    for (const el of root.querySelectorAll('*')) {
      if (el.shadowRoot) visit(el.shadowRoot);
      if (!el.matches(pick) || !__b.visible(el)) continue;
      if (elements.length >= limits.elements) { more += 1; continue; }
      const ref = 'e' + (elements.length + 1); refs.set(ref, el);
      const item = {ref, role: el.getAttribute('role') || (el.tagName === 'INPUT' ? (kinds[el.type] || 'textbox') : (roles[el.tagName] || 'element')), name: clean(nameOf(el), 120)};
      if (el.tagName === 'INPUT') item.type = el.type;
      if (el.tagName === 'A') item.href = el.href.slice(0, 500);
      if (el.disabled || el.getAttribute('aria-disabled') === 'true') item.disabled = true;
      if (['checkbox', 'radio'].includes(el.type)) item.checked = el.checked;
      else if (el.type === 'password') item.filled = !!el.value;
      else if (['INPUT', 'TEXTAREA', 'SELECT'].includes(el.tagName) && item.role !== 'button' && el.value) item.value = clean(el.value, 200);
      if (el.tagName === 'SELECT') item.options = Array.from(el.options).slice(0, 30).map(o => clean(o.text, 60));
      elements.push(item);
    }
  };
  visit(document);
  const text = document.body ? document.body.innerText.replace(/\n{3,}/g, '\n\n').trim() : '';
  const forms = Array.from(document.forms).slice(0, 20).map(f => ({
    action: (f.getAttribute('action') === null ? location.href : new URL(f.getAttribute('action'), location.href).href).slice(0, 500),
    method: (f.getAttribute('method') || 'get').toUpperCase(),
    fields: Array.from(f.elements).filter(e => e.name).slice(0, 40).map(e => ({name: e.name.slice(0, 120), type: e.type})),
  }));
  return {url: location.href, title: document.title.slice(0, 300), text: text.slice(limits.offset, limits.offset + limits.text), text_length: text.length, elements, more_elements: more, forms, frames: document.querySelectorAll('iframe').length};
}
"""

DESCRIBE: Final = r"""
(ref) => {
  const el = globalThis.__refs?.get(ref);
  if (!el || !el.isConnected) return null;
  const form = el.form || el.closest?.('form');
  const submits = !!form && ((el.tagName === 'BUTTON' && (el.getAttribute('type') || 'submit').toLowerCase() === 'submit') || (el.tagName === 'INPUT' && ['submit', 'image'].includes(el.type)));
  const link = el.closest?.('a[href]');
  return {
    tag: el.tagName.toLowerCase(), type: el.type || null, secret: el.type === 'password',
    name: (el.getAttribute('aria-label') || (el.tagName === 'INPUT' && ['submit', 'button'].includes(el.type) ? el.value : '') || el.innerText || el.getAttribute('placeholder') || el.name || el.id || '').replace(/\s+/g, ' ').trim().slice(0, 120),
    href: link ? link.href : null, submits, method: form ? (form.getAttribute('method') || 'get').toUpperCase() : null, action: form ? new URL(form.getAttribute('action') || '', location.href).href : null,
  };
}
"""

LOCATE: Final = r"""
(ref) => {
  const el = globalThis.__refs?.get(ref);
  if (!el || !el.isConnected) return null;
  el.closest?.('a[target], form[target]')?.removeAttribute('target');
  const r = el.getBoundingClientRect();
  if (r.top < 0 || r.left < 0 || r.bottom > innerHeight || r.right > innerWidth) el.scrollIntoView({block: 'center', inline: 'center', behavior: 'instant'});
  return new Promise(done => requestAnimationFrame(() => requestAnimationFrame(() => {
    const b = el.getBoundingClientRect();
    done(b.width && b.height ? {x: b.x + b.width / 2, y: b.y + b.height / 2} : {});
  })));
}
"""

FOCUS: Final = r"""
(ref) => {
  const el = globalThis.__refs?.get(ref);
  if (!el || !el.isConnected) return false;
  el.focus(); if ('select' in el && typeof el.select === 'function') el.select();
  else if (el.isContentEditable) { const range = document.createRange(); range.selectNodeContents(el); const s = getSelection(); s.removeAllRanges(); s.addRange(range); }
  return new Promise(done => requestAnimationFrame(() => setTimeout(() => done(true), 0)));
}
"""

SELECT: Final = r"""
(a) => {
  const el = globalThis.__refs?.get(a.ref);
  if (!el || el.tagName !== 'SELECT') return false;
  const wanted = a.value.trim().toLowerCase();
  const option = Array.from(el.options).find(o => o.value === a.value || o.text.trim().toLowerCase() === wanted);
  if (!option) return false;
  el.value = option.value;
  el.dispatchEvent(new Event('input', {bubbles: true})); el.dispatchEvent(new Event('change', {bubbles: true}));
  return true;
}
"""

LINKS: Final = r"""
() => ({
  links: Array.from(new Set(Array.from(document.querySelectorAll('a[href], area[href], iframe[src], form'), el => el.tagName === 'FORM' ? null : (el.href || el.src)).filter(Boolean))).slice(0, 500),
  forms: Array.from(document.forms).slice(0, 50).map(f => ({
    action: f.getAttribute('action') ? new URL(f.getAttribute('action'), document.baseURI).href : location.href,
    method: (f.getAttribute('method') || 'get').trim().toUpperCase(),
    inputs: Array.from(f.elements).filter(e => e.matches('input, textarea, select, button')).map(e => e.name).filter(Boolean).slice(0, 60),
  })),
})
"""


async def read_view(page: Any, text: int, offset: int = 0, elements: int = MAX_ELEMENTS) -> dict:
    """
    The view of a page now; new references replace the previous ones.
    """

    return await page.evaluate(VIEW, {'text': text, 'offset': offset, 'elements': elements})
