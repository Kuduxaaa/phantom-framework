// @vitest-environment happy-dom

import { mount } from '@vue/test-utils'
import { describe, expect, it } from 'vitest'
import PMessagePreview from '../PMessagePreview.vue'

const pixel = 'data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7'

describe('message preview', () => {
  it('renders captured HTML as a static document with a resource policy', () => {
    const preview = mount(PMessagePreview, {
      props: {
        isImage: false,
        imageSource: '',
        html: `<style>p { color: teal }</style><base href="https://assets.test/">
          <link rel="stylesheet" href="https://assets.test/theme.css">
          <meta http-equiv="refresh" content="60"><noscript>Fallback content</noscript>
          <p>Captured page <a href="https://example.test/about">About</a></p>
          <img alt="Remote photo" src="https://assets.test/photo.png" srcset="https://assets.test/photo-2x.png 2x">
          <img alt="Embedded photo" src="${pixel}">
          <form action="https://example.test/search"><input name="query"><button>Search</button></form>
          <iframe src="https://example.test/embed" title="Embedded article"></iframe>`,
      },
    })

    const frame = preview.get('iframe')
    expect(frame.attributes('sandbox')).toBe('')
    expect(frame.attributes('referrerpolicy')).toBe('no-referrer')
    expect(frame.attributes('title')).toBe('Offline HTML preview')
    expect(preview.text()).toContain('External assets and links are disabled.')

    const document = new DOMParser().parseFromString(frame.attributes('srcdoc'), 'text/html')
    const policy = document.head.querySelector('meta[http-equiv="Content-Security-Policy"]')
    expect(policy?.getAttribute('content')).toContain("default-src 'none'")
    expect(policy?.getAttribute('content')).toContain('img-src data:')
    expect(policy?.getAttribute('content')).toContain("form-action 'none'")
    expect(document.querySelector('base, link, meta[http-equiv="refresh"], noscript, iframe')).toBeNull()
    expect(document.querySelector('p')?.textContent).toBe('Captured page About')
    expect(document.querySelector('style')?.textContent).toContain('color: teal')
    expect(document.querySelector('a')?.getAttribute('href')).toBeNull()
    expect(document.querySelector('[alt="Remote photo"]')?.getAttributeNames()).toEqual(['alt'])
    expect(document.querySelector('[alt="Embedded photo"]')?.getAttribute('src')).toBe(pixel)
    expect(document.querySelector('form')?.getAttribute('action')).toBeNull()
    expect(document.querySelectorAll('input:disabled, button:disabled')).toHaveLength(2)
  })

  it('keeps the image preview as an image', () => {
    const preview = mount(PMessagePreview, {
      props: { isImage: true, imageSource: pixel, html: '<p>Unrelated body</p>' },
    })

    expect(preview.get('img').attributes('src')).toBe(pixel)
    expect(preview.find('iframe').exists()).toBe(false)
    expect(preview.text()).toBe('')
  })
})
