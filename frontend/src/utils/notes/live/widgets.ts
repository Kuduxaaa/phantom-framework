/**
 * Inline widgets of the live Markdown editor: task checkboxes, list
 * bullets, horizontal rules and `[[kind:id]]` reference chips. Widgets
 * only draw; clicks on chips are handled by the editor's DOM handlers,
 * which read the chip's data attributes.
 */

import { EditorView, WidgetType } from '@codemirror/view'

/**
 * A task box that toggles `[ ]` and `[x]` in the document.
 */
export class TaskWidget extends WidgetType {
  constructor(readonly checked: boolean, readonly from: number) {
    super()
  }

  eq(other: TaskWidget): boolean {
    return other.checked === this.checked && other.from === this.from
  }

  toDOM(view: EditorView): HTMLElement {
    const box = document.createElement('input')

    box.type = 'checkbox'
    box.checked = this.checked
    box.className = 'cm-pn-task'
    box.setAttribute('aria-label', this.checked ? 'Mark as not done' : 'Mark as done')
    box.addEventListener('mousedown', (event) => event.preventDefault())
    box.addEventListener('click', (event) => {
      event.preventDefault()
      view.dispatch({ changes: { from: this.from + 1, to: this.from + 2, insert: this.checked ? ' ' : 'x' } })
    })

    return box
  }

  ignoreEvent(): boolean {
    return true
  }
}

/**
 * The dot shown instead of `-`, `*` or `+` on a bullet line.
 */
export class BulletWidget extends WidgetType {
  eq(): boolean {
    return true
  }

  toDOM(): HTMLElement {
    const dot = document.createElement('span')

    dot.className = 'cm-pn-bullet'
    dot.textContent = '•'

    return dot
  }
}

/**
 * A thin rule in place of `---`.
 */
export class RuleWidget extends WidgetType {
  eq(): boolean {
    return true
  }

  toDOM(): HTMLElement {
    const rule = document.createElement('span')

    rule.className = 'cm-pn-rule'
    rule.setAttribute('role', 'separator')

    return rule
  }
}

/**
 * A reference chip: the linked object's label, struck through when the
 * object no longer exists.
 */
export class RefWidget extends WidgetType {
  constructor(readonly kind: string, readonly id: number, readonly label: string, readonly exists: boolean) {
    super()
  }

  eq(other: RefWidget): boolean {
    return other.kind === this.kind && other.id === this.id && other.label === this.label && other.exists === this.exists
  }

  toDOM(): HTMLElement {
    const chip = document.createElement('span')

    chip.className = this.exists ? 'cm-pn-ref' : 'cm-pn-ref is-missing'
    chip.dataset.kind = this.kind
    chip.dataset.id = String(this.id)
    chip.title = this.exists ? `Open ${this.kind} ${this.id}` : `${this.kind} ${this.id} no longer exists`
    chip.textContent = this.label

    return chip
  }

  ignoreEvent(event: Event): boolean {
    return event.type !== 'mousedown'
  }
}
