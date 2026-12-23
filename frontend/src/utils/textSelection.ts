/**
 * Selections in raw text editors. A double click on Windows takes the
 * space after a word too, which would become part of a payload or of a
 * replaced value.
 */

/**
 * The end of a selection without the spaces a double click added.
 */
export function wordEnd(text: string, start: number, end: number): number {
  const word = text.slice(start, end).replace(/[ \t]+$/, '')

  return word ? start + word.length : end
}

/**
 * Leave the trailing spaces of a double-clicked word out of the selection.
 */
export function selectWord(event: MouseEvent): void {
  const area = event.target as HTMLTextAreaElement
  const end = wordEnd(area.value, area.selectionStart, area.selectionEnd)

  if (end !== area.selectionEnd) {
    area.setSelectionRange(area.selectionStart, end)
  }
}
