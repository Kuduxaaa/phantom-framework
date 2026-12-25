import { describe, expect, it } from 'vitest'
import { prettyForm } from '../httpFormat'
import { findFormSecrets, maskText } from '../secrets'

describe('the Pretty text of a form', () => {
  it('hides what its fields call a secret, line breaks included', () => {
    const body = 'email=a%40b.c&password=two%0Alines&next=%2Fhome'
    const shown = maskText(prettyForm(body), () => findFormSecrets(body))

    expect(shown).toBe('email = a@b.c\npassword = •••••••• (parameter, 9 chars)\nnext = /home')
  })

  it('keeps a value with an equals sign whole', () => {
    expect(prettyForm('q=YQ==&flag')).toBe('q = YQ==\nflag = ')
  })
})
