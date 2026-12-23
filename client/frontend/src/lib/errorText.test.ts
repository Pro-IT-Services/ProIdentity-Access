// Run with: node --test src/lib/errorText.test.ts (in frontend; Node 22.18 or later)
import test from 'node:test'
import assert from 'node:assert/strict'
import { errorText } from './errorText.ts'

test('no message starts with "Error:"', () => {
  assert.equal(errorText(new Error('invalid credentials')), 'invalid credentials') // Wails 2.13
  assert.equal(errorText('invalid credentials'), 'invalid credentials') // Wails 2.12
  assert.equal(errorText(String(new Error('invalid credentials'))), 'invalid credentials')
})

test('the fallback is used only when there is no text', () => {
  for (const e of [undefined, null, '', new Error('')]) assert.equal(errorText(e, 'Uninstall failed'), 'Uninstall failed')
  assert.equal(errorText(new Error('access denied'), 'Uninstall failed'), 'access denied')
})
