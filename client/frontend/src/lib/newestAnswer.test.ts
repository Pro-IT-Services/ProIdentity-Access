// Run with: node --test src/lib/newestAnswer.test.ts (in frontend; Node 22.18 or later)
import test from 'node:test'
import assert from 'node:assert/strict'
import { newestAnswer } from './newestAnswer.ts'

test('answers in order are all taken', () => {
  const list = newestAnswer()
  const first = list.ask(), second = list.ask()
  assert.equal(list.take(first), true)
  assert.equal(list.take(second), true)
})

test('an older answer is not taken after a newer one', () => {
  const list = newestAnswer()
  const first = list.ask(), second = list.ask()
  assert.equal(list.take(second), true)
  assert.equal(list.take(first), false)
  assert.equal(list.take(list.ask()), true)
})

test('an answer from before a change made here is not taken', () => {
  const list = newestAnswer()
  const before = list.ask()
  list.changed()
  assert.equal(list.take(before), false)
  assert.equal(list.take(list.ask()), true)
})
