/**
 * Keeps an older answer from replacing a newer one: ask() numbers a question, and
 * take() says whether its answer is still news. changed() is for a change made here,
 * which no answer to an earlier question knows of.
 */
export function newestAnswer() {
  let asked = 0
  let taken = 0
  return {
    ask: () => ++asked,
    take: (question: number) => {
      if (question < taken) return false
      taken = question
      return true
    },
    changed: () => { taken = ++asked },
  }
}
