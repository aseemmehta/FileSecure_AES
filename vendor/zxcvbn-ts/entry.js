import { ZxcvbnFactory } from '@zxcvbn-ts/core';
import * as common from '@zxcvbn-ts/language-common';
import * as en from '@zxcvbn-ts/language-en';

const zxcvbn = new ZxcvbnFactory({
  translations: en.translations,
  graphs: common.adjacencyGraphs,
  dictionary: { ...common.dictionary, ...en.dictionary },
});

// Returns only what the UI needs.
export function check(password, userInputs = []) {
  const r = zxcvbn.check(String(password).slice(0, 100), userInputs); // long inputs are slow, and 100 chars is plenty
  return { score: r.score, warning: r.feedback.warning ?? '', suggestions: r.feedback.suggestions ?? [], guessesLog10: r.guessesLog10 };
}
