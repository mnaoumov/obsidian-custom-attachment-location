import { castTo } from '@mnaoumov/typescript-lib/object-utils';
import {
  describe,
  expect,
  it
} from 'vitest';

import type { TokenEvaluatorContext } from '../token-evaluator-context.ts';

import { PropertyIndexToken } from './property-index-token.ts';

function createContext(format: TokenEvaluatorContext['format'], propertyIndex: null | number): TokenEvaluatorContext {
  return castTo<TokenEvaluatorContext>({
    format,
    propertyIndex
  });
}

describe('PropertyIndexToken', () => {
  it('should be named propertyIndex', () => {
    const token = new PropertyIndexToken();
    expect(token.name).toBe('propertyIndex');
  });

  it('should output the index without padding by default', () => {
    const token = new PropertyIndexToken();
    expect(token.evaluate(createContext(null, 2))).toBe('2');
  });

  it('should pad the index to the requested length', () => {
    const token = new PropertyIndexToken();
    expect(token.evaluate(createContext({ length: 2 }, 3))).toBe('03');
  });

  it('should be empty for a single value', () => {
    const token = new PropertyIndexToken();
    expect(token.evaluate(createContext({ length: 2 }, null))).toBe('');
  });
});
