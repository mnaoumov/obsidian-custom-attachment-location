import { castTo } from '@mnaoumov/typescript-lib/object-utils';
import {
  describe,
  expect,
  it
} from 'vitest';

import type { TokenEvaluatorContext } from '../token-evaluator-context.ts';

import { PropertyNameToken } from './property-name-token.ts';

function createContext(format: TokenEvaluatorContext['format'], propertyName = 'cover'): TokenEvaluatorContext {
  return castTo<TokenEvaluatorContext>({
    format,
    propertyName
  });
}

describe('PropertyNameToken', () => {
  it('should be named propertyName', () => {
    const token = new PropertyNameToken();
    expect(token.name).toBe('propertyName');
  });

  it('should return the property name unchanged by default', () => {
    const token = new PropertyNameToken();
    expect(token.evaluate(createContext(null))).toBe('cover');
  });

  it('should apply the string format', () => {
    const token = new PropertyNameToken();
    expect(token.evaluate(createContext({ case: 'title' }))).toBe('Cover');
  });

  it('should be empty for an attachment that did not come from a property', () => {
    const token = new PropertyNameToken();
    expect(token.evaluate(createContext(null, ''))).toBe('');
  });
});
