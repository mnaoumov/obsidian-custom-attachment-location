import {
  describe,
  expect,
  it
} from 'vitest';

import { isFileSystemTimeoutError } from './file-system-timeout.ts';

describe('isFileSystemTimeoutError', () => {
  it('recognizes the timeout directly and as a cause', () => {
    const timeout = new Error('File system operation timed out.');
    expect(isFileSystemTimeoutError(timeout)).toBe(true);
    expect(isFileSystemTimeoutError(new Error('wrapped', { cause: timeout }))).toBe(true);
  });

  it('rejects other errors and non-errors', () => {
    expect(isFileSystemTimeoutError(new Error('disk full'))).toBe(false);
    expect(isFileSystemTimeoutError('File system operation timed out.')).toBe(false);
    expect(isFileSystemTimeoutError(undefined)).toBe(false);
  });

  it('stops on a cause cycle', () => {
    const first = new Error('first');
    const second = new Error('second', { cause: first });
    Object.defineProperty(first, 'cause', { value: second });
    expect(isFileSystemTimeoutError(first)).toBe(false);
  });
});
