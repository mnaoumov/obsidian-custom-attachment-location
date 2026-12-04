/**
 * The message of the error Obsidian's desktop adapter rejects with when a file-system call takes too long, as of
 * Obsidian 1.15. The vault is busy (another process reading or writing many files), not broken, so the call can be
 * retried later.
 */
const FILE_SYSTEM_TIMEOUT_MESSAGE = 'File system operation timed out.';

/**
 * Whether an error is Obsidian's file-system timeout, directly or as the cause of another error.
 *
 * @param error - The error.
 * @returns Whether it is the timeout.
 */
export function isFileSystemTimeoutError(error: unknown): boolean {
  const seen = new Set<unknown>();
  let current = error;
  while (current instanceof Error && !seen.has(current)) {
    if (current.message === FILE_SYSTEM_TIMEOUT_MESSAGE) {
      return true;
    }
    seen.add(current);
    current = current.cause;
  }
  return false;
}
