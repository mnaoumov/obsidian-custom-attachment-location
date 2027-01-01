import type { ImportedAttachment } from '@obsidian-typings/obsidian-public-latest';

import { castTo } from '@mnaoumov/typescript-lib/object-utils';

/**
 * Reads the content of an attachment. Each call may read the file again and return a new `ArrayBuffer`.
 */
export type ReadContent = (this: void) => Promise<ArrayBuffer | null>;

/**
 * Reads the content of an attachment, whichever way Obsidian hands it over.
 *
 * @param importedAttachment - The attachment.
 * @returns The content, or `null` when there is none, as for a folder or a file that is gone.
 */
export async function readImportedAttachmentContent(importedAttachment: ImportedAttachment): Promise<ArrayBuffer | null> {
  const { data } = importedAttachment;
  return await (isReadContent(data) ? data() : data);
}

/**
 * Runs `wrapper` around the read of an attachment's content, so it sees the very `ArrayBuffer` core then saves.
 *
 * Where core reads the file on demand, the wrapper runs when core does, so a big batch is never held in memory at once.
 * Where core has already started reading, and for a folder, the wrapper runs before this function returns.
 *
 * @param importedAttachment - The attachment.
 * @param wrapper - Reads the content through the function it is given, and returns what core should save.
 */
export async function wrapContentRead(importedAttachment: ImportedAttachment, wrapper: (readContent: ReadContent) => Promise<ArrayBuffer | null>): Promise<void> {
  const { data } = importedAttachment;
  if (isReadContent(data)) {
    importedAttachment.data = castTo<ImportedAttachment['data']>((): Promise<ArrayBuffer | null> => wrapper(data));
    return;
  }
  await wrapper(() => Promise.resolve(data));
}

/**
 * Checks for the shape of Obsidian 1.16.3 and later, which the typings do not describe yet: `data` is a function that
 * reads the file when core calls it. Older versions start reading every file at once and put the promise of its content
 * in `data`.
 *
 * @param data - The `data` of an attachment.
 * @returns Whether core reads the content on demand.
 */
function isReadContent(data: unknown): data is ReadContent {
  return typeof data === 'function';
}
