/**
 * @file
 *
 * Builds the `data` of an `ImportedAttachment` from inside an `evalInObsidian` closure, in the shape the running
 * Obsidian version gives it, so a suite that calls `importAttachments` or `insertFiles` itself works on all of them.
 *
 * The builder runs in the renderer. A suite hands it over through `evalInObsidian`'s `input`, which serializes a
 * function by its source text, so it must not reach anything outside its own body: no imports, no module-level
 * constants.
 */

import type { ImportedAttachment } from '@obsidian-typings/obsidian-public-latest';
import type { requireApiVersion } from 'obsidian';

/**
 * Builds the `data` of an attachment.
 *
 * From Obsidian 1.16.3 on it is a function core calls when it saves the file, and each call returns a new buffer, as a
 * read from the disk does. Before that it is the promise of the content.
 *
 * @param content - The content of the attachment.
 * @param requireVersion - Obsidian's own `requireApiVersion`.
 * @returns The `data`.
 */
export function createImportedAttachmentData(content: ArrayBuffer, requireVersion: typeof requireApiVersion): ImportedAttachment['data'] {
  if (!requireVersion('1.16.3')) {
    return Promise.resolve(content);
  }
  const readContentUnknown: unknown = readContent;
  return readContentUnknown as ImportedAttachment['data'];

  function readContent(): Promise<ArrayBuffer> {
    return Promise.resolve(content.slice(0));
  }
}
