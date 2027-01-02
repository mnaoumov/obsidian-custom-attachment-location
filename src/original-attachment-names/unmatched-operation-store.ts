/**
 * @file
 *
 * Keeps the renames and removals that touched no recorded name on the device that saw them.
 *
 * Nearly every rename and removal in a vault is one of these: a note, or an attachment without a record. It matters
 * only when an older arrival for its path is delivered later, so it is published then, and never before. Publishing
 * every one of them made the synchronized history grow with the vault's activity instead of with its attachments.
 */

import { LocalDataStore } from '@mnaoumov/obsidian-lib/data-stores/local-data-store';

import type { OriginalAttachmentNameOperation } from './original-attachment-name-history.ts';

import { isOriginalAttachmentNameOperation } from './original-attachment-name-history.ts';

const STORE_ID = 'original-attachment-names-unmatched-v1';

/**
 * How long an operation waits for an older arrival. A file and the record of its arrival reach a device through the
 * same synchronization tool, so the record is seldom late by more than minutes. The same 30 days after which the
 * shared store stops waiting for a silent device. Counted back from the newest operation, so time during which the
 * device was off, and could receive nothing, does not count.
 */
const LIFETIME_IN_MILLISECONDS = 2_592_000_000;

/**
 * Parameters for {@link UnmatchedOperationStore.open}.
 */
export interface UnmatchedOperationStoreOpenParams {
  /**
   * The plugin's id.
   */
  readonly pluginId: string;

  /**
   * The vault's identity on this device.
   */
  readonly vaultId: string;
}

/**
 * Holds unmatched operations in memory, and in a local database of their own once it is open.
 */
export class UnmatchedOperationStore {
  private local: LocalDataStore | undefined;
  private readonly operations = new Map<string, OriginalAttachmentNameOperation>();
  /**
  Keys whose local record differs from `operations`: added ones to write, and deleted ones to remove.
  */
  private readonly unsavedKeys = new Set<string>();

  /**
   * Holds an operation. Works before the store is open, because the vault raises events that early.
   *
   * @param key - The operation's key.
   * @param operation - The operation.
   */
  public add(key: string, operation: OriginalAttachmentNameOperation): void {
    this.operations.set(key, operation);
    this.unsavedKeys.add(key);
  }

  /**
   * Closes the local database. What was not flushed is lost.
   */
  public close(): void {
    this.local?.close();
  }

  /**
   * Lets an operation go, because it was published.
   *
   * @param key - The operation's key. An unknown one is ignored.
   */
  public delete(key: string): void {
    if (this.operations.delete(key)) {
      this.unsavedKeys.add(key);
    }
  }

  /**
   * Lists the held operations.
   *
   * @returns The operations with their keys.
   */
  public entries(): (readonly [string, OriginalAttachmentNameOperation])[] {
    return [...this.operations];
  }

  /**
   * Saves what changed since the last call. Does nothing while the database is not open.
   */
  public async flush(): Promise<void> {
    if (!this.local || this.local.isClosed || this.unsavedKeys.size === 0) {
      return;
    }
    const keys = [...this.unsavedKeys];
    const entries: [string, OriginalAttachmentNameOperation][] = [];
    const removedKeys: string[] = [];
    for (const key of keys) {
      const operation = this.operations.get(key);
      if (operation) {
        entries.push([key, operation]);
      } else {
        removedKeys.push(key);
      }
    }
    await this.local.commit({ entries, removedKeys });
    for (const key of keys) {
      this.unsavedKeys.delete(key);
    }
  }

  /**
   * Finds a held operation.
   *
   * @param key - The operation's key.
   * @returns The operation, or `null` when it is not held.
   */
  public get(key: string): null | OriginalAttachmentNameOperation {
    return this.operations.get(key) ?? null;
  }

  /**
   * Opens the local database and reads the operations earlier sessions held, without the expired ones.
   *
   * @param params - The store's identity.
   */
  public async open(params: UnmatchedOperationStoreOpenParams): Promise<void> {
    this.local = await LocalDataStore.open({ pluginId: params.pluginId, storeId: STORE_ID, vaultId: params.vaultId });
    let newestTime = 0;
    for (const [key, value] of await this.local.entries()) {
      if (isOriginalAttachmentNameOperation(value)) {
        this.operations.set(key, value);
        newestTime = Math.max(newestTime, value.time);
      } else {
        this.unsavedKeys.add(key);
      }
    }
    // An operation can be dated in the future, after a record from a device whose clock was wrong.
    const oldestTime = Math.min(newestTime, Date.now()) - LIFETIME_IN_MILLISECONDS;
    for (const [key, operation] of this.operations) {
      if (operation.time < oldestTime) {
        this.delete(key);
      }
    }
  }
}
