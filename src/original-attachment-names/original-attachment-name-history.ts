import { FolderPathIndex } from './folder-path-index.ts';

/**
 * A durable arrival or path lifecycle observation. Unique keys keep concurrent writers from replacing each other's history.
 */
export interface OriginalAttachmentNameOperation {
  /**
  Arrival name, for an arrival observation.
  */
  readonly fileName?: string;
  /**
  Whether a path operation includes descendants.
  */
  readonly isFolder?: boolean;
  /**
  Operation to replay.
  */
  readonly kind: 'arrival' | 'edit' | 'remove' | 'rename';
  /**
  Arrival observations seen by a lifecycle action; protects later path reuse from duplicate events.
  */
  readonly observed?: readonly string[];
  /**
  Path at the time of the observation.
  */
  readonly path: string;
  /**
  Destination of a rename.
  */
  readonly target?: string;
  /**
  Logical wall time; legacy observations sort before every live operation.
  */
  readonly time: number;
}

type OriginalAttachmentNameHistoryEntry = readonly [key: string, operation: OriginalAttachmentNameOperation];

/**
 * Keeps the synchronous lookup that the immutable shared operations, replayed in time order, add up to. Operations
 * newer than every applied one are applied on top. An older one, usually delivered late by another device, replays the
 * history, which handles a rename delivered before the corresponding arrival. Removals remain in history so late
 * devices cannot resurrect it.
 */
export class OriginalAttachmentNameHistory {
  /**
  Largest observed logical wall time.
  */
  public time = 0;

  /**
   * The renames and removals that moved or dropped a known name, now or before an older operation arrived.
   *
   * @returns The live set of their keys.
   */
  public get matchedKeys(): ReadonlySet<string> {
    return this.currentMatchedKeys;
  }

  /**
   * Current path to earliest arrival name.
   *
   * @returns The live lookup.
   */
  public get names(): ReadonlyMap<string, string> {
    return this.currentNames;
  }

  private readonly currentMatchedKeys = new Set<string>();
  /**
  Always holds the same paths as `identities` and `folderPathIndex`.
  */
  private readonly currentNames = new Map<string, string>();
  private readonly folderPathIndex = new FolderPathIndex();
  private readonly identities = new Map<string, Set<string>>();
  /**
  The newest applied operation. Anything older than it needs a replay.
  */
  private lastApplied: OriginalAttachmentNameHistoryEntry | undefined;
  private operations = new Map<string, OriginalAttachmentNameOperation>();

  /**
   * Finds the paths with a known name that a folder holds, at any depth. Costs what the folder holds.
   *
   * @param folderPath - The folder's path.
   * @returns The paths, detached from the projection.
   */
  public getKnownPathsInFolder(folderPath: string): string[] {
    return this.folderPathIndex.getPathsInFolder(folderPath);
  }

  /**
   * Identifies the arrivals currently known at a path.
   *
   * @param path - Current vault path.
   * @returns Observation ids, detached from the projection.
   */
  public getObserved(path: string): string[] {
    return [...(this.identities.get(path) ?? [])];
  }

  /**
   * Joins operations, so the lookup is what replaying every known operation in time order gives. Costs what the new
   * operations touch, unless one of them is older than an operation already applied.
   *
   * @param entries - Untrusted shared records. Known ones are skipped.
   */
  public merge(entries: readonly (readonly [string, unknown])[]): void {
    const added: OriginalAttachmentNameHistoryEntry[] = [];
    let isReplayNeeded = false;
    for (const [key, value] of entries) {
      if (!isOriginalAttachmentNameOperation(value)) {
        continue;
      }

      const known = this.operations.get(key);
      if (known) {
        if (isSameOperation(known, value)) {
          continue;
        }
        isReplayNeeded = true;
      }
      this.operations.set(key, value);
      this.time = Math.max(this.time, value.time);
      added.push([key, value]);
    }
    added.sort(compareEntries);
    const [oldest] = added;
    if (!oldest) {
      return;
    }
    if (isReplayNeeded || (this.lastApplied && compareEntries(oldest, this.lastApplied) < 0)) {
      this.replay();
      return;
    }
    this.applyAll(added);
  }

  private apply([key, operation]: OriginalAttachmentNameHistoryEntry): void {
    if (operation.kind === 'remove' || operation.kind === 'rename') {
      this.applyLifecycle([key, operation]);
      return;
    }
    const identities = this.identities.get(operation.path) ?? new Set<string>();
    identities.add(key);
    this.identities.set(operation.path, identities);
    if (operation.fileName !== undefined && (operation.kind === 'edit' || !this.currentNames.has(operation.path))) {
      this.setName(operation.path, operation.fileName);
    }
  }

  private applyAll(ordered: readonly OriginalAttachmentNameHistoryEntry[]): void {
    for (const entry of ordered) {
      this.apply(entry);
    }
    this.lastApplied = ordered.at(-1);
  }

  private applyLifecycle([key, operation]: OriginalAttachmentNameHistoryEntry): void {
    const paths = operation.isFolder ? this.getKnownPathsInFolder(operation.path) : [operation.path];
    const observed = operation.observed && new Set(operation.observed);
    for (const path of paths) {
      const identities = this.identities.get(path);
      const name = this.currentNames.get(path);
      if (!identities || name === undefined) {
        continue;
      }
      if (observed && [...identities].every((id) => !observed.has(id))) {
        continue;
      }
      this.currentMatchedKeys.add(key);
      this.identities.delete(path);
      this.currentNames.delete(path);
      this.folderPathIndex.delete(path);
      if (operation.kind !== 'rename' || operation.target === undefined) {
        continue;
      }
      const target = operation.target + path.slice(operation.path.length);
      this.identities.set(target, new Set([...(this.identities.get(target) ?? []), ...identities]));
      if (!this.currentNames.has(target)) {
        this.setName(target, name);
      }
    }
  }

  /**
   * Rebuilds the lookup from the whole history.
   */
  private replay(): void {
    this.currentNames.clear();
    this.folderPathIndex.clear();
    this.identities.clear();
    const ordered = [...this.operations].sort(compareEntries);
    // Kept in order, so the next replay sorts a nearly sorted history.
    this.operations = new Map(ordered);
    this.applyAll(ordered);
  }

  private setName(path: string, name: string): void {
    this.currentNames.set(path, name);
    this.folderPathIndex.add(path);
  }
}

/**
 * Checks an untrusted record.
 *
 * @param value - The record.
 * @returns Whether it is an operation this version understands.
 */
export function isOriginalAttachmentNameOperation(value: unknown): value is OriginalAttachmentNameOperation {
  if (typeof value !== 'object' || value === null) {
    return false;
  }
  const record = value as Partial<Record<keyof OriginalAttachmentNameOperation, unknown>>;
  if (typeof record.path !== 'string' || typeof record.time !== 'number' || !Number.isFinite(record.time) || !checkOptionalFields(record)) {
    return false;
  }
  switch (record.kind) {
    case 'arrival':
    case 'edit': {
      return typeof record.fileName === 'string';
    }
    case 'remove': {
      return true;
    }
    case 'rename': {
      return typeof record.target === 'string';
    }
    default: {
      // Includes the retired `source` and `source-edit` observations, which carried an import's source path.
      return false;
    }
  }
}

/**
 * Detects an observation of the retired source-path kinds, which 17.1.0 recorded beside the names.
 *
 * @param value - An untrusted shared record.
 * @returns Whether the record is a `source` or `source-edit` observation.
 */
export function isRetiredSourcePathOperation(value: unknown): boolean {
  if (typeof value !== 'object' || value === null) {
    return false;
  }
  const kind = (value as Partial<Record<'kind', unknown>>).kind;
  return kind === 'source' || kind === 'source-edit';
}

function checkOptionalFields(record: Partial<Record<keyof OriginalAttachmentNameOperation, unknown>>): boolean {
  return (record.isFolder === undefined || typeof record.isFolder === 'boolean')
    && (record.observed === undefined || (Array.isArray(record.observed) && record.observed.every((id) => typeof id === 'string')));
}

function compareEntries([firstKey, first]: OriginalAttachmentNameHistoryEntry, [secondKey, second]: OriginalAttachmentNameHistoryEntry): number {
  return first.time - second.time || (firstKey < secondKey ? -1 : Number(firstKey > secondKey));
}

function isSameOperation(first: OriginalAttachmentNameOperation, second: OriginalAttachmentNameOperation): boolean {
  return first.kind === second.kind
    && first.path === second.path
    && first.time === second.time
    && first.target === second.target
    && first.fileName === second.fileName
    && first.isFolder === second.isFolder
    && first.observed?.join('\n') === second.observed?.join('\n');
}
