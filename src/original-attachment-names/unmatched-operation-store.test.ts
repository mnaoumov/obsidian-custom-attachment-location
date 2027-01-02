import { LocalDataStore } from '@mnaoumov/obsidian-lib/data-stores/local-data-store';
import { IDBFactory } from 'fake-indexeddb';
import {
  afterEach,
  beforeEach,
  describe,
  expect,
  it,
  vi
} from 'vitest';

import type { OriginalAttachmentNameOperation } from './original-attachment-name-history.ts';

import { UnmatchedOperationStore } from './unmatched-operation-store.ts';

const OPEN_PARAMS = { pluginId: 'plugin', vaultId: 'vault' };
const LIFETIME_IN_MILLISECONDS = 2_592_000_000;

describe('UnmatchedOperationStore', () => {
  let store: UnmatchedOperationStore;

  function createOperation(time = Date.now()): OriginalAttachmentNameOperation {
    return { kind: 'rename', path: 'a.md', target: 'b.md', time };
  }

  async function readLocalKeys(): Promise<string[]> {
    const local = await LocalDataStore.open({ ...OPEN_PARAMS, storeId: 'original-attachment-names-unmatched-v1' });
    const entries = await local.entries();
    local.close();
    return entries.map(([key]) => key);
  }

  beforeEach(() => {
    vi.stubGlobal('indexedDB', new IDBFactory());
    store = new UnmatchedOperationStore();
  });

  afterEach(() => {
    store.close();
    vi.restoreAllMocks();
  });

  it('saves an operation added before the store was open', async () => {
    const operation = createOperation();
    store.add('early', operation);
    await store.flush();
    await store.open(OPEN_PARAMS);
    expect(await readLocalKeys()).toStrictEqual([]);
    await store.flush();
    store.close();
    const reopened = new UnmatchedOperationStore();
    await reopened.open(OPEN_PARAMS);
    expect(reopened.entries()).toEqual([['early', operation]]);
    expect(reopened.get('early')).toEqual(operation);
    expect(reopened.get('unknown')).toBeNull();
    reopened.close();
  });

  it('removes a deleted operation from the database, and ignores an unknown one', async () => {
    await store.open(OPEN_PARAMS);
    store.add('kept', createOperation());
    store.add('deleted', createOperation());
    await store.flush();
    const commit = vi.spyOn(LocalDataStore.prototype, 'commit');
    store.delete('unknown');
    await store.flush();
    expect(commit).not.toHaveBeenCalled();
    store.delete('deleted');
    await store.flush();
    expect(await readLocalKeys()).toStrictEqual(['kept']);
  });

  it('drops expired and damaged records when it opens', async () => {
    const local = await LocalDataStore.open({ ...OPEN_PARAMS, storeId: 'original-attachment-names-unmatched-v1' });
    await local.set('damaged', { kind: 'rename', path: 'a.md' });
    await local.set('expired', createOperation(Date.now() - LIFETIME_IN_MILLISECONDS - 1));
    await local.set('recent', createOperation());
    local.close();
    await store.open(OPEN_PARAMS);
    expect(store.entries().map(([key]) => key)).toStrictEqual(['recent']);
    await store.flush();
    expect(await readLocalKeys()).toStrictEqual(['recent']);
  });

  it('keeps every operation of a device that was off for longer than they live', async () => {
    const local = await LocalDataStore.open({ ...OPEN_PARAMS, storeId: 'original-attachment-names-unmatched-v1' });
    await local.set('a', createOperation(Date.now() - LIFETIME_IN_MILLISECONDS * 2));
    await local.set('b', createOperation(Date.now() - LIFETIME_IN_MILLISECONDS * 2 - 1));
    local.close();
    await store.open(OPEN_PARAMS);
    expect(store.entries().map(([key]) => key)).toStrictEqual(['a', 'b']);
  });

  it('keeps recent operations beside one dated far in the future', async () => {
    const local = await LocalDataStore.open({ ...OPEN_PARAMS, storeId: 'original-attachment-names-unmatched-v1' });
    await local.set('future', createOperation(Date.now() + LIFETIME_IN_MILLISECONDS * 2));
    await local.set('recent', createOperation());
    local.close();
    await store.open(OPEN_PARAMS);
    expect(store.entries().map(([key]) => key)).toStrictEqual(['future', 'recent']);
  });

  it('keeps an operation unsaved when saving it failed', async () => {
    await store.open(OPEN_PARAMS);
    store.add('a', createOperation());
    vi.spyOn(LocalDataStore.prototype, 'commit').mockRejectedValueOnce(new Error('disk full'));
    await expect(store.flush()).rejects.toThrow('disk full');
    await store.flush();
    expect(await readLocalKeys()).toStrictEqual(['a']);
  });

  it('saves nothing once its database is closed', async () => {
    await store.open(OPEN_PARAMS);
    store.close();
    store.add('late', createOperation());
    await expect(store.flush()).resolves.toBeUndefined();
    expect(await readLocalKeys()).toStrictEqual([]);
  });
});
