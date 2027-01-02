import type { ConsoleDebugComponent } from '@mnaoumov/obsidian-lib/components/console-debug-component';
import type { PluginNoticeComponent } from '@mnaoumov/obsidian-lib/components/plugin-notice-component';

import { LocalDataStore } from '@mnaoumov/obsidian-lib/data-stores/local-data-store';
import { SharedDataStore } from '@mnaoumov/obsidian-lib/data-stores/shared-data-store';
import { FILE_SYSTEM_TIMEOUT_MESSAGE } from '@mnaoumov/obsidian-lib/file-system-timeout';
import { initI18N } from '@mnaoumov/obsidian-lib/i18n/i18n';
import { alert } from '@mnaoumov/obsidian-lib/modals/alert';
import {
  drainCollectedUnhandledAsyncErrors,
  errorToString,
  registerAsyncErrorEventHandler
} from '@mnaoumov/typescript-lib/error';
import { castTo } from '@mnaoumov/typescript-lib/object-utils';
import { strictProxy } from '@mnaoumov/typescript-test-toolkit/strict-proxy';
import { IDBFactory } from 'fake-indexeddb';
import { App } from 'obsidian-test-mocks/obsidian';
import {
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi
} from 'vitest';

import type { PluginSettingsComponent } from '../settings/plugin-settings-component.ts';
import type { PluginSettings } from '../settings/plugin-settings.ts';

import { translationsMap } from '../i18n/locales/translations-map.ts';
import { ActionContext } from '../tokens/token-evaluator-context.ts';
import { OriginalAttachmentNamesComponent } from './original-attachment-names-component.ts';

vi.mock('@mnaoumov/obsidian-lib/modals/alert', () => ({
  alert: vi.fn()
}));

const mockAlert = vi.mocked(alert);

const STORE_FOLDER_PATH = 'plugin-folder';
const STORE_FILE_PATH = `${STORE_FOLDER_PATH}/original-attachment-names.json`;
// Mirrors the debounce delays in the component under test.
const SAVE_DEBOUNCE_IN_MILLISECONDS = 1000;
const WARNING_DEBOUNCE_IN_MILLISECONDS = 1000;
const EXPECTED_ARRIVAL_TIMEOUT_IN_MILLISECONDS = 60_000;

describe('OriginalAttachmentNamesComponent', () => {
  let app: App;
  let component: OriginalAttachmentNamesComponent;
  let consoleDebug: ReturnType<typeof vi.fn<ConsoleDebugComponent['consoleDebug']>>;
  let isWarningEnabled: boolean;
  let showNotice: ReturnType<typeof vi.fn<PluginNoticeComponent['showNotice']>>;

  function getApp(): ReturnType<App['asOriginalType__']> {
    return app.asOriginalType__();
  }

  async function createComponent(): Promise<OriginalAttachmentNamesComponent> {
    // This suite exercises opted-in synchronization. Fresh local-only behavior has its own suite.
    const consent = await LocalDataStore.open({ pluginId: 'obsidian-custom-attachment-location', storeId: 'original-attachment-names-v1', vaultId: getApp().appId });
    await consent.set('original-name-sync-consent-v1', true);
    consent.close();
    const created = new OriginalAttachmentNamesComponent({
      app: getApp(),
      consoleDebugComponent: strictProxy<ConsoleDebugComponent>({ consoleDebug }),
      pluginNoticeComponent: strictProxy<PluginNoticeComponent>({ showNotice }),
      pluginSettingsComponent: strictProxy<PluginSettingsComponent>({
        get settings(): PluginSettings {
          return castTo<PluginSettings>({ shouldWarnWhenOriginalAttachmentNameIsUnknown: isWarningEnabled });
        }
      }),
      storeFilePath: STORE_FILE_PATH
    });
    await created.loadFromDisk();
    created.load();
    return created;
  }

  async function readStoreFile(): Promise<unknown> {
    await component.flush();
    const reloaded = await createComponent();
    const names = Object.fromEntries(reloaded.getRecords().map(({ originalFileName, path }) => [path, originalFileName]));
    reloaded.unload();
    return { names, version: 1 };
  }

  beforeAll(async () => {
    await initI18N(translationsMap);
  });

  beforeEach(async () => {
    vi.useFakeTimers({ toFake: ['Date', 'setTimeout', 'clearTimeout'] });
    app = App.createConfigured__();
    consoleDebug = vi.fn<ConsoleDebugComponent['consoleDebug']>();
    showNotice = vi.fn<PluginNoticeComponent['showNotice']>();
    isWarningEnabled = true;
    await getApp().vault.adapter.mkdir(STORE_FOLDER_PATH);
    await getApp().vault.createFolder('assets');
    component = await createComponent();
  });

  afterEach(() => {
    component.unload();
    vi.useRealTimers();
    // A prototype spy outlives its test otherwise, and the next test reads its calls.
    vi.restoreAllMocks();
  });

  it.each([null, [], 4, { 'assets/a.pdf': '/Downloads/a.pdf' }])('should migrate names and ignore the retired source paths of the legacy JSON: %j', async (originalPaths) => {
    await getApp().vault.adapter.write(STORE_FILE_PATH, JSON.stringify({ names: { 'assets/a.pdf': 'a.pdf' }, originalPaths, version: 1 }));
    const reloaded = await createComponent();
    expect(reloaded.get('assets/a.pdf')).toBe('a.pdf');
    expect(reloaded.getRecords()).toHaveLength(1);
    reloaded.unload();
  });

  describe('arrival', () => {
    it('should record the arrival name once the expected file is created', async () => {
      component.expectArrival('assets/Note-img.png', 'img.png');

      await getApp().vault.createBinary('assets/Note-img.png', new ArrayBuffer(1));

      expect(component.get('assets/Note-img.png')).toBe('img.png');
    });

    it('should not record a path that was handed out but never created', () => {
      component.expectArrival('assets/probe.png', 'probe.png');

      expect(component.get('assets/probe.png')).toBeNull();
      expect(component.size).toBe(0);
    });

    it('should not record a file created after the expectation expired', async () => {
      component.expectArrival('assets/late.png', 'late.png');
      vi.advanceTimersByTime(EXPECTED_ARRIVAL_TIMEOUT_IN_MILLISECONDS + 1);

      await getApp().vault.createBinary('assets/late.png', new ArrayBuffer(1));

      expect(component.get('assets/late.png')).toBeNull();
    });

    it('should ignore a file nobody expected', async () => {
      await getApp().vault.createBinary('assets/synced.png', new ArrayBuffer(1));

      expect(component.get('assets/synced.png')).toBeNull();
    });
  });

  describe('vault events', () => {
    it('should follow a rename inside Obsidian', async () => {
      const file = await getApp().vault.createBinary('assets/img.png', new ArrayBuffer(1));
      component.set(file.path, 'img.png');

      await getApp().vault.rename(file, 'assets/renamed.png');

      expect(component.get('assets/img.png')).toBeNull();
      expect(component.get('assets/renamed.png')).toBe('img.png');
    });

    it('should record the former name of an attachment nothing is known about', () => {
      component.rememberFormerName({ fileName: 'Statement.pdf', newPath: 'assets/x1.pdf', oldPath: 'assets/Statement.pdf' });
      expect(component.get('assets/x1.pdf')).toBe('Statement.pdf');
    });

    it('should carry a known original name on instead of the former name', () => {
      component.set('assets/x1.pdf', 'Statement.pdf');
      component.rememberFormerName({ fileName: 'x1.pdf', newPath: 'assets/x2.pdf', oldPath: 'assets/x1.pdf' });
      expect(component.get('assets/x2.pdf')).toBe('Statement.pdf');
      // A copy leaves the original in place, and its record with it.
      expect(component.get('assets/x1.pdf')).toBe('Statement.pdf');
    });

    it('should not replace a name already on record for the new path', () => {
      component.set('assets/x1.pdf', 'Statement.pdf');
      component.rememberFormerName({ fileName: 'other.pdf', newPath: 'assets/x1.pdf', oldPath: 'assets/other.pdf' });
      expect(component.get('assets/x1.pdf')).toBe('Statement.pdf');
    });

    it('should record nothing when the name did not change', () => {
      component.rememberFormerName({ fileName: 'img.png', newPath: 'other/img.png', oldPath: 'assets/img.png' });
      expect(component.get('other/img.png')).toBeNull();
    });

    it('should follow a folder rename for every record under it', async () => {
      await getApp().vault.createFolder('assets/sub');
      await getApp().vault.createBinary('assets/sub/a.png', new ArrayBuffer(1));
      await getApp().vault.createBinary('assets/sub/b.png', new ArrayBuffer(1));
      component.set('assets/sub/a.png', 'first.png');
      component.set('assets/sub/b.png', 'second.png');
      component.set('assets/subway.png', 'unrelated.png');

      const folder = getApp().vault.getFolderByPath('assets/sub');
      if (!folder) {
        throw new Error('The folder was not created.');
      }
      await getApp().vault.rename(folder, 'assets/moved');

      expect(component.get('assets/moved/a.png')).toBe('first.png');
      expect(component.get('assets/moved/b.png')).toBe('second.png');
      expect(component.get('assets/sub/a.png')).toBeNull();
      expect(component.get('assets/subway.png')).toBe('unrelated.png');
    });

    it('should change nothing when a file with no record is renamed', async () => {
      const file = await getApp().vault.createBinary('assets/img.png', new ArrayBuffer(1));
      component.set('assets/other.png', 'other.png');

      await getApp().vault.rename(file, 'assets/renamed.png');

      expect(component.getRecords().map((record) => record.path)).toStrictEqual(['assets/other.png']);
    });

    it('should prune the record when the file is deleted', async () => {
      const file = await getApp().vault.createBinary('assets/img.png', new ArrayBuffer(1));
      component.set(file.path, 'img.png');

      await getApp().fileManager.trashFile(file);

      expect(component.get('assets/img.png')).toBeNull();
      expect(component.size).toBe(0);
    });

    it('should prune every record under a deleted folder', async () => {
      await getApp().vault.createFolder('assets/sub');
      await getApp().vault.createBinary('assets/sub/a.png', new ArrayBuffer(1));
      component.set('assets/sub/a.png', 'first.png');
      component.set('assets/kept.png', 'kept.png');

      const folder = getApp().vault.getFolderByPath('assets/sub');
      if (!folder) {
        throw new Error('The folder was not created.');
      }
      await getApp().fileManager.trashFile(folder);

      expect(component.get('assets/sub/a.png')).toBeNull();
      expect(component.get('assets/kept.png')).toBe('kept.png');
    });
  });

  describe('persistence', () => {
    it('should publish shared records and read them back on the next load', async () => {
      component.set('assets/img.png', 'Pasted image 1.png');
      vi.advanceTimersByTime(SAVE_DEBOUNCE_IN_MILLISECONDS);
      await vi.runAllTimersAsync();

      await component.flush();
      expect(await getApp().vault.adapter.exists(STORE_FILE_PATH)).toBe(false);
      expect(await getApp().vault.adapter.exists('Plugin data/obsidian-custom-attachment-location/original-attachment-names-v1')).toBe(true);
      expect(await readStoreFile()).toStrictEqual({ names: { 'assets/img.png': 'Pasted image 1.png' }, version: 1 });

      const reloaded = await createComponent();
      expect(reloaded.get('assets/img.png')).toBe('Pasted image 1.png');
      reloaded.unload();
    });

    it('should save a pending change when it unloads', async () => {
      component.set('assets/img.png', 'img.png');
      component.unload();
      await vi.runAllTimersAsync();

      const reloaded = await createComponent();
      expect(reloaded.get('assets/img.png')).toBe('img.png');
      reloaded.unload();
    });

    it('should load nothing from a damaged file', async () => {
      const consoleErrorSpy = vi.spyOn(console, 'error').mockImplementation(() => undefined);
      await getApp().vault.adapter.write(STORE_FILE_PATH, '{ not json');

      const reloaded = await createComponent();

      expect(reloaded.size).toBe(0);
      expect(consoleErrorSpy).toHaveBeenCalledOnce();
      reloaded.unload();
    });

    it('should load nothing from a file of another shape', async () => {
      const consoleErrorSpy = vi.spyOn(console, 'error').mockImplementation(() => undefined);
      await getApp().vault.adapter.write(STORE_FILE_PATH, JSON.stringify(['assets/img.png']));

      const reloaded = await createComponent();

      expect(reloaded.size).toBe(0);
      expect(consoleErrorSpy).toHaveBeenCalledOnce();
      reloaded.unload();
    });

    it('should load nothing from a file holding no object', async () => {
      const consoleErrorSpy = vi.spyOn(console, 'error').mockImplementation(() => undefined);
      await getApp().vault.adapter.write(STORE_FILE_PATH, 'null');

      const reloaded = await createComponent();

      expect(reloaded.size).toBe(0);
      expect(consoleErrorSpy).toHaveBeenCalledOnce();
      reloaded.unload();
    });

    it('should not save again when a record is set to the name it already has', async () => {
      component.set('assets/img.png', 'img.png');
      await vi.runAllTimersAsync();
      const writeSpy = vi.spyOn(getApp().vault.adapter, 'write');

      component.set('assets/img.png', 'img.png');
      await vi.runAllTimersAsync();

      expect(writeSpy).not.toHaveBeenCalled();
    });

    it('should skip an entry whose name is not a string', async () => {
      await getApp().vault.adapter.write(STORE_FILE_PATH, JSON.stringify({ names: { 'a.png': 'a.png', 'b.png': 1 }, version: 1 }));

      const reloaded = await createComponent();

      expect(reloaded.getRecords().map((record) => record.path)).toStrictEqual(['a.png']);
      reloaded.unload();
    });
  });

  describe('shared persistence', () => {
    it('deletes the source-path observations 17.1.0 stored and keeps the names', async () => {
      component.set('assets/a.pdf', 'a.pdf');
      await component.flush();
      const local = await LocalDataStore.open({ pluginId: 'obsidian-custom-attachment-location', storeId: 'original-attachment-names-v1', vaultId: getApp().appId });
      const shared = await SharedDataStore.open({ adapter: getApp().vault.adapter, kind: 'last-write-wins', local, pluginId: 'obsidian-custom-attachment-location', storeId: 'original-attachment-names-v1' });
      await shared.setMany([
        ['source', { kind: 'source', originalPath: '/Downloads/a.pdf', path: 'assets/a.pdf', time: Date.now() }],
        ['source-edit', { kind: 'source-edit', originalPath: '/Downloads/b.pdf', path: 'assets/a.pdf', time: Date.now() }]
      ]);
      local.close();
      const reloaded = await createComponent();
      expect(reloaded.get('assets/a.pdf')).toBe('a.pdf');
      reloaded.unload();
      const reopenedLocal = await LocalDataStore.open({ pluginId: 'obsidian-custom-attachment-location', storeId: 'original-attachment-names-v1', vaultId: getApp().appId });
      const reopened = await SharedDataStore.open({ adapter: getApp().vault.adapter, kind: 'last-write-wins', local: reopenedLocal, pluginId: 'obsidian-custom-attachment-location', storeId: 'original-attachment-names-v1' });
      expect(reopened.get('source')).toBeUndefined();
      expect(reopened.get('source-edit')).toBeUndefined();
      reopenedLocal.close();
    });

    it('closes its local connection when the shared store cannot open', async () => {
      vi.spyOn(SharedDataStore, 'open').mockRejectedValueOnce(new Error('transport unavailable'));
      const close = vi.spyOn(LocalDataStore.prototype, 'close');
      await expect(createComponent()).rejects.toThrow('transport unavailable');
      // The consent fixture closes its connection, and the component's failed load closes both of its own.
      expect(close).toHaveBeenCalledTimes(3);
    });

    it('retries a load that timed out, so a busy vault does not stop the plugin', async () => {
      const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
      vi.spyOn(SharedDataStore, 'open').mockRejectedValueOnce(new Error(FILE_SYSTEM_TIMEOUT_MESSAGE));
      const creating = createComponent();
      await vi.waitFor(() => {
        expect(warn).toHaveBeenCalledOnce();
      });
      await vi.advanceTimersByTimeAsync(SAVE_DEBOUNCE_IN_MILLISECONDS);
      const created = await creating;
      created.set('assets/a.png', 'first.png');
      expect(created.get('assets/a.png')).toBe('first.png');
      created.unload();
    });

    it('retries the legacy store when reading it timed out, instead of calling it damaged', async () => {
      await getApp().vault.adapter.write(STORE_FILE_PATH, JSON.stringify({ names: { 'assets/legacy.png': 'arrival.png' }, version: 1 }));
      const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
      const error = vi.spyOn(console, 'error').mockImplementation(() => undefined);
      vi.stubGlobal('indexedDB', new IDBFactory());
      const read = getApp().vault.adapter.read.bind(getApp().vault.adapter);
      let hasTimedOut = false;
      vi.spyOn(getApp().vault.adapter, 'read').mockImplementation(async (path) => {
        if (path === STORE_FILE_PATH && !hasTimedOut) {
          hasTimedOut = true;
          throw new Error(FILE_SYSTEM_TIMEOUT_MESSAGE);
        }
        return await read(path);
      });
      const creating = createComponent();
      await vi.waitFor(() => {
        expect(warn).toHaveBeenCalledOnce();
      });
      await vi.advanceTimersByTimeAsync(SAVE_DEBOUNCE_IN_MILLISECONDS);
      const created = await creating;
      expect(created.get('assets/legacy.png')).toBe('arrival.png');
      expect(error).not.toHaveBeenCalled();
      created.unload();
    });

    it('touches no store from a foreground change after a failed load', async () => {
      vi.spyOn(SharedDataStore, 'open').mockRejectedValueOnce(new Error('transport unavailable'));
      const failed = new OriginalAttachmentNamesComponent({
        app: getApp(),
        consoleDebugComponent: strictProxy<ConsoleDebugComponent>({ consoleDebug }),
        pluginNoticeComponent: strictProxy<PluginNoticeComponent>({ showNotice }),
        pluginSettingsComponent: strictProxy<PluginSettingsComponent>({}),
        storeFilePath: STORE_FILE_PATH
      });
      await expect(failed.loadFromDisk()).rejects.toThrow('transport unavailable');
      // The suite's own component listens for the same document event.
      component.unload();
      await component.flush();
      failed.load();
      const get = vi.spyOn(LocalDataStore.prototype, 'get');
      const synchronize = vi.spyOn(SharedDataStore.prototype, 'synchronize');
      document.dispatchEvent(new Event('visibilitychange'));
      await vi.advanceTimersByTimeAsync(SAVE_DEBOUNCE_IN_MILLISECONDS);
      await failed.flush();
      expect(get).not.toHaveBeenCalled();
      expect(synchronize).not.toHaveBeenCalled();
      failed.unload();
      await failed.flush();
      expect(get).not.toHaveBeenCalled();
    });

    it('reads only the records the shared store gained since the last flush', async () => {
      component.set('assets/a.pdf', 'a.pdf');
      await component.flush();
      const readAll = vi.spyOn(SharedDataStore.prototype, 'entriesInTimeSlices');
      const readOne = vi.spyOn(SharedDataStore.prototype, 'get');
      await component.flush();
      expect(readOne).not.toHaveBeenCalled();
      component.set('assets/b.pdf', 'b.pdf');
      await component.flush();
      expect(readOne).toHaveBeenCalledOnce();
      expect(readAll).not.toHaveBeenCalled();
      expect(component.size).toBe(2);
    });

    it('touches no store when a record arrives after unload', async () => {
      component.set('assets/a.pdf', 'a.pdf');
      component.unload();
      await component.flush();
      const get = vi.spyOn(LocalDataStore.prototype, 'get');
      const publish = vi.spyOn(SharedDataStore.prototype, 'setMany');
      const synchronize = vi.spyOn(SharedDataStore.prototype, 'synchronize');
      component.set('assets/late.pdf', 'late.pdf');
      await vi.advanceTimersByTimeAsync(SAVE_DEBOUNCE_IN_MILLISECONDS);
      await component.flush();
      expect(get).not.toHaveBeenCalled();
      expect(publish).not.toHaveBeenCalled();
      expect(synchronize).not.toHaveBeenCalled();
      const reloaded = await createComponent();
      expect(reloaded.get('assets/a.pdf')).toBe('a.pdf');
      reloaded.unload();
    });

    it('touches no store after the browser closes its local connection while it is loaded', async () => {
      // A database of its own, so the upgrade below cannot reach the other tests' connections.
      vi.stubGlobal('indexedDB', new IDBFactory());
      try {
        const loaded = await createComponent();
        loaded.set('assets/a.pdf', 'a.pdf');
        await loaded.flush();
        // The suite's own component listens for the same document event.
        component.unload();
        await component.flush();
        const databaseName = `obsidian-lib:${JSON.stringify([getApp().appId, 'obsidian-custom-attachment-location', 'original-attachment-names-v1'])}`;
        // Another connection asking for a newer schema makes the browser raise `versionchange` on this one.
        const upgrade = indexedDB.open(databaseName, 2);
        await new Promise<void>((resolve, reject) => {
          upgrade.addEventListener('success', () => {
            upgrade.result.close();
            resolve();
          });
          upgrade.addEventListener('error', () => {
            reject(upgrade.error ?? new Error('The upgrade failed.'));
          });
        });
        const get = vi.spyOn(LocalDataStore.prototype, 'get');
        const publish = vi.spyOn(SharedDataStore.prototype, 'setMany');
        const synchronize = vi.spyOn(SharedDataStore.prototype, 'synchronize');
        const consoleErrorSpy = vi.spyOn(console, 'error');
        loaded.set('assets/late.pdf', 'late.pdf');
        document.dispatchEvent(new Event('visibilitychange'));
        await vi.advanceTimersByTimeAsync(SAVE_DEBOUNCE_IN_MILLISECONDS);
        await expect(loaded.flush()).resolves.toBeUndefined();
        expect(get).not.toHaveBeenCalled();
        expect(publish).not.toHaveBeenCalled();
        expect(synchronize).not.toHaveBeenCalled();
        expect(consoleErrorSpy).not.toHaveBeenCalled();
        loaded.unload();
        await loaded.flush();
        expect(consoleErrorSpy).not.toHaveBeenCalled();
      } finally {
        // The upgraded database would refuse every later open at version 1.
        vi.stubGlobal('indexedDB', new IDBFactory());
      }
    });

    it('serializes concurrent windows using the same device identity without losing either write', async () => {
      const other = await createComponent();
      component.set('assets/first.pdf', 'first.pdf');
      other.set('assets/second.pdf', 'second.pdf');
      await Promise.all([component.flush(), other.flush()]);
      await component.flush();
      await other.flush();
      expect(component.get('assets/second.pdf')).toBe('second.pdf');
      expect(other.get('assets/first.pdf')).toBe('first.pdf');
      other.unload();
    });

    it('syncs explicit name corrections without resurrecting a deleted path', async () => {
      component.set('assets/a.pdf', 'first.pdf');
      await component.flush();
      vi.stubGlobal('indexedDB', new IDBFactory());
      const other = await createComponent();
      other.set('assets/a.pdf', 'corrected.pdf');
      await other.flush();
      await component.flush();
      expect(component.get('assets/a.pdf')).toBe('corrected.pdf');
      other.forget(['assets/a.pdf']);
      await other.flush();
      await component.flush();
      expect(component.get('assets/a.pdf')).toBeNull();
      component.set('assets/a.pdf', 'new.pdf');
      await component.flush();
      await other.flush();
      expect(other.get('assets/a.pdf')).toBe('new.pdf');
      other.unload();
    });

    it('keeps migrated records forgotten when a new device imports the old JSON', async () => {
      const legacy = JSON.stringify({ names: { 'assets/a.pdf': 'a.pdf' }, version: 1 });
      await getApp().vault.adapter.write(STORE_FILE_PATH, legacy);
      const migrated = await createComponent();
      expect(migrated.get('assets/a.pdf')).toBe('a.pdf');
      migrated.forgetAll();
      await migrated.flush();
      vi.stubGlobal('indexedDB', new IDBFactory());
      const newDevice = await createComponent();
      expect(newDevice.get('assets/a.pdf')).toBeNull();
      expect(await getApp().vault.adapter.read(STORE_FILE_PATH)).toBe(legacy);
      migrated.unload();
      newDevice.unload();
    });

    it('compacts published history without turning transport deletion or rename into attachment records', async () => {
      for (let index = 0; index < 100; index++) {
        component.set(`assets/${String(index)}.pdf`, 'arrival.pdf');
      }
      const compact = vi.spyOn(SharedDataStore.prototype, 'compact');
      await component.flush();
      expect(compact).toHaveBeenCalledOnce();
      const publish = vi.spyOn(SharedDataStore.prototype, 'setMany');
      const transportPath = 'Plugin data/obsidian-custom-attachment-location/original-attachment-names-v1/devices/a/log-1.md';
      await getApp().vault.createFolder('Plugin data/obsidian-custom-attachment-location/original-attachment-names-v1/devices/a');
      const transport = await getApp().vault.create(transportPath, 'transport');
      await getApp().vault.rename(transport, transportPath.replace('log-1', 'log-2'));
      await getApp().fileManager.trashFile(transport);
      await component.flush();
      expect(publish).not.toHaveBeenCalled();
      const reloaded = await createComponent();
      expect(reloaded.size).toBe(100);
      expect(reloaded.get('assets/0.pdf')).toBe('arrival.pdf');
      reloaded.unload();
    });

    it('converges independent device replicas to the earliest arrival despite reversed publication', async () => {
      component.set('assets/a.png', 'first.png');
      vi.advanceTimersByTime(10);
      vi.stubGlobal('indexedDB', new IDBFactory());
      const other = await createComponent();
      other.set('assets/a.png', 'later.png');
      await other.flush();
      await component.flush();
      await other.flush();
      expect(component.get('assets/a.png')).toBe('first.png');
      expect(other.get('assets/a.png')).toBe('first.png');
      other.unload();
    });

    it('migrates once and never resurrects a forgotten record on another device', async () => {
      const legacy = JSON.stringify({ names: { 'assets/a.png': 'legacy.png' }, version: 1 });
      await getApp().vault.adapter.write(STORE_FILE_PATH, legacy);
      const migrated = await createComponent();
      expect(migrated.get('assets/a.png')).toBe('legacy.png');
      migrated.forget(['assets/a.png']);
      await migrated.flush();
      const reloaded = await createComponent();
      expect(reloaded.get('assets/a.png')).toBeNull();
      vi.stubGlobal('indexedDB', new IDBFactory());
      const newDevice = await createComponent();
      expect(newDevice.get('assets/a.png')).toBeNull();
      expect(await getApp().vault.adapter.read(STORE_FILE_PATH)).toBe(legacy);
      migrated.unload();
      reloaded.unload();
      newDevice.unload();
    });

    it('retries a failed publication without losing its pending record', async () => {
      component.set('assets/a.png', 'first.png');
      const publish = vi.spyOn(SharedDataStore.prototype, 'setMany').mockRejectedValueOnce(new Error('disk full'));
      await expect(component.flush()).rejects.toThrow('disk full');
      expect(component.get('assets/a.png')).toBe('first.png');
      await component.flush();
      expect(publish).toHaveBeenCalledTimes(2);
      const reloaded = await createComponent();
      expect(reloaded.get('assets/a.png')).toBe('first.png');
      reloaded.unload();
    });

    it('warns about a timed-out background publication and publishes it on the next synchronization', async () => {
      const warn = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
      const error = vi.spyOn(console, 'error').mockImplementation(() => undefined);
      const publish = vi.spyOn(SharedDataStore.prototype, 'setMany').mockRejectedValueOnce(
        new Error('publication failed', { cause: new Error('File system operation timed out.') })
      );
      component.set('assets/a.png', 'first.png');
      await vi.advanceTimersByTimeAsync(SAVE_DEBOUNCE_IN_MILLISECONDS);
      await vi.waitFor(() => {
        expect(warn).toHaveBeenCalledWith(expect.stringContaining('1 pending record(s)'), expect.any(Error));
      });
      expect(error).not.toHaveBeenCalled();
      document.dispatchEvent(new Event('visibilitychange'));
      await vi.advanceTimersByTimeAsync(SAVE_DEBOUNCE_IN_MILLISECONDS);
      await component.flush();
      expect(publish).toHaveBeenCalledTimes(2);
      const reloaded = await createComponent();
      expect(reloaded.get('assets/a.png')).toBe('first.png');
      reloaded.unload();
    });

    it('still reports a background publication failure other than a timeout', async () => {
      const asyncErrors: unknown[] = [];
      const handler = registerAsyncErrorEventHandler((asyncError) => {
        asyncErrors.push(asyncError);
      });
      try {
        vi.spyOn(SharedDataStore.prototype, 'setMany').mockRejectedValueOnce(new Error('disk full'));
        component.set('assets/a.png', 'first.png');
        await vi.advanceTimersByTimeAsync(SAVE_DEBOUNCE_IN_MILLISECONDS);
        await vi.waitFor(() => {
          expect(asyncErrors).toHaveLength(1);
        });
        expect(errorToString(asyncErrors[0])).toContain('disk full');
      } finally {
        handler.dispose();
        // The collector the test setup installs would fail this test for the very error it asserts.
        drainCollectedUnhandledAsyncErrors();
      }
    });

    it('preserves a synchronous import made while publication is in progress', async () => {
      component.set('assets/a.png', 'first.png');
      const firstFlush = component.flush();
      component.set('assets/b.png', 'second.png');
      await firstFlush;
      await component.flush();
      const reloaded = await createComponent();
      expect(reloaded.get('assets/a.png')).toBe('first.png');
      expect(reloaded.get('assets/b.png')).toBe('second.png');
      reloaded.unload();
    });

    it('ignores acknowledgement events and synchronizes journal events and foreground changes', async () => {
      const synchronize = vi.spyOn(SharedDataStore.prototype, 'synchronize');
      getApp().vault.trigger('raw', 'Plugin data/obsidian-custom-attachment-location/original-attachment-names-v1/devices/a/have.md');
      getApp().vault.trigger('raw', 'Plugin data/obsidian-custom-attachment-location/original-attachment-names-v1/devices/a');
      await vi.advanceTimersByTimeAsync(SAVE_DEBOUNCE_IN_MILLISECONDS);
      expect(synchronize).not.toHaveBeenCalled();
      vi.spyOn(document, 'visibilityState', 'get').mockReturnValueOnce('hidden');
      document.dispatchEvent(new Event('visibilitychange'));
      await vi.advanceTimersByTimeAsync(SAVE_DEBOUNCE_IN_MILLISECONDS);
      expect(synchronize).not.toHaveBeenCalled();
      getApp().vault.trigger('raw', 'Plugin data/obsidian-custom-attachment-location/original-attachment-names-v1/devices/a/log-1.md');
      await vi.advanceTimersByTimeAsync(SAVE_DEBOUNCE_IN_MILLISECONDS);
      await component.flush();
      expect(synchronize).toHaveBeenCalled();
      synchronize.mockClear();
      document.dispatchEvent(new Event('visibilitychange'));
      await vi.advanceTimersByTimeAsync(SAVE_DEBOUNCE_IN_MILLISECONDS);
      await component.flush();
      expect(synchronize).toHaveBeenCalled();
    });
  });

  describe('operations that touch no recorded name', () => {
    const MINUTE_IN_MILLISECONDS = 60_000;

    /**
     * Opens another device's component, and records the arrival of `assets/a.pdf` there as if it were some time ago.
     *
     * @returns The component, with the arrival not yet published.
     */
    async function createDeviceWithEarlierArrival(): Promise<OriginalAttachmentNamesComponent> {
      const now = Date.now();
      vi.stubGlobal('indexedDB', new IDBFactory());
      const other = await createComponent();
      vi.setSystemTime(now - MINUTE_IN_MILLISECONDS);
      other.set('assets/a.pdf', 'arrival.pdf');
      vi.setSystemTime(now);
      return other;
    }

    it('publishes none of them', async () => {
      const publish = vi.spyOn(SharedDataStore.prototype, 'setMany');
      const note = await getApp().vault.create('assets/note.md', '');
      await getApp().vault.rename(note, 'assets/renamed.md');
      await getApp().fileManager.trashFile(note);
      await getApp().vault.createFolder('assets/sub');
      await getApp().vault.rename(getApp().vault.getFolderByPath('assets/sub') ?? note, 'assets/moved');
      await component.flush();
      expect(publish).not.toHaveBeenCalled();
      component.set('assets/a.pdf', 'a.pdf');
      await component.flush();
      expect(publish).toHaveBeenCalledOnce();
      expect(publish.mock.calls[0]?.[0]).toHaveLength(1);
    });

    it('publishes a rename once, when an older arrival is delivered after a restart', async () => {
      const file = await getApp().vault.createBinary('assets/a.pdf', new ArrayBuffer(1));
      await getApp().vault.rename(file, 'assets/b.pdf');
      component.unload();
      await component.flush();
      const deviceFactory = indexedDB;
      const other = await createDeviceWithEarlierArrival();
      await other.flush();
      expect(other.get('assets/a.pdf')).toBe('arrival.pdf');

      vi.stubGlobal('indexedDB', deviceFactory);
      const restarted = await createComponent();
      expect(restarted.get('assets/b.pdf')).toBe('arrival.pdf');
      await restarted.flush();
      await other.flush();
      expect(other.getRecords().map((record) => record.path)).toStrictEqual(['assets/b.pdf']);

      restarted.unload();
      await restarted.flush();
      const restartedAgain = await createComponent();
      const publish = vi.spyOn(SharedDataStore.prototype, 'setMany');
      await restartedAgain.flush();
      expect(publish).not.toHaveBeenCalled();
      restartedAgain.unload();
      other.unload();
    });

    it('publishes a removal when an older arrival is delivered while it runs', async () => {
      const file = await getApp().vault.createBinary('assets/a.pdf', new ArrayBuffer(1));
      await getApp().fileManager.trashFile(file);
      await component.flush();
      const other = await createDeviceWithEarlierArrival();
      await other.flush();
      await component.flush();
      expect(component.get('assets/a.pdf')).toBeNull();
      await component.flush();
      await other.flush();
      expect(other.get('assets/a.pdf')).toBeNull();
      other.unload();
    });

    it('follows several renames made in the same millisecond, in their order', async () => {
      const file = await getApp().vault.createBinary('assets/a.pdf', new ArrayBuffer(1));
      for (const name of ['b', 'c', 'd', 'e', 'f', 'g']) {
        await getApp().vault.rename(file, `assets/${name}.pdf`);
      }
      const other = await createDeviceWithEarlierArrival();
      await other.flush();
      await component.flush();
      expect(component.getRecords().map((record) => record.path)).toStrictEqual(['assets/g.pdf']);
      other.unload();
    });

    it('takes no name from a file that another device adds later, when a shared record is dated in the future', async () => {
      const now = Date.now();
      vi.setSystemTime(now + MINUTE_IN_MILLISECONDS);
      component.set('assets/future.pdf', 'future.pdf');
      await component.flush();
      vi.setSystemTime(now);
      for (let index = 0; index < 3; index++) {
        const file = await getApp().vault.createBinary('assets/a.pdf', new ArrayBuffer(1));
        await getApp().fileManager.trashFile(file);
      }
      vi.stubGlobal('indexedDB', new IDBFactory());
      const other = await createComponent();
      other.set('assets/a.pdf', 'new.pdf');
      await other.flush();
      await component.flush();
      expect(component.get('assets/a.pdf')).toBe('new.pdf');
      other.unload();
    });

    it('publishes a rename the vault reported before the names were loaded', async () => {
      const file = await getApp().vault.createBinary('assets/a.pdf', new ArrayBuffer(1));
      component.set('assets/a.pdf', 'arrival.pdf');
      component.unload();
      await component.flush();
      vi.advanceTimersByTime(1);
      const restarted = new OriginalAttachmentNamesComponent({
        app: getApp(),
        consoleDebugComponent: strictProxy<ConsoleDebugComponent>({ consoleDebug }),
        pluginNoticeComponent: strictProxy<PluginNoticeComponent>({ showNotice }),
        pluginSettingsComponent: strictProxy<PluginSettingsComponent>({}),
        storeFilePath: STORE_FILE_PATH
      });
      restarted.load();
      await getApp().vault.rename(file, 'assets/b.pdf');
      await restarted.loadFromDisk();
      await restarted.flush();
      restarted.unload();
      vi.stubGlobal('indexedDB', new IDBFactory());
      const other = await createComponent();
      expect(other.getRecords().map((record) => record.path)).toStrictEqual(['assets/b.pdf']);
      other.unload();
    });
  });

  describe('reportUnknown', () => {
    it('should remember the current name and warn ONCE for every unknown name of one operation', async () => {
      await getApp().vault.createBinary('assets/a.png', new ArrayBuffer(1));
      await getApp().vault.createBinary('assets/b.png', new ArrayBuffer(1));

      component.reportUnknown({ actionContext: ActionContext.CollectAttachments, currentFileName: 'a.png', path: 'assets/a.png' });
      component.reportUnknown({ actionContext: ActionContext.CollectAttachments, currentFileName: 'b.png', path: 'assets/b.png' });
      component.reportUnknown({ actionContext: ActionContext.CollectAttachments, currentFileName: 'a.png', path: 'assets/a.png' });
      expect(showNotice).not.toHaveBeenCalled();

      vi.advanceTimersByTime(WARNING_DEBOUNCE_IN_MILLISECONDS);

      expect(showNotice).toHaveBeenCalledOnce();
      const message = showNotice.mock.calls[0]?.[0];
      expect(message).toBeInstanceOf(DocumentFragment);
      expect((message as DocumentFragment).textContent).toContain('the original name of 2 attachment(s) is unknown');
      expect(component.get('assets/a.png')).toBe('a.png');
      expect(component.get('assets/b.png')).toBe('b.png');
      expect(consoleDebug).toHaveBeenCalledTimes(3);
    });

    it('should list the paths behind Details', async () => {
      component.reportUnknown({ actionContext: ActionContext.CollectAttachments, currentFileName: 'b.png', path: 'assets/b.png' });
      component.reportUnknown({ actionContext: ActionContext.CollectAttachments, currentFileName: 'a.png', path: 'assets/a.png' });
      vi.advanceTimersByTime(WARNING_DEBOUNCE_IN_MILLISECONDS);
      const button = showNotice.mock.calls[0]?.[1]?.buttons?.[0];
      expect(button?.shouldHideNotice).toBe(false);
      await button?.onClick();

      expect(mockAlert).toHaveBeenCalledOnce();
      const alertMessage = mockAlert.mock.calls[0]?.[0].message as DocumentFragment;
      expect([...alertMessage.querySelectorAll('li')].map((listItem) => listItem.textContent)).toStrictEqual(['assets/a.png', 'assets/b.png']);
    });

    it('should start a new warning for the next operation', () => {
      component.reportUnknown({ actionContext: ActionContext.CollectAttachments, currentFileName: 'a.png', path: 'assets/a.png' });
      vi.advanceTimersByTime(WARNING_DEBOUNCE_IN_MILLISECONDS);
      component.reportUnknown({ actionContext: ActionContext.RenameNote, currentFileName: 'b.png', path: 'assets/b.png' });
      vi.advanceTimersByTime(WARNING_DEBOUNCE_IN_MILLISECONDS);

      expect(showNotice).toHaveBeenCalledTimes(2);
      expect((showNotice.mock.calls[1]?.[0] as DocumentFragment).textContent).toContain('the original name of 1 attachment(s) is unknown');
    });

    it('should remember the name but stay quiet when the warning is turned off', () => {
      isWarningEnabled = false;

      component.reportUnknown({ actionContext: ActionContext.CollectAttachments, currentFileName: 'a.png', path: 'assets/a.png' });
      vi.advanceTimersByTime(WARNING_DEBOUNCE_IN_MILLISECONDS);

      expect(showNotice).not.toHaveBeenCalled();
      expect(component.get('assets/a.png')).toBe('a.png');
      expect(consoleDebug).toHaveBeenCalledOnce();
    });

    it('should neither remember nor warn for a read through the published API', () => {
      component.reportUnknown({ actionContext: ActionContext.ReadApi, currentFileName: 'a.png', path: 'assets/a.png' });
      vi.advanceTimersByTime(WARNING_DEBOUNCE_IN_MILLISECONDS);

      expect(showNotice).not.toHaveBeenCalled();
      expect(component.get('assets/a.png')).toBeNull();
      expect(consoleDebug).toHaveBeenCalledOnce();
    });

    it('should keep a record that already exists', () => {
      component.set('assets/a.png', 'arrived.png');

      component.reportUnknown({ actionContext: ActionContext.CollectAttachments, currentFileName: 'a.png', path: 'assets/a.png' });

      expect(component.get('assets/a.png')).toBe('arrived.png');
    });
  });

  describe('forget and prune', () => {
    it('should prune the records whose file no longer exists and keep the live ones', async () => {
      await getApp().vault.createBinary('assets/live.png', new ArrayBuffer(1));
      component.set('assets/live.png', 'live.png');
      component.set('assets/gone.png', 'gone.png');

      const removed = component.prune();

      expect(removed).toStrictEqual([{ isMissing: true, originalFileName: 'gone.png', path: 'assets/gone.png' }]);
      expect(component.get('assets/live.png')).toBe('live.png');
      expect(component.get('assets/gone.png')).toBeNull();
    });

    it('should forget every record', () => {
      component.set('assets/a.png', 'a.png');
      component.set('assets/b.png', 'b.png');

      expect(component.forgetAll()).toBe(2);
      expect(component.size).toBe(0);
      expect(component.forgetAll()).toBe(0);
    });

    it('should forget only the named records', () => {
      component.set('assets/a.png', 'a.png');
      component.set('assets/b.png', 'b.png');

      expect(component.forget(['assets/a.png', 'assets/unknown.png'])).toBe(1);
      expect(component.get('assets/a.png')).toBeNull();
      expect(component.get('assets/b.png')).toBe('b.png');
    });

    it('should list the records sorted by path, flagging the missing ones', async () => {
      await getApp().vault.createBinary('assets/b.png', new ArrayBuffer(1));
      component.set('assets/b.png', 'second.png');
      component.set('assets/a.png', 'first.png');

      expect(component.getRecords()).toStrictEqual([
        { isMissing: true, originalFileName: 'first.png', path: 'assets/a.png' },
        { isMissing: false, originalFileName: 'second.png', path: 'assets/b.png' }
      ]);
    });
  });
});
