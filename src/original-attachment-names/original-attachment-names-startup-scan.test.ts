/*
 * Start-up must not walk the vault for a feature the device has turned off.
 *
 * Original-name synchronization is off on most devices, and a walk of the whole vault (`adapter.list` folder by
 * folder, or an enumeration of every file) at each start is what a sync-off device paid for a moved-anchor search
 * it never needed (pull request #113: 3.8 s of a 7.3 s start on a 2,559-file vault). These tests count every such
 * walk across `loadFromDisk` and the layout-ready reconciliation of the exclusion component, for every branch of the
 * anchor resolution: a stored anchor that is still there or gone, an undecided device with or without history in
 * the vault, each with synchronization off and on. Sync-on cases and `setSyncEnabled(true)` are the positive
 * controls: they prove the counter sees a walk when one happens.
 */
import type { ConsoleDebugComponent } from '@mnaoumov/obsidian-lib/components/console-debug-component';
import type { PluginNoticeComponent } from '@mnaoumov/obsidian-lib/components/plugin-notice-component';

import { LocalDataStore } from '@mnaoumov/obsidian-lib/data-stores/local-data-store';
import { SharedDataStore } from '@mnaoumov/obsidian-lib/data-stores/shared-data-store';
import { initI18N } from '@mnaoumov/obsidian-lib/i18n/i18n';
import { AsyncEvents } from '@mnaoumov/typescript-lib/async-events';
import { castTo } from '@mnaoumov/typescript-lib/object-utils';
import { waitForAllAsyncOperations } from '@mnaoumov/typescript-test-toolkit/async-operation-tracking';
import { strictProxy } from '@mnaoumov/typescript-test-toolkit/strict-proxy';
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

import { translationsMap } from '../i18n/locales/translations-map.ts';
import { PluginSettings } from '../settings/plugin-settings.ts';
import { OriginalAttachmentNamesComponent } from './original-attachment-names-component.ts';
import { PluginDataFolderExclusionComponent } from './plugin-data-folder-exclusion-component.ts';
import {
  DEFAULT_PLUGIN_DATA_FOLDER,
  LEGACY_PLUGIN_DATA_FOLDER
} from './plugin-data-folder.ts';

interface VaultWalks {
  /**
   * Every enumeration of the whole vault index's files.
   */
  readonly fileEnumerations: number;
  /**
   * Every `adapter.list` call outside the store's own folders: a step of a walk through the vault.
   */
  readonly foreignListedFolders: string[];
  /**
   * Every `adapter.list` call.
   */
  readonly listedFolders: string[];
}

const PLUGIN_ID = 'obsidian-custom-attachment-location';
const STORE_ID = 'original-attachment-names-v1';
const STORE_PATH_SEGMENT = `/${PLUGIN_ID}`;
const DEFAULT_ROOT = `${DEFAULT_PLUGIN_DATA_FOLDER}/${PLUGIN_ID}/${STORE_ID}`;
const MOVED_LEGACY = `!Meta/${LEGACY_PLUGIN_DATA_FOLDER}`;
const MOVED_LEGACY_ROOT = `${MOVED_LEGACY}/${PLUGIN_ID}/${STORE_ID}`;

let mockApp: App;
let app: ReturnType<App['asOriginalType__']>;
let settings: PluginSettings;
let components: OriginalAttachmentNamesComponent[];

/**
 * Counts the walks `action` makes through the vault.
 *
 * @param action - What to measure.
 * @returns The walks.
 */
async function countVaultWalks(action: () => Promise<unknown>): Promise<VaultWalks> {
  const listedFolders: string[] = [];
  const originalList = app.vault.adapter.list.bind(app.vault.adapter);
  const list = vi.spyOn(app.vault.adapter, 'list').mockImplementation((path) => {
    listedFolders.push(path);
    return originalList(path);
  });
  const enumerations = [
    vi.spyOn(app.vault, 'getFiles'),
    vi.spyOn(app.vault, 'getAllLoadedFiles'),
    vi.spyOn(app.vault, 'getMarkdownFiles')
  ];
  try {
    await action();
  } finally {
    list.mockRestore();
  }
  const fileEnumerations = enumerations.reduce((sum, spy) => sum + spy.mock.calls.length, 0);
  for (const spy of enumerations) {
    spy.mockRestore();
  }
  return {
    fileEnumerations,
    foreignListedFolders: listedFolders.filter((path) => !path.includes(STORE_PATH_SEGMENT)),
    listedFolders
  };
}

async function createComponent(): Promise<OriginalAttachmentNamesComponent> {
  const component = new OriginalAttachmentNamesComponent({
    app,
    consoleDebugComponent: strictProxy<ConsoleDebugComponent>({ consoleDebug: vi.fn() }),
    pluginNoticeComponent: strictProxy<PluginNoticeComponent>({ showNotice: vi.fn() }),
    pluginSettingsComponent: strictProxy<PluginSettingsComponent>({ settings }),
    storeFilePath: 'plugin-folder/original-attachment-names.json'
  });
  await component.loadFromDisk();
  component.load();
  components.push(component);
  return component;
}

async function disableSync(): Promise<void> {
  const component = await createComponent();
  await component.setSyncEnabled(false);
}

async function fillVault(): Promise<void> {
  // Enough folders that a walk is unmistakable.
  for (const folder of ['Notes', 'Notes/Daily', 'Projects', 'Projects/Alpha', 'Archive']) {
    await app.vault.createFolder(folder);
    await app.vault.create(`${folder}/note.md`, '');
  }
}

async function publishOtherDeviceHistory(folderPath: string): Promise<void> {
  // Another device's history, synchronized into this vault: a different IndexedDB, so this device stays undecided.
  const local = await LocalDataStore.open({ pluginId: PLUGIN_ID, storeId: STORE_ID, vaultId: `${app.appId}-other-device` });
  const shared = await SharedDataStore.open({
    adapter: app.vault.adapter,
    folder: folderPath,
    kind: 'last-write-wins',
    local,
    pluginId: PLUGIN_ID,
    storeId: STORE_ID
  });
  await shared.set('other-alpha', { fileName: 'arrival.pdf', kind: 'arrival', path: 'assets/alpha.pdf', time: 1 });
  local.close();
}

async function publishOwnLegacyHistory(): Promise<void> {
  // The replica stays in this IndexedDB, so the next component is the device that wrote it, under an earlier version.
  const local = await LocalDataStore.open({ pluginId: PLUGIN_ID, storeId: STORE_ID, vaultId: app.appId });
  const shared = await SharedDataStore.open({ adapter: app.vault.adapter, kind: 'last-write-wins', local, pluginId: PLUGIN_ID, storeId: STORE_ID });
  await shared.set('legacy-alpha', { fileName: 'arrival.pdf', kind: 'arrival', path: 'assets/alpha.pdf', time: 1 });
  local.close();
}

beforeAll(async () => {
  await initI18N(translationsMap);
});

beforeEach(async () => {
  mockApp = App.createConfigured__();
  app = mockApp.asOriginalType__();
  settings = new PluginSettings();
  components = [];
  await fillVault();
});

afterEach(async () => {
  vi.restoreAllMocks();
  for (const component of components) {
    await component.flush();
    component.unload();
    await waitForAllAsyncOperations();
  }
});

describe('start-up with original-name synchronization off', () => {
  it('lists nothing and enumerates no files on a fresh device', async () => {
    const walks = await countVaultWalks(createComponent);

    expect(walks).toEqual({ fileEnumerations: 0, foreignListedFolders: [], listedFolders: [] });
  });

  it('lists nothing and enumerates no files on an undecided device whose vault holds another device\'s history in the default folder', async () => {
    await publishOtherDeviceHistory(DEFAULT_PLUGIN_DATA_FOLDER);

    const walks = await countVaultWalks(createComponent);

    expect(walks).toEqual({ fileEnumerations: 0, foreignListedFolders: [], listedFolders: [] });
  });

  it('lists nothing and enumerates no files on an undecided device whose vault holds history moved out of the default folders', async () => {
    await publishOtherDeviceHistory(MOVED_LEGACY);

    const walks = await countVaultWalks(createComponent);

    expect(walks).toEqual({ fileEnumerations: 0, foreignListedFolders: [], listedFolders: [] });
  });

  it('lists nothing and enumerates no files when the stored anchor is still there', async () => {
    await publishOwnLegacyHistory();
    await disableSync();

    const walks = await countVaultWalks(createComponent);

    expect(walks).toEqual({ fileEnumerations: 0, foreignListedFolders: [], listedFolders: [] });
  });

  it('lists nothing and enumerates no files when the stored anchor\'s folder was removed (#113)', async () => {
    await publishOwnLegacyHistory();
    await disableSync();
    await app.vault.adapter.rmdir(LEGACY_PLUGIN_DATA_FOLDER, true);

    const walks = await countVaultWalks(createComponent);

    expect(walks).toEqual({ fileEnumerations: 0, foreignListedFolders: [], listedFolders: [] });
  });

  it('lists nothing and enumerates no files on a second start after the anchor\'s folder was removed', async () => {
    await publishOwnLegacyHistory();
    await disableSync();
    await app.vault.adapter.rmdir(LEGACY_PLUGIN_DATA_FOLDER, true);
    await createComponent();

    const walks = await countVaultWalks(createComponent);

    expect(walks).toEqual({ fileEnumerations: 0, foreignListedFolders: [], listedFolders: [] });
  });

  it('walks nothing in the layout-ready reconciliation once the store folders are gone', async () => {
    await publishOwnLegacyHistory();
    await disableSync();
    await app.vault.adapter.rmdir(LEGACY_PLUGIN_DATA_FOLDER, true);
    const originalAttachmentNamesComponent = await createComponent();
    const events = new AsyncEvents();
    const exclusion = new PluginDataFolderExclusionComponent({
      app,
      originalAttachmentNamesComponent,
      pluginSettingsComponent: strictProxy<PluginSettingsComponent>({
        on: castTo<PluginSettingsComponent['on']>(events.on.bind(events)),
        settings
      })
    });

    const walks = await countVaultWalks(() => exclusion.reconcile());
    exclusion.unload();

    expect(walks).toEqual({ fileEnumerations: 0, foreignListedFolders: [], listedFolders: [] });
  });

  it('walks the vault when synchronization is turned on, which is when the anchor is fixed', async () => {
    const component = await createComponent();

    const walks = await countVaultWalks(() => component.setSyncEnabled(true));

    expect(walks.foreignListedFolders).toContain('');
  });
});

describe('start-up with original-name synchronization on', () => {
  it('lists only the store\'s own folders when the stored anchor is still there', async () => {
    await publishOwnLegacyHistory();

    const walks = await countVaultWalks(createComponent);

    expect(walks.fileEnumerations).toBe(0);
    expect(walks.foreignListedFolders).toEqual([]);
  });

  it('lists only the store\'s own folders on a device anchored at the default folder', async () => {
    const component = await createComponent();
    await component.setSyncEnabled(true);
    component.set('assets/alpha.pdf', 'arrival.pdf');
    await component.flush();
    expect(component.transportRoots).toContain(DEFAULT_ROOT);

    const walks = await countVaultWalks(createComponent);

    expect(walks.fileEnumerations).toBe(0);
    expect(walks.foreignListedFolders).toEqual([]);
  });

  it('walks the vault when the stored anchor\'s folder is gone, because it is about to write there', async () => {
    await publishOwnLegacyHistory();
    await app.vault.adapter.mkdir('!Meta');
    await app.vault.adapter.rename(LEGACY_PLUGIN_DATA_FOLDER, MOVED_LEGACY);
    let component: OriginalAttachmentNamesComponent | undefined;

    const walks = await countVaultWalks(async () => {
      component = await createComponent();
    });

    expect(walks.foreignListedFolders).toContain('');
    expect(component?.transportRoots).toContain(MOVED_LEGACY_ROOT);
  });
});
