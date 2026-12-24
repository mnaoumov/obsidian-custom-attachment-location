import type { ChangelogNoticeBatchEntry } from '@mnaoumov/obsidian-lib/changelog-notice-batch';
import type { ReleaseNotesComponent } from '@mnaoumov/obsidian-lib/components/release-notes-component';
import type {
  App as AppOriginal,
  PluginManifest
} from 'obsidian';

import { queueChangelogNotice } from '@mnaoumov/obsidian-lib/changelog-notice-batch';
import { initI18N } from '@mnaoumov/obsidian-lib/i18n/i18n';
import { alert } from '@mnaoumov/obsidian-lib/modals/alert';
import {
  noop,
  noopAsync
} from '@mnaoumov/typescript-lib/function';
import { castTo } from '@mnaoumov/typescript-lib/object-utils';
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

import type { PluginSettingsComponent } from './settings/plugin-settings-component.ts';
import type { PluginSettings } from './settings/plugin-settings.ts';

import { translationsMap } from './i18n/locales/translations-map.ts';
import { createReleaseNotesComponent } from './release-notes-component.ts';

interface FirstInstallHolder {
  // eslint-disable-next-line typescript-dev-toolkit/readonly-interface-members -- This member is reassigned by settings editors or mutable test fixtures.
  isFirstInstall: boolean;
}

interface LayoutReadyTrigger {
  readonly setLayoutReady__: () => void;
}

interface OpenedReleaseNotes {
  readonly headings: (null | string)[];
  readonly text: string;
  readonly title: DocumentFragment;
}

interface StartOptions {
  readonly isFirstInstall?: boolean;
  readonly manifest?: PluginManifest;
}

interface TestContext {
  readonly app: AppOriginal;
  readonly editAndSave: ReturnType<typeof vi.fn>;
  readonly pluginSettingsComponent: PluginSettingsComponent;
  readonly settings: PluginSettings;
}

vi.mock('@mnaoumov/obsidian-lib/modals/alert', () => ({
  alert: vi.fn(() => noopAsync())
}));

vi.mock('@mnaoumov/obsidian-lib/changelog-notice-batch', () => ({
  queueChangelogNotice: vi.fn(() => noop)
}));

const mockAlert = vi.mocked(alert);
const mockQueueChangelogNotice = vi.mocked(queueChangelogNotice);

const PLUGIN_VERSION = '17.7.0';
const MANIFEST = strictProxy<PluginManifest>({
  // eslint-disable-next-line unicorn/name-replacements -- `dir` is an Obsidian `PluginManifest` member name.
  dir: 'plugins/custom-attachment-location',
  id: 'obsidian-custom-attachment-location',
  name: 'Custom Attachment Location',
  version: PLUGIN_VERSION
});

let context: TestContext;
const loadedComponents: ReleaseNotesComponent[] = [];

beforeAll(async () => {
  await initI18N(translationsMap);
});

describe('createReleaseNotesComponent', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.useFakeTimers();

    const settings = strictProxy<PluginSettings>({ version: '' });
    const editAndSave = vi.fn((editor: (settings: PluginSettings) => void): Promise<void> => {
      editor(settings);
      return noopAsync();
    });
    const pluginSettingsComponent = strictProxy<PluginSettingsComponent>({
      editAndSave,
      getLibraryRecordValue: vi.fn(() => undefined),
      isFirstInstall: false,
      settings,
      whenLoadedFromFile: vi.fn((): Promise<void> => noopAsync())
    });

    context = {
      app: App.createConfigured__().asOriginalType__(),
      editAndSave,
      pluginSettingsComponent,
      settings
    };
  });

  afterEach(() => {
    for (const component of loadedComponents) {
      component.unload();
    }
    loadedComponents.length = 0;
    vi.useRealTimers();
  });

  it('should announce nothing on a fresh install, and record the current version', async () => {
    await startWithStoredVersion('', { isFirstInstall: true });

    expect(mockQueueChangelogNotice).not.toHaveBeenCalled();
    expect(context.settings.version).toBe(PLUGIN_VERSION);
  });

  it('should announce only the settings reset when existing settings carry no version, which is what a reset leaves', async () => {
    await startWithStoredVersion('');

    const { headings, text } = await openReleaseNotes();
    expect(headings).toEqual(['17.7.0']);
    expect(text).toContain('Your settings may have been reset to their defaults. Please check them.');
    expect(text).toContain('look at Follow Obsidian attachment location first');
    expect(text).toContain('Recovery copies');
    expect(context.settings.version).toBe(PLUGIN_VERSION);
  });

  it('should announce the settings reset to a user of the release before the fix', async () => {
    await startWithStoredVersion('17.6.2');

    const { headings } = await openReleaseNotes();
    expect(headings).toEqual(['17.7.0']);
  });

  it('should announce nothing when no note is newer than the stored version, and still record the current version', async () => {
    await startWithStoredVersion(PLUGIN_VERSION);

    expect(mockQueueChangelogNotice).not.toHaveBeenCalled();
    expect(context.editAndSave).toHaveBeenCalledOnce();
  });

  it('should announce the notes newer than the stored version, and open them only when asked, newest first', async () => {
    await startWithStoredVersion('9.2.0');

    expect(mockQueueChangelogNotice).toHaveBeenCalledOnce();
    expect(mockAlert).not.toHaveBeenCalled();
    const { headings, title } = await openReleaseNotes();
    expect(title.textContent).toBe('Custom Attachment Location release notes');
    // The library renders the plugin name as code.
    expect(title.querySelector('code')?.textContent).toBe('Custom Attachment Location');
    expect(headings).toEqual(['17.7.0', '11.0.0', '10.0.0', '9.16.0']);
    expect(context.settings.version).toBe(PLUGIN_VERSION);
  });

  it('should warn about a stored version newer than the plugin, show no notes, and leave the stored version alone', async () => {
    await startWithStoredVersion('99.0.0');

    expect(mockAlert).toHaveBeenCalledOnce();
    const params = mockAlert.mock.lastCall?.[0];
    expect(params?.title).toBe('Custom Attachment Location version mismatch');
    const message = castTo<DocumentFragment>(params?.message);
    expect(message.textContent).toContain('plugins/custom-attachment-location/data.json');
    expect(message.textContent).toContain('99.0.0');
    expect(message.querySelectorAll('h3')).toHaveLength(0);
    expect(context.editAndSave).not.toHaveBeenCalled();
    expect(context.settings.version).toBe('99.0.0');
  });

  it('should name the settings file alone when the manifest names no plugin directory', async () => {
    // eslint-disable-next-line unicorn/name-replacements -- `dir` is an Obsidian `PluginManifest` member name.
    await startWithStoredVersion('99.0.0', { manifest: castTo<PluginManifest>({ ...MANIFEST, dir: undefined }) });

    expect(castTo<DocumentFragment>(mockAlert.mock.lastCall?.[0].message).textContent).toContain('Your settings file /data.json has version 99.0.0');
  });
});

async function openReleaseNotes(): Promise<OpenedReleaseNotes> {
  const announcement: ChangelogNoticeBatchEntry | undefined = mockQueueChangelogNotice.mock.lastCall?.[0];
  if (!announcement) {
    throw new Error('No release note was announced.');
  }
  await announcement.openChangelog();
  const params = mockAlert.mock.lastCall?.[0];
  const message = castTo<DocumentFragment>(params?.message);
  return {
    headings: Array.from(message.querySelectorAll('h3, summary'), (heading) => heading.textContent),
    text: message.textContent,
    title: castTo<DocumentFragment>(params?.title)
  };
}

async function startWithStoredVersion(storedVersion: string, options: StartOptions = {}): Promise<void> {
  const { isFirstInstall = false, manifest = MANIFEST } = options;
  context.settings.version = storedVersion;
  castTo<FirstInstallHolder>(context.pluginSettingsComponent).isFirstInstall = isFirstInstall;
  const component = createReleaseNotesComponent({
    app: context.app,
    gitHubRepo: 'mnaoumov/obsidian-custom-attachment-location',
    manifest,
    pluginSettingsComponent: context.pluginSettingsComponent
  });
  loadedComponents.push(component);
  component.load();
  castTo<LayoutReadyTrigger>(context.app.workspace).setLayoutReady__();
  await vi.runAllTimersAsync();
}
