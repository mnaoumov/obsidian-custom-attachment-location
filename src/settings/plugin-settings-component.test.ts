import type { DataHandler } from '@mnaoumov/obsidian-lib/data-handler';
import type { PathOrAbstractFile } from '@mnaoumov/obsidian-lib/file-system';
import type { PluginEventSource } from '@mnaoumov/obsidian-lib/plugin/plugin-event-source';
import type { AsyncEventRef } from '@mnaoumov/typescript-lib/async-events';

import { initI18N } from '@mnaoumov/obsidian-lib/i18n/i18n';
import { getRecommendedSettingsPreset } from '@mnaoumov/obsidian-lib/settings-presets';
import { EmptyFolderBehavior } from '@mnaoumov/obsidian-lib/vault';
import { noopAsync } from '@mnaoumov/typescript-lib/function';
import { ensureNonNullable } from '@mnaoumov/typescript-lib/type-guards';
import { ValueWrapper } from '@mnaoumov/typescript-lib/value-wrapper';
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

import type { HandedOverSettingsComponent } from '../advanced-rename-and-delete-handler/handed-over-settings-component.ts';

import { CUSTOM_TOKENS_DOCUMENTATION_URL } from '../documentation-links.ts';
import { translationsMap } from '../i18n/locales/translations-map.ts';
import { Substitutions } from '../tokens/substitutions.ts';
import { TokenValidator } from '../tokens/token-validator.ts';
import { PluginSettingsComponent } from './plugin-settings-component.ts';
import {
  AttachmentRenameMode,
  CollectAttachmentUsedByMultipleNotesMode,
  ConvertImagesToJpegMode,
  PluginSettings,
  RenameAttachmentsCreatedByOtherPluginsMode
} from './plugin-settings.ts';

vi.mock('@mnaoumov/typescript-lib/error', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@mnaoumov/typescript-lib/error')>()),
  printError: vi.fn<(error: unknown) => void>()
}));

class JsonDataHandler implements DataHandler {
  public saveCount = 0;
  private json: string | undefined;

  public constructor(data: unknown) {
    this.json = JSON.stringify(data);
  }

  public async loadData(): Promise<unknown> {
    await noopAsync();
    return this.json === undefined ? undefined : JSON.parse(this.json);
  }

  public async saveData(data: unknown): Promise<void> {
    this.saveCount++;
    this.json = JSON.stringify(data);
    await noopAsync();
  }
}

class MockDataHandler implements DataHandler {
  private data: unknown;

  public constructor(data: unknown = {}) {
    this.data = data;
  }

  public async loadData(): Promise<unknown> {
    await noopAsync();
    return this.data;
  }

  public async saveData(data: unknown): Promise<void> {
    this.data = data;
    await noopAsync();
  }
}

async function createComponent(data: unknown = {}): Promise<PluginSettingsComponent> {
  return await createComponentWithDataHandler(new MockDataHandler(data));
}

async function createComponentWithDataHandler(dataHandler: DataHandler): Promise<PluginSettingsComponent> {
  const app = App.createConfigured__().asOriginalType__();
  const validatorWrapper = ValueWrapper.unset<TokenValidator>();
  const component = new PluginSettingsComponent({
    app,
    dataHandler,
    handedOverSettingsComponent: strictProxy<HandedOverSettingsComponent>({
      isTreatedAsAttachment: (path) => path.endsWith('.excalidraw.md')
    }),
    pluginEventSource: strictPluginEventSource(),
    validatorWrapper
  });
  validatorWrapper.value = new TokenValidator({
    app,
    pluginSettingsComponent: component
  });
  await component.loadWithPromises();
  return component;

  function strictPluginEventSource(): PluginEventSource {
    return strictProxy<PluginEventSource>({
      on: (): AsyncEventRef => strictProxy<AsyncEventRef>({})
    });
  }
}

function createSettings(): PluginSettings {
  return new PluginSettings();
}

beforeAll(async () => {
  await initI18N(translationsMap);
});

beforeEach(() => {
  vi.useRealTimers();
});

// Validation registers the custom tokens it validates, and the registry is global.
afterEach(() => {
  Substitutions.registerCustomTokens('');
});

describe('PluginSettingsComponent', () => {
  describe('loadFromFile', () => {
    // A user who never saves a setting used to have no data.json at all, so a later default change moved
    // them silently: that is what 13.0.0's shouldFollowObsidianAttachmentLocation flip did.
    it('should write the full settings record when no data.json exists', async () => {
      const dataHandler = new MockDataHandler(null);
      await createComponentWithDataHandler(dataHandler);
      const saved = await dataHandler.loadData() as Partial<PluginSettings>;
      expect(saved.shouldFollowObsidianAttachmentLocation).toBe(true);
      expect(saved.attachmentFolderPath).toBe('./assets/{{noteFileName}}');
    });

    it('should write the full settings record when loadData answers undefined', async () => {
      const dataHandler = new MockDataHandler(undefined);
      await createComponentWithDataHandler(dataHandler);
      const saved = await dataHandler.loadData() as Partial<PluginSettings>;
      expect(saved.shouldFollowObsidianAttachmentLocation).toBe(true);
    });

    /*
     * Obsidian stores data.json as JSON, so the handler round-trips through it. The private backing fields of
     * `PluginSettings` used to reach the record as keys holding `undefined`, which JSON drops, so every load
     * found the file different from what it would write and saved it again — and a save Obsidian reported back
     * as an external change reloaded, and saved, without end.
     */
    it('should not write data.json again when loading the record it wrote', async () => {
      const dataHandler = new JsonDataHandler({ shouldFollowObsidianAttachmentLocation: false });
      const component = await createComponentWithDataHandler(dataHandler);
      const savesAfterFirstLoad = dataHandler.saveCount;
      const written = await dataHandler.loadData() as Record<string, unknown>;

      await component.loadFromFile(false);

      expect(dataHandler.saveCount).toBe(savesAfterFirstLoad);
      expect(Object.keys(written).filter((key) => key.startsWith('_'))).toEqual([]);
    });

    it('should keep a stored value the default now disagrees with', async () => {
      const dataHandler = new MockDataHandler({ shouldFollowObsidianAttachmentLocation: false });
      const component = await createComponentWithDataHandler(dataHandler);
      expect(component.settings.shouldFollowObsidianAttachmentLocation).toBe(false);
      const saved = await dataHandler.loadData() as Partial<PluginSettings>;
      expect(saved.shouldFollowObsidianAttachmentLocation).toBe(false);
    });
  });

  describe('getPresets', () => {
    async function applyPreset(component: PluginSettingsComponent, id: string): Promise<string[]> {
      const preset = component.getPresets().find((candidate) => candidate.id === id);
      const changes = await component.applyPreset(ensureNonNullable(preset));
      return changes.map(({ name, newValueText, oldValueText }) => `${name}: ${oldValueText} -> ${newValueText}`);
    }

    it('should recommend the folder per note, which is what changes a fresh install', async () => {
      const component = await createComponent(null);
      expect(getRecommendedSettingsPreset(component.getPresets())?.id).toBe('folder-per-note');
      expect(await applyPreset(component, 'folder-per-note')).toEqual(['Follow Obsidian attachment location: on -> off']);
      expect(component.settings.shouldFollowObsidianAttachmentLocation).toBe(false);
      expect(component.settings.attachmentFolderPath).toBe('./assets/{{noteFileName}}');
    });

    it('should name each folder in the description as it is written in the settings', async () => {
      const component = await createComponent(null);
      expect(component.getPresets().map(({ description, name }) => [name, description])).toEqual([
        ['A folder per note', 'New attachments go into a folder of their note, ./assets/{{noteFileName}}.'],
        ['Same place as Obsidian', 'New attachments go wherever Obsidian\'s own Files and links > Default location for new attachments says.']
      ]);
    });

    it('should replace a pattern of the user\'s own, change nothing else, and put it back on undo', async () => {
      const component = await createComponent({ attachmentFolderPath: 'mine', droppedFileAttachmentFolderPath: 'dropped', shouldFollowObsidianAttachmentLocation: false });
      expect(await applyPreset(component, 'folder-per-note')).toEqual(['Location for new attachments: mine -> ./assets/{{noteFileName}}']);
      expect(component.settings.droppedFileAttachmentFolderPath).toBe('dropped');
      await component.undoPreset();
      expect(component.settings.attachmentFolderPath).toBe('mine');
    });

    it('should name any other setting after its property', async () => {
      const component = await createComponent(null);
      const changes = component.getPresetChanges({ description: '', id: 'other', name: '', settings: { duplicateNameSeparator: '-' } });
      expect(changes.map(({ name }) => name)).toEqual(['Duplicate name separator']);
    });

    it('should keep the pattern when going back to the location of Obsidian', async () => {
      const component = await createComponent({ attachmentFolderPath: 'mine', shouldFollowObsidianAttachmentLocation: false });
      await applyPreset(component, 'same-as-obsidian');
      expect(component.settings.shouldFollowObsidianAttachmentLocation).toBe(true);
      expect(component.settings.attachmentFolderPath).toBe('mine');
    });
  });

  describe('isNoteEx', () => {
    it('should return false for a null path', async () => {
      const component = await createComponent();
      expect(component.isNoteEx(null)).toBe(false);
    });

    it('should return false for a non-note path', async () => {
      const component = await createComponent();
      expect(component.isNoteEx('foo.png')).toBe(false);
    });

    it('should return true for a markdown note path', async () => {
      const component = await createComponent();
      expect(component.isNoteEx('folder/note.md')).toBe(true);
    });

    it('should return false for a note treated as an attachment', async () => {
      const component = await createComponent();
      const pathOrFile: PathOrAbstractFile = 'drawing.excalidraw.md';
      expect(component.isNoteEx(pathOrFile)).toBe(false);
    });
  });

  describe('replaceSpecialCharacters', () => {
    it('should return the string unchanged when there are no special characters configured', async () => {
      const component = await createComponent();
      await component.editAndSave((settings) => {
        settings.specialCharacters = '';
      });
      expect(component.replaceSpecialCharacters('a?b')).toBe('a?b');
    });

    it('should replace configured special characters with the replacement', async () => {
      const component = await createComponent();
      await component.editAndSave((settings) => {
        settings.specialCharacters = '?';
        settings.specialCharactersReplacement = '-';
      });
      expect(component.replaceSpecialCharacters('a?b')).toBe('a-b');
    });

    it('should replace a double quote with the default settings', async () => {
      const component = await createComponent();
      expect(component.replaceSpecialCharacters('Text with "quotes"')).toBe('Text with -quotes-');
    });
  });

  describe('path validators', () => {
    it('validates inserted link text as tokens rather than as a filesystem path', async () => {
      const component = await createComponent();
      const settings = createSettings();
      settings.insertedLinkText = 'Report: {{originalAttachmentFileName}}?';
      const validResult = await component.validate(settings);
      expect(validResult.insertedLinkText).toBeUndefined();
      settings.insertedLinkText = '{{unknownLinkTextToken}}';
      const invalidResult = await component.validate(settings);
      expect(invalidResult.insertedLinkText).toContain('Unknown token');
    });
    it('should accept a valid attachment folder path with tokens', async () => {
      const component = await createComponent();
      const settings = createSettings();
      settings.attachmentFolderPath = './assets/{{noteFileName}}';
      const result = await component.validate(settings);
      expect(result.attachmentFolderPath).toBeUndefined();
    });

    it('should reject an attachment folder path with an unknown token', async () => {
      const component = await createComponent();
      const settings = createSettings();
      settings.attachmentFolderPath = '{{unknownToken}}';
      const result = await component.validate(settings);
      expect(result.attachmentFolderPath).toContain('Unknown token');
    });

    it('should reject an attachment folder path in the retired token syntax, naming the replacement', async () => {
      const component = await createComponent();
      const settings = createSettings();
      // eslint-disable-next-line no-template-curly-in-string -- The retired plugin token syntax, not a JS template literal.
      settings.attachmentFolderPath = './assets/${noteFileName}';
      const result = await component.validate(settings);
      expect(result.attachmentFolderPath).toContain('Write it as \'{{noteFileName}}\' instead.');
    });

    it('should accept the default screenshot file paths and reject an invalid regular expression among them', async () => {
      const component = await createComponent();
      const settings = createSettings();
      const defaultResult = await component.validate(settings);
      expect(defaultResult.screenshotFilePaths).toBeUndefined();
      settings.screenshotFilePaths = ['C:/Shots', '/(/'];
      const invalidResult = await component.validate(settings);
      expect(invalidResult.screenshotFilePaths).toContain('/(/');
    });

    it('should accept a valid collected attachment folder path with tokens', async () => {
      const component = await createComponent();
      const settings = createSettings();
      settings.collectedAttachmentFolderPath = './{{noteFileName}}.assets';
      const result = await component.validate(settings);
      expect(result.collectedAttachmentFolderPath).toBeUndefined();
    });

    it('should accept an empty collected attachment folder path, which means the new attachment location', async () => {
      const component = await createComponent();
      const settings = createSettings();
      settings.collectedAttachmentFolderPath = '';
      const result = await component.validate(settings);
      expect(result.collectedAttachmentFolderPath).toBeUndefined();
    });

    it('should reject a collected attachment folder path with an unknown token', async () => {
      const component = await createComponent();
      const settings = createSettings();
      settings.collectedAttachmentFolderPath = '{{unknownToken}}';
      const result = await component.validate(settings);
      expect(result.collectedAttachmentFolderPath).toContain('Unknown token');
    });

    it('should accept a valid generated attachment file name with tokens', async () => {
      const component = await createComponent();
      const settings = createSettings();
      settings.generatedAttachmentFileName = 'file-{{date:{momentJsFormat:\'YYYY\'}}}';
      const result = await component.validate(settings);
      expect(result.generatedAttachmentFileName).toBeUndefined();
    });

    it('should accept the scalar date format shorthand in the generated attachment file name', async () => {
      const component = await createComponent();
      const settings = createSettings();
      settings.generatedAttachmentFileName = 'file-{{date:YYYY-MM-DD}}';
      const result = await component.validate(settings);
      expect(result.generatedAttachmentFileName).toBeUndefined();
    });

    it('should accept every entry form in the vault path lists', async () => {
      const component = await createComponent();
      const settings = createSettings();
      // All three forms in one list: a plain path, a glob, and a regular expression with a flag.
      settings.excludePathsFromMultipleNotesCheck = ['plain/path', '**/*.excalidraw.md', String.raw`/\.excalidraw\.md$/u`];
      const result = await component.validate(settings);
      expect(result.excludePathsFromMultipleNotesCheck).toBeUndefined();
    });

    it.each(
      [
        'attachmentUnitFolderPaths',
        'excludePathsFromAttachmentCollecting',
        'excludePathsFromMultipleNotesCheck',
        'orphanAttachmentScanPaths'
      ] as const
    )('should reject an invalid regular expression or glob in %s', async (propertyName) => {
      const component = await createComponent();
      const settings = createSettings();
      settings[propertyName] = ['/[/'];
      const regExpResult = await component.validate(settings);
      expect(regExpResult[propertyName]).toContain('/[/');
      settings[propertyName] = ['*.[pdf'];
      const globResult = await component.validate(settings);
      expect(globResult[propertyName]).toContain('*.[pdf');
    });

    it('should reject an unknown regular expression flag rather than ignore it', async () => {
      const component = await createComponent();
      const settings = createSettings();
      settings.orphanAttachmentScanPaths = ['/files/q'];
      const result = await component.validate(settings);
      expect(result.orphanAttachmentScanPaths).toContain('/files/q');
    });
  });

  describe('excludeExtensionsFromMultipleNotesCheck validator', () => {
    it('should accept extensions in every spelling the matcher understands', async () => {
      const component = await createComponent();
      const settings = createSettings();
      settings.excludeExtensionsFromMultipleNotesCheck = ['af', '.PSD', 'excalidraw.md', ''];
      const result = await component.validate(settings);
      expect(result.excludeExtensionsFromMultipleNotesCheck).toBeUndefined();
    });

    it('should reject a path typed into the extension list, which would silently match nothing', async () => {
      const component = await createComponent();
      const settings = createSettings();
      settings.excludeExtensionsFromMultipleNotesCheck = ['shared/project.af'];
      const result = await component.validate(settings);
      expect(result.excludeExtensionsFromMultipleNotesCheck).toContain('must not contain a path separator');
    });

    it('should reject a backslash path too, which is what a Windows user pastes', async () => {
      const component = await createComponent();
      const settings = createSettings();
      settings.excludeExtensionsFromMultipleNotesCheck = [String.raw`shared\project.af`];
      const result = await component.validate(settings);
      expect(result.excludeExtensionsFromMultipleNotesCheck).toContain('must not contain a path separator');
    });
  });

  describe('specialCharactersReplacement validator', () => {
    it('should accept a replacement without invalid characters', async () => {
      const component = await createComponent();
      const settings = createSettings();
      settings.specialCharactersReplacement = '-';
      const result = await component.validate(settings);
      expect(result.specialCharactersReplacement).toBeUndefined();
    });

    it('should reject a replacement containing invalid file name characters', async () => {
      const component = await createComponent();
      const settings = createSettings();
      settings.specialCharactersReplacement = '?';
      const result = await component.validate(settings);
      expect(result.specialCharactersReplacement).toBe('Special character replacement must not contain invalid file name path characters.');
    });
  });

  describe('defaultImageSize validator', () => {
    it('should accept an empty default image size', async () => {
      const component = await createComponent();
      const settings = createSettings();
      settings.defaultImageSize = '';
      const result = await component.validate(settings);
      expect(result.defaultImageSize).toBeUndefined();
    });

    it('should accept a pixel default image size', async () => {
      const component = await createComponent();
      const settings = createSettings();
      settings.defaultImageSize = '300px';
      const result = await component.validate(settings);
      expect(result.defaultImageSize).toBeUndefined();
    });

    it('should accept a percentage default image size', async () => {
      const component = await createComponent();
      const settings = createSettings();
      settings.defaultImageSize = '50%';
      const result = await component.validate(settings);
      expect(result.defaultImageSize).toBeUndefined();
    });

    it('should reject an invalid default image size', async () => {
      const component = await createComponent();
      const settings = createSettings();
      settings.defaultImageSize = 'abc';
      const result = await component.validate(settings);
      expect(result.defaultImageSize).toBe('Default image size must be in pixels or percentage');
    });
  });

  describe('duplicateNameSeparator validator', () => {
    it('should accept a valid separator', async () => {
      const component = await createComponent();
      const settings = createSettings();
      settings.duplicateNameSeparator = ' ';
      const result = await component.validate(settings);
      expect(result.duplicateNameSeparator).toBeUndefined();
    });

    it('should reject a separator that produces an invalid file name', async () => {
      const component = await createComponent();
      const settings = createSettings();
      settings.duplicateNameSeparator = '?';
      const result = await component.validate(settings);
      expect(result.duplicateNameSeparator).toContain('invalid symbols');
    });
  });

  describe('customTokensStr validator', () => {
    it('should accept valid custom tokens code when not debounced', async () => {
      const component = await createComponent();
      const settings = createSettings();
      // eslint-disable-next-line unicorn/name-replacements -- `customTokensStr` is a persisted `data.json` settings key; renaming it would silently drop the user's custom tokens.
      settings.customTokensStr = 'registerCustomToken(\'foo\', () => \'bar\');';
      const result = await component.validate(settings);
      expect(result.customTokensStr).toBeUndefined();
    });

    it('should reject invalid custom tokens code when not debounced', async () => {
      const component = await createComponent();
      const settings = createSettings();
      // eslint-disable-next-line unicorn/name-replacements -- `customTokensStr` is a persisted `data.json` settings key; renaming it would silently drop the user's custom tokens.
      settings.customTokensStr = 'this is not valid javascript {{{';
      const result = await component.validate(settings);
      expect(result.customTokensStr).toBe('Invalid custom tokens code');
    });

    it('should use the debounced validator when debouncing is enabled', async () => {
      const component = await createComponent();
      vi.useFakeTimers();
      component.shouldDebounceCustomTokensValidation = true;
      const settings = createSettings();
      // eslint-disable-next-line unicorn/name-replacements -- `customTokensStr` is a persisted `data.json` settings key; renaming it would silently drop the user's custom tokens.
      settings.customTokensStr = 'this is not valid javascript {{{';
      // First call schedules the debounced validation and returns the previous (undefined) result.
      const firstResult = await component.validate(settings);
      expect(firstResult.customTokensStr).toBeUndefined();

      // Once the debounce window elapses, the impl runs and stores the failure result.
      await vi.advanceTimersByTimeAsync(2000);
      const secondResult = await component.validate(settings);
      expect(secondResult.customTokensStr).toBe('Invalid custom tokens code');
    });

    it('should accept a template naming a custom token defined in the same settings', async () => {
      const component = await createComponent();
      const settings = createSettings();
      // eslint-disable-next-line unicorn/name-replacements -- `customTokensStr` is a persisted `data.json` settings key; renaming it would silently drop the user's custom tokens.
      settings.customTokensStr = 'registerCustomToken("alpha", () => "a");';
      settings.generatedAttachmentFileName = '{{alpha}}';
      const result = await component.validate(settings);
      expect(result.generatedAttachmentFileName).toBeUndefined();
      expect(Substitutions.isRegisteredToken('alpha')).toBe(true);
    });

    it('should keep a template naming a custom token saved in the same edit', async () => {
      const component = await createComponent();
      await component.editAndSave((settings) => {
        // eslint-disable-next-line unicorn/name-replacements -- `customTokensStr` is a persisted `data.json` settings key; renaming it would silently drop the user's custom tokens.
        settings.customTokensStr = 'registerCustomToken("bravo", () => "b");';
        settings.attachmentFolderPath = 'assets/{{bravo}}';
      });
      expect(component.settings.attachmentFolderPath).toBe('assets/{{bravo}}');
    });

    it('should register the custom tokens stored in data.json when it loads', async () => {
      Substitutions.registerCustomTokens('');
      const component = await createComponent({
        // eslint-disable-next-line unicorn/name-replacements -- customTokensStr is a persisted data.json settings key; renaming it would silently drop the user's custom tokens.
        customTokensStr: 'registerCustomToken("charlie", () => "c");',
        generatedAttachmentFileName: '{{charlie}}'
      });
      expect(component.settings.generatedAttachmentFileName).toBe('{{charlie}}');
    });

    it('should not register custom tokens while the settings tab debounces them', async () => {
      const component = await createComponent();
      component.shouldDebounceCustomTokensValidation = true;
      const settings = createSettings();
      // eslint-disable-next-line unicorn/name-replacements -- `customTokensStr` is a persisted `data.json` settings key; renaming it would silently drop the user's custom tokens.
      settings.customTokensStr = 'registerCustomToken("delta", () => "d");';
      await component.validate(settings);
      expect(Substitutions.isRegisteredToken('delta')).toBe(false);
    });
  });

  describe('legacy settings converter', () => {
    it('should keep the default attachmentFolderPath when the record has no such key', async () => {
      const component = await createComponent({ shouldFollowObsidianAttachmentLocation: false });
      expect(component.settings.attachmentFolderPath).toBe('./assets/{{noteFileName}}');
    });

    it('should map warningVersion into version', async () => {
      const component = await createComponent({ warningVersion: '8.0.0' });
      expect(component.settings.version).toBe('8.0.0');
    });

    it('should gather autoRenameFiles into the proposed rename/delete settings', async () => {
      const component = await createComponent({ autoRenameFiles: true });
      expect(component.settings.proposedRenameDeleteSettings?.shouldRenameAttachmentFiles).toBe(true);
    });

    it('should gather autoRenameFolder into the proposed rename/delete settings', async () => {
      const component = await createComponent({ autoRenameFolder: false });
      expect(component.settings.proposedRenameDeleteSettings?.shouldRenameAttachmentFolder).toBe(false);
    });

    it('should gather shouldRenameAttachments into the proposed rename/delete settings', async () => {
      const component = await createComponent({ shouldRenameAttachments: false });
      expect(component.settings.proposedRenameDeleteSettings?.shouldRenameAttachmentFolder).toBe(false);
    });

    // Renamed on the way across: the other plugin spells this setting `shouldHandleDeletions`.
    it('should gather deleteOrphanAttachments into the proposed rename/delete settings', async () => {
      const component = await createComponent({ deleteOrphanAttachments: true });
      expect(component.settings.proposedRenameDeleteSettings?.shouldHandleDeletions).toBe(true);
    });

    /*
     * The handler's default since 2.1.0 is `.excalidraw.md` plus `property:excalidraw-plugin` (#90). The historic
     * list proposed as it was would be a row removing the property entry, so it is added for a user who kept
     * drawings as attachments.
     */
    it('should add the excalidraw-plugin property entry to a historic list holding .excalidraw.md', async () => {
      const component = await createComponent({ treatAsAttachmentExtensions: ['.excalidraw.md', '.canvas'] });
      expect(component.settings.proposedRenameDeleteSettings?.treatAsAttachmentExtensions).toEqual([
        '.excalidraw.md',
        '.canvas',
        'property:excalidraw-plugin'
      ]);
    });

    it('should not add the excalidraw-plugin property entry twice', async () => {
      const component = await createComponent({ treatAsAttachmentExtensions: ['property:excalidraw-plugin', '.excalidraw.md'] });
      expect(component.settings.proposedRenameDeleteSettings?.treatAsAttachmentExtensions).toEqual([
        'property:excalidraw-plugin',
        '.excalidraw.md'
      ]);
    });

    // A user who removed `.excalidraw.md` opted out of treating drawings as attachments.
    it('should propose a historic list without .excalidraw.md unchanged', async () => {
      const component = await createComponent({ treatAsAttachmentExtensions: ['.canvas'] });
      expect(component.settings.proposedRenameDeleteSettings?.treatAsAttachmentExtensions).toEqual(['.canvas']);
    });

    it('should map renameCollectedFiles into shouldRenameCollectedAttachments', async () => {
      const component = await createComponent({ renameCollectedFiles: true });
      expect(component.settings.shouldRenameCollectedAttachments).toBe(true);
    });

    it('should map shouldConvertPastedImagesToJpeg true into OnlyPastedClipboardPngImages', async () => {
      const component = await createComponent({ shouldConvertPastedImagesToJpeg: true });
      expect(component.settings.convertImagesToJpegMode).toBe(ConvertImagesToJpegMode.OnlyPastedClipboardPngImages);
    });

    it('should map convertImagesToJpeg false into None', async () => {
      const component = await createComponent({ convertImagesToJpeg: false });
      expect(component.settings.convertImagesToJpegMode).toBe(ConvertImagesToJpegMode.None);
    });

    it('should map shouldDuplicateCollectedAttachments true into Copy', async () => {
      const component = await createComponent({ shouldDuplicateCollectedAttachments: true });
      expect(component.settings.collectAttachmentUsedByMultipleNotesMode).toBe(CollectAttachmentUsedByMultipleNotesMode.Copy);
    });

    it('should map shouldDuplicateCollectedAttachments false into Skip', async () => {
      const component = await createComponent({ shouldDuplicateCollectedAttachments: false });
      expect(component.settings.collectAttachmentUsedByMultipleNotesMode).toBe(CollectAttachmentUsedByMultipleNotesMode.Skip);
    });

    it('should map shouldRenameAttachmentsCreatedByOtherPlugins true into All', async () => {
      const component = await createComponent({ shouldRenameAttachmentsCreatedByOtherPlugins: true });
      expect(component.settings.renameAttachmentsCreatedByOtherPluginsMode).toBe(RenameAttachmentsCreatedByOtherPluginsMode.All);
    });

    it('should map shouldRenameAttachmentsCreatedByOtherPlugins false into None', async () => {
      const component = await createComponent({ shouldRenameAttachmentsCreatedByOtherPlugins: false });
      expect(component.settings.renameAttachmentsCreatedByOtherPluginsMode).toBe(RenameAttachmentsCreatedByOtherPluginsMode.None);
    });

    it('should map shouldSetLinkDisplayTextToAttachmentFileName true into an attachment-name inserted link text', async () => {
      const component = await createComponent({ shouldSetLinkDisplayTextToAttachmentFileName: true });
      expect(component.settings.insertedLinkText).toBe('{{attachmentFileName}}');
      expect(component.settings).not.toHaveProperty('shouldSetLinkDisplayTextToAttachmentFileName');
    });

    it('should keep a written inserted link text over shouldSetLinkDisplayTextToAttachmentFileName true', async () => {
      const component = await createComponent({ insertedLinkText: '{{originalAttachmentFileName}}', shouldSetLinkDisplayTextToAttachmentFileName: true });
      expect(component.settings.insertedLinkText).toBe('{{originalAttachmentFileName}}');
    });

    it('should leave the inserted link text blank for shouldSetLinkDisplayTextToAttachmentFileName false', async () => {
      const component = await createComponent({ shouldSetLinkDisplayTextToAttachmentFileName: false });
      expect(component.settings.insertedLinkText).toBe('');
    });

    it('should map keepEmptyAttachmentFolders into shouldKeepEmptyAttachmentFolders and then emptyFolderBehavior Keep', async () => {
      const component = await createComponent({ keepEmptyAttachmentFolders: true });
      expect(component.settings.proposedRenameDeleteSettings?.emptyFolderBehavior).toBe(EmptyFolderBehavior.Keep);
    });

    it('should map keepEmptyAttachmentFolders false into emptyFolderBehavior DeleteWithEmptyParents', async () => {
      const component = await createComponent({ keepEmptyAttachmentFolders: false });
      expect(component.settings.proposedRenameDeleteSettings?.emptyFolderBehavior).toBe(EmptyFolderBehavior.DeleteWithEmptyParents);
    });

    it('should prefer emptyAttachmentFolderBehavior over keepEmptyAttachmentFolders', async () => {
      const component = await createComponent({
        emptyAttachmentFolderBehavior: EmptyFolderBehavior.Delete,
        keepEmptyAttachmentFolders: true
      });
      expect(component.settings.proposedRenameDeleteSettings?.emptyFolderBehavior).toBe(EmptyFolderBehavior.Delete);
    });

    it('should map replaceWhitespace true into a whitespace replacement appended to special characters', async () => {
      const component = await createComponent({ replaceWhitespace: true });
      expect(component.settings.specialCharacters).toContain(' ');
      expect(component.settings.specialCharactersReplacement).toBe('-');
    });

    it('should map replaceWhitespace false into an empty whitespace replacement', async () => {
      const component = await createComponent({ replaceWhitespace: false });
      expect(component.settings.specialCharactersReplacement).toBe('-');
    });

    it('should map whitespaceReplacement into special characters and replacement', async () => {
      const component = await createComponent({ whitespaceReplacement: '_' });
      expect(component.settings.specialCharacters.endsWith(' ')).toBe(true);
      expect(component.settings.specialCharactersReplacement).toBe('_');
    });

    it('should comment out legacy custom tokens for versions earlier than 9.0.0', async () => {
      const component = await createComponent({
        // eslint-disable-next-line unicorn/name-replacements -- `customTokensStr` is a persisted `data.json` settings key; renaming it would silently drop the user's custom tokens.
        customTokensStr: 'registerCustomToken();',
        version: '8.0.0'
      });
      expect(component.settings.customTokensStr).toContain('// registerCustomToken();');
      expect(component.settings.customTokensStr).toContain(CUSTOM_TOKENS_DOCUMENTATION_URL);
    });

    it('should reset markdownUrlFormat for deprecated values before 9.2.0', async () => {
      const component = await createComponent({
        // eslint-disable-next-line no-template-curly-in-string -- Deprecated token value.
        markdownUrlFormat: '${generatedAttachmentFilePath}',
        version: '9.1.0'
      });
      expect(component.settings.markdownUrlFormat).toBe('');
    });

    it('should upgrade the special characters default before 9.16.0', async () => {
      const component = await createComponent({
        specialCharacters: String.raw`#^[]|*\<>:?`,
        version: '9.15.0'
      });
      expect(component.settings.specialCharacters).toBe(String.raw`#^[]|*\<>:?/"`);
    });

    it('should add the double quote to the special characters default before 17.4.2', async () => {
      const component = await createComponent({
        specialCharacters: String.raw`#^[]|*\<>:?/`,
        version: '17.4.1'
      });
      expect(component.settings.specialCharacters).toBe(String.raw`#^[]|*\<>:?/"`);
    });

    it('should keep a customized special characters value before 17.4.2', async () => {
      const component = await createComponent({
        specialCharacters: '#?',
        version: '17.4.1'
      });
      expect(component.settings.specialCharacters).toBe('#?');
    });

    it('should keep the special characters value saved by 17.4.2 or later', async () => {
      const component = await createComponent({
        specialCharacters: String.raw`#^[]|*\<>:?/`,
        version: '17.4.2'
      });
      expect(component.settings.specialCharacters).toBe(String.raw`#^[]|*\<>:?/`);
    });

    it('should convert legacy moment-format tokens into the new format', async () => {
      const component = await createComponent({
        // eslint-disable-next-line no-template-curly-in-string -- Legacy token format.
        generatedAttachmentFileName: 'file-${date:YYYYMMDD}'
      });
      expect(component.settings.generatedAttachmentFileName).toBe('file-{{date:{momentJsFormat:\'YYYYMMDD\'}}}');
    });

    it('should fall back to the default generatedAttachmentFileName when a legacy record has none', async () => {
      const component = await createComponent({
        version: '9.0.0'
      });
      expect(component.settings.generatedAttachmentFileName).toBe(createSettings().generatedAttachmentFileName);
    });

    /* eslint-disable no-template-curly-in-string -- The retired `${...}` plugin token syntax, not JS template literals. */
    it('should migrate every tokenized setting from the ${...} syntax to {{...}}', async () => {
      const component = await createComponent({
        attachmentFolderPath: './assets/${noteFileName}/${date:{momentJsFormat:\'YYYY\'}}',
        collectedAttachmentFileName: 'collected-${sequenceNumber:{length:2}}',
        collectedAttachmentFolderPath: './${noteFileName}.assets',
        generatedAttachmentFileName: '${prompt:{defaultValueTemplate:\'${originalAttachmentFileName}-${date:{momentJsFormat:"YYYY"}}\'}}',
        markdownUrlFormat: '<${generatedAttachmentFilePath}>',
        renamedAttachmentFileName: '${noteFileName}-${originalAttachmentFileName}',
        version: '13.0.0'
      });
      expect(component.settings.attachmentFolderPath).toBe('./assets/{{noteFileName}}/{{date:{momentJsFormat:\'YYYY\'}}}');
      expect(component.settings.collectedAttachmentFileName).toBe('collected-{{sequenceNumber:{length:2}}}');
      expect(component.settings.collectedAttachmentFolderPath).toBe('./{{noteFileName}}.assets');
      expect(component.settings.generatedAttachmentFileName).toBe(
        '{{prompt:{defaultValueTemplate:\'{{originalAttachmentFileName}}-{{date:{momentJsFormat:"YYYY"}}}\'}}}'
      );
      expect(component.settings.markdownUrlFormat).toBe('<{{generatedAttachmentFilePath}}>');
      expect(component.settings.renamedAttachmentFileName).toBe('{{noteFileName}}-{{originalAttachmentFileName}}');
    });

    it('should carry the pre-10.0.0 scalar date format through both migrations', async () => {
      const component = await createComponent({
        attachmentFolderPath: 'assets/${noteFileCreationDate:YYYY}',
        version: '9.0.0'
      });
      expect(component.settings.attachmentFolderPath).toBe('assets/{{noteFileCreationDate:{momentJsFormat:\'YYYY\'}}}');
    });

    it('should not migrate the custom tokens code', async () => {
      const customTokensString = 'registerCustomToken(\'foo\', (ctx) => ctx.fillTemplate(\'${noteFileName}\'));';
      const component = await createComponent({
        // eslint-disable-next-line unicorn/name-replacements -- `customTokensStr` is a persisted `data.json` settings key.
        customTokensStr: customTokensString,
        version: '13.0.0'
      });
      expect(component.settings.customTokensStr).toBe(customTokensString);
    });
    /* eslint-enable no-template-curly-in-string -- The retired `${...}` plugin token syntax, not JS template literals. */

    it('should leave a setting already in the {{...}} syntax as it is', async () => {
      const component = await createComponent({
        attachmentFolderPath: './assets/{{noteFileName}}',
        generatedAttachmentFileName: 'file-{{date:YYYY-MM-DD}}',
        version: '14.0.0'
      });
      expect(component.settings.attachmentFolderPath).toBe('./assets/{{noteFileName}}');
      expect(component.settings.generatedAttachmentFileName).toBe('file-{{date:YYYY-MM-DD}}');
    });

    it('should leave settings at defaults when no legacy keys are present', async () => {
      const component = await createComponent({});
      expect(component.settings.attachmentRenameMode).toBe(AttachmentRenameMode.OnlyPastedImages);
    });

    // A fresh install has none of the old keys, so it must never be told it has a migration waiting.
    it('should propose nothing when no rename/delete keys are present', async () => {
      const component = await createComponent({});
      expect(component.settings.proposedRenameDeleteSettings).toBeNull();
    });
  });
});
