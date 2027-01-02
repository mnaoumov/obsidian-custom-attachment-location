import type { AbortSignalComponent } from '@mnaoumov/obsidian-lib/components/abort-signal-component';
import type { ConsoleDebugComponent } from '@mnaoumov/obsidian-lib/components/console-debug-component';
import type { CachedMetadataEx } from '@mnaoumov/obsidian-lib/metadata-cache';
import type {
  CanvasReference,
  CanvasTextNodeReference
} from '@mnaoumov/obsidian-lib/reference';
import type { CustomArrayDict } from '@obsidian-typings/obsidian-public-latest';
import type {
  App,
  Plugin,
  Reference,
  TAbstractFile,
  TFile,
  TFolder
} from 'obsidian';
import type {
  Mock,
  MockInstance
} from 'vitest';

import { CUSTOM_ATTACHMENT_LOCATION_PLUGIN_ID } from '@mnaoumov/obsidian-lib/attachment-path';
import { getCanvasReferences } from '@mnaoumov/obsidian-lib/canvas';
import {
  PluginNoticeComponent,
  PluginNoticeMode
} from '@mnaoumov/obsidian-lib/components/plugin-notice-component';
import { applyFileChanges } from '@mnaoumov/obsidian-lib/file-change';
import {
  isCanvasFile,
  isFile,
  isFolder,
  isNote
} from '@mnaoumov/obsidian-lib/file-system';
import { initI18N } from '@mnaoumov/obsidian-lib/i18n/i18n';
import {
  editReferences,
  extractReferenceFile,
  updateLink
} from '@mnaoumov/obsidian-lib/link';
import { loop } from '@mnaoumov/obsidian-lib/loop';
import {
  getBacklinksForFileSafe,
  getCacheSafe,
  getReferences
} from '@mnaoumov/obsidian-lib/metadata-cache';
import { confirm } from '@mnaoumov/obsidian-lib/modals/confirm';
import { NoPriorityWinnerReason } from '@mnaoumov/obsidian-lib/note-priority';
import { publishPluginApi } from '@mnaoumov/obsidian-lib/plugin/plugin-api';
import {
  addToQueue,
  addToQueueAndWait
} from '@mnaoumov/obsidian-lib/queue';
import { ResourceLockComponent } from '@mnaoumov/obsidian-lib/resource-lock';
import {
  cleanupEmptyFolders,
  copySafe,
  EmptyFolderBehavior,
  renameSafe
} from '@mnaoumov/obsidian-lib/vault';
import { abortSignalAny } from '@mnaoumov/typescript-lib/abort-controller';
import {
  noop,
  noopAsync
} from '@mnaoumov/typescript-lib/function';
import { castTo } from '@mnaoumov/typescript-lib/object-utils';
import { strictProxy } from '@mnaoumov/typescript-test-toolkit/strict-proxy';
import {
  Component,
  Notice,
  Vault
} from 'obsidian';
import {
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi
} from 'vitest';

import type { HandedOverSettings } from '../advanced-rename-and-delete-handler/advanced-rename-and-delete-handler.ts';
import type { HandedOverSettingsComponent } from '../advanced-rename-and-delete-handler/handed-over-settings-component.ts';
import type { AttachmentPathManager } from '../attachment-location/attachment-path-manager.ts';
import type { NetworkImageDownloader } from '../network-images/network-image-downloader.ts';
import type { OriginalAttachmentNamesComponent } from '../original-attachment-names/original-attachment-names-component.ts';
import type { CustomAttachmentLocationApi } from '../plugin-api/plugin-api.ts';
import type { PluginSettingsComponent } from '../settings/plugin-settings-component.ts';
import type { PluginSettings } from '../settings/plugin-settings.ts';
import type { CollectPlan } from './collect-plan.ts';

import {
  findIdenticalAttachmentFile,
  mergeIntoIdenticalAttachment
} from '../attachment-location/identical-attachment.ts';
import { translationsMap } from '../i18n/locales/translations-map.ts';
import { PLUGIN_API_VERSION } from '../plugin-api/plugin-api.ts';
import { CollectAttachmentUsedByMultipleNotesMode } from '../settings/plugin-settings.ts';
import { selectMode } from '../shared-attachments/collect-attachment-used-by-multiple-notes-modal.ts';
import { ActionContext } from '../tokens/token-evaluator-context.ts';
import { AttachmentCollector } from './attachment-collector.ts';
import {
  CollectPlanConflictReason,
  CollectPlanEntryKind,
  CollectPlanSkipReason
} from './collect-plan.ts';

interface ApplyFileChangesParamsLike {
  readonly changesProvider: FileChangeLike[];
  readonly pathOrFile: TFile;
}

interface FileChangeLike {
  readonly newContent: string;
  readonly reference: Reference;
}

interface LoopBuildNoticeMessageParamsLike {
  readonly item: TFile;
  readonly iterationString: string;
}

interface LoopOptionsLike {
  readonly buildNoticeMessage: (params: LoopBuildNoticeMessageParamsLike) => string;
  readonly items: TFile[];
  readonly processItem: (item: TFile) => Promise<void>;
}

interface PlanCacheLike {
  readonly notePath: string;
}

interface QueueParamsLike {
  readonly operationFunction: (abortSignal: AbortSignal) => Promise<void>;
  readonly operationName: string;
}

interface RenderInternalLinkParamsLike {
  readonly pathOrAbstractFile: unknown;
}

interface SettingsLike {
  // eslint-disable-next-line typescript-dev-toolkit/readonly-interface-members -- This member is reassigned by settings editors or mutable test fixtures.
  collectAttachmentUsedByMultipleNotesMode: CollectAttachmentUsedByMultipleNotesMode;
  // eslint-disable-next-line typescript-dev-toolkit/readonly-interface-members -- This member is reassigned by settings editors or mutable test fixtures.
  collectedAttachmentFileName: string;
  readonly emptyFolderBehavior: EmptyFolderBehavior;
  readonly getTimeoutInMilliseconds: () => number;
  readonly insertedLinkText: string;
  readonly isAttachmentUnitFolder: (path: string) => boolean;
  readonly isExcludedFromAttachmentCollecting: (path: string) => boolean;
  readonly isExcludedFromMultipleNotesCheck: (path: string) => boolean;
  readonly isExtensionExcludedFromMultipleNotesCheck: (path: string) => boolean;
  readonly isPathIgnored: (path: string) => boolean;
  // eslint-disable-next-line typescript-dev-toolkit/readonly-interface-members -- This member is reassigned by settings editors or mutable test fixtures.
  notePriorities: readonly string[];
  // eslint-disable-next-line typescript-dev-toolkit/readonly-interface-members -- This member is reassigned by settings editors or mutable test fixtures.
  shouldRenameCollectedAttachments: boolean;
  // eslint-disable-next-line typescript-dev-toolkit/readonly-interface-members -- This member is reassigned by settings editors or mutable test fixtures.
  shouldSkipCollectingAttachmentsReferencedByRawPath: boolean;
  readonly sidecarExtensions: string[];
}

vi.mock('@mnaoumov/typescript-lib/abort-controller', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@mnaoumov/typescript-lib/abort-controller')>()),
  abortSignalAny: vi.fn()
}));

vi.mock('@mnaoumov/obsidian-lib/canvas', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@mnaoumov/obsidian-lib/canvas')>()),
  getCanvasReferences: vi.fn()
}));

vi.mock('@mnaoumov/obsidian-lib/file-change', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@mnaoumov/obsidian-lib/file-change')>()),
  applyFileChanges: vi.fn()
}));

vi.mock('@mnaoumov/obsidian-lib/file-system', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@mnaoumov/obsidian-lib/file-system')>()),
  isCanvasFile: vi.fn(),
  isFile: vi.fn(),
  isFolder: vi.fn(),
  isNote: vi.fn()
}));

vi.mock('@mnaoumov/obsidian-lib/link', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@mnaoumov/obsidian-lib/link')>()),
  editReferences: vi.fn(),
  extractReferenceFile: vi.fn(),
  updateLink: vi.fn()
}));

vi.mock('@mnaoumov/obsidian-lib/loop', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@mnaoumov/obsidian-lib/loop')>()),
  loop: vi.fn()
}));

vi.mock('@mnaoumov/obsidian-lib/markdown', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@mnaoumov/obsidian-lib/markdown')>()),
  // The real renderer needs a live workspace; the path is the whole of what the assertions read.
  renderInternalLink: vi.fn((params: RenderInternalLinkParamsLike): Promise<HTMLElement> => {
    const span = createSpan();
    span.textContent = String(params.pathOrAbstractFile);
    return Promise.resolve(span);
  })
}));

vi.mock('@mnaoumov/obsidian-lib/metadata-cache', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@mnaoumov/obsidian-lib/metadata-cache')>()),
  getBacklinksForFileSafe: vi.fn(),
  getCacheSafe: vi.fn(),
  getReferences: vi.fn()
}));

vi.mock('@mnaoumov/obsidian-lib/modals/confirm', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@mnaoumov/obsidian-lib/modals/confirm')>()),
  confirm: vi.fn()
}));

vi.mock('@mnaoumov/obsidian-lib/queue', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@mnaoumov/obsidian-lib/queue')>()),
  addToQueue: vi.fn(),
  addToQueueAndWait: vi.fn()
}));

vi.mock('@mnaoumov/obsidian-lib/vault', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@mnaoumov/obsidian-lib/vault')>()),
  cleanupEmptyFolders: vi.fn(),
  copySafe: vi.fn(),
  renameSafe: vi.fn()
}));

// Its byte comparison and link rewriting are tested on their own; here only the collector's use of them is.
vi.mock('../attachment-location/identical-attachment.ts', () => ({
  findIdenticalAttachmentFile: vi.fn(),
  mergeIntoIdenticalAttachment: vi.fn()
}));

vi.mock('../shared-attachments/collect-attachment-used-by-multiple-notes-modal.ts', () => ({
  selectMode: vi.fn()
}));

const mockAbortSignalAny = vi.mocked(abortSignalAny);
const isCanvasFileMock = vi.mocked(isCanvasFile);
const isFileMock = vi.mocked(isFile);
const isFolderMock = vi.mocked(isFolder);
const isNoteMock = vi.mocked(isNote);
const mockEditLinks = vi.mocked(editReferences);
const mockExtractLinkFile = vi.mocked(extractReferenceFile);
const mockUpdateLink = vi.mocked(updateLink);
const mockLoop = vi.mocked(loop);
const mockGetLinks = vi.mocked(getReferences);
const mockGetBacklinksForFileSafe = vi.mocked(getBacklinksForFileSafe);
const mockGetCacheSafe = vi.mocked(getCacheSafe);
const shouldConfirmMock = vi.mocked(confirm);
const mockAddToQueue = vi.mocked(addToQueue);
const mockAddToQueueAndWait = vi.mocked(addToQueueAndWait);
const mockCleanupEmptyFolders = vi.mocked(cleanupEmptyFolders);
const mockRememberFormerName = vi.fn<OriginalAttachmentNamesComponent['rememberFormerName']>();
const mockCopySafe = vi.mocked(copySafe);
const mockRenameSafe = vi.mocked(renameSafe);
const mockGetCanvasReferences = vi.mocked(getCanvasReferences);
const mockApplyFileChanges = vi.mocked(applyFileChanges);
const mockSelectMode = vi.mocked(selectMode);
const mockFindIdenticalAttachmentFile = vi.mocked(findIdenticalAttachmentFile);
const mockMergeIntoIdenticalAttachment = vi.mocked(mergeIntoIdenticalAttachment);

const PLUGIN_NAME = 'Custom Attachment Location';

/**
 * Spies on `showNotice`, recording the text of every fragment notice as it is shown.
 *
 * The text has to be taken at call time rather than read back off `spy.mock.calls`: showing a
 * fragment appends it into the notice, which MOVES its nodes, leaving the captured fragment empty by
 * the time an assertion looks at it.
 *
 * Only fragment notices are recorded - the two reports built that way are the higher-priority notes
 * (issue #75), which carries links, and the nothing-to-collect report (issue #81), which carries a
 * setting name in a code block - so the string notices on the same path are left out without having
 * to filter them by wording.
 *
 * @param componentToSpyOn - The notice component to spy on.
 * @returns The recorded texts, filled as notices are shown.
 */
function captureFragmentNoticeTexts(componentToSpyOn: PluginNoticeComponent): string[] {
  const texts: string[] = [];
  vi.spyOn(componentToSpyOn, 'showNotice').mockImplementation((message) => {
    if (typeof message !== 'string') {
      texts.push(message.textContent);
    }
    return castTo<Notice>({ hide: () => undefined });
  });
  return texts;
}

function createBacklinks(keys: string[]): CustomArrayDict<Reference> {
  return strictProxy<CustomArrayDict<Reference>>({
    keys: () => keys
  });
}

// Canvas references are plain objects (not strict proxies).
// The real `isCanvas*` guards and `referenceToFileChange` can then probe arbitrary properties without throwing.
function createCanvasFileNodeReference(): CanvasReference {
  return {
    isCanvas: true,
    key: 'nodes.0.file',
    link: 'img.png',
    nodeIndex: 0,
    original: 'img.png',
    type: 'file'
  };
}

function createCanvasTextNodeReference(): CanvasTextNodeReference {
  return {
    isCanvas: true,
    key: 'nodes.1.text.0',
    link: 'img.png',
    nodeIndex: 1,
    original: '![[img.png]]',
    // A plain object (not a strict proxy) so equality matchers can probe it without throwing.
    originalReference: castTo<Reference>({ link: 'img.png', original: '![[img.png]]' }),
    type: 'text'
  };
}

function createFile(path: string, isDeleted = false): TFile {
  return strictProxy<TFile>({
    deleted: isDeleted,
    extension: path.split('.').at(-1) ?? '',
    name: path.split('/').at(-1) ?? '',
    path,
    stat: strictProxy<TFile['stat']>({ ctime: 0, mtime: 0, size: 0 })
  });
}

function createReference(overrides: Partial<Reference> = {}): Reference {
  return strictProxy<Reference>({
    link: 'img.png',
    original: '![[img.png]]',
    ...overrides
  });
}
/**
 * Publishes the attachment-unit-folder designation the way the plugin does: through its plugin API, which is
 * where the library reads it.
 *
 * The code under test consults the published answer rather than the settings object directly, so the test has
 * to publish it.
 *
 * @param settingsLike - The settings the designation answers from.
 * @returns The component that owns the published API. Unloading it withdraws the API.
 */
function publishAttachmentUnitFolderDesignation(settingsLike: SettingsLike): Component {
  const component = new Component();
  component.load();
  const api: Pick<CustomAttachmentLocationApi, 'getAvailablePathForAttachments' | 'isAttachmentUnitFolder'> = {
    getAvailablePathForAttachments: vi.fn<CustomAttachmentLocationApi['getAvailablePathForAttachments']>(),
    isAttachmentUnitFolder: ({ folderPath }) => settingsLike.isAttachmentUnitFolder(folderPath)
  };
  publishPluginApi({
    api,
    apiVersion: PLUGIN_API_VERSION,
    component,
    plugin: castTo<Plugin>({ manifest: { id: CUSTOM_ATTACHMENT_LOCATION_PLUGIN_ID } })
  });
  return component;
}

beforeAll(async () => {
  await initI18N(translationsMap);
});

describe('AttachmentCollector', () => {
  let abortSignalComponent: AbortSignalComponent;
  let app: App;
  let attachmentPathManager: AttachmentPathManager;
  let collector: AttachmentCollector;
  let consoleDebug: Mock<(message: string, ...$arguments: unknown[]) => void>;
  let consoleDebugComponent: ConsoleDebugComponent;
  let errorSpy: MockInstance<typeof console.error>;
  let getProperAttachmentPath: Mock<AttachmentPathManager['getProperAttachmentPath']>;
  let getSequenceNumberMap: Mock<AttachmentPathManager['getSequenceNumberMap']>;
  let getAbstractFileByPath: Mock<(path: string) => null | TAbstractFile>;
  let getFileByPath: Mock<(path: string) => null | TFile>;
  let getFileCache: Mock<(file: TFile) => CachedMetadataEx | null>;
  let getFolderByPath: Mock<(path: string) => null | TFolder>;
  let getRoot: Mock<() => TFolder>;
  let getMarkdownFiles: Mock<() => TFile[]>;
  let cachedRead: Mock<(file: TFile) => Promise<string>>;
  let networkImageDownloader: NetworkImageDownloader;
  let pluginSettingsComponent: PluginSettingsComponent;
  let readJson: Mock<(path: string) => Promise<null | object>>;
  let settings: SettingsLike;
  let warnSpy: MockInstance<typeof console.warn>;
  let pluginNoticeComponent: PluginNoticeComponent;
  let resourceLockComponent: ResourceLockComponent;
  let designationComponent: Component;

  beforeEach(() => {
    vi.clearAllMocks();
    mockFindIdenticalAttachmentFile.mockResolvedValue(null);
    mockMergeIntoIdenticalAttachment.mockResolvedValue();
    settings = {
      collectAttachmentUsedByMultipleNotesMode: CollectAttachmentUsedByMultipleNotesMode.Move,
      collectedAttachmentFileName: '',
      emptyFolderBehavior: EmptyFolderBehavior.DeleteWithEmptyParents,
      getTimeoutInMilliseconds: vi.fn<() => number>().mockReturnValue(1000),
      insertedLinkText: '',
      isAttachmentUnitFolder: vi.fn<(path: string) => boolean>().mockReturnValue(false),
      isExcludedFromAttachmentCollecting: vi.fn<(path: string) => boolean>().mockReturnValue(false),
      isExcludedFromMultipleNotesCheck: vi.fn<(path: string) => boolean>().mockReturnValue(false),
      isExtensionExcludedFromMultipleNotesCheck: vi.fn<(path: string) => boolean>().mockReturnValue(false),
      isPathIgnored: vi.fn<(path: string) => boolean>().mockReturnValue(false),
      notePriorities: [],
      shouldRenameCollectedAttachments: false,
      shouldSkipCollectingAttachmentsReferencedByRawPath: false,
      sidecarExtensions: []
    };
    designationComponent = publishAttachmentUnitFolderDesignation(settings);
    getRoot = vi.fn<() => TFolder>().mockReturnValue(strictProxy<TFolder>({ path: '/' }));
    readJson = vi.fn<(path: string) => Promise<null | object>>();
    getMarkdownFiles = vi.fn<() => TFile[]>().mockReturnValue([]);
    cachedRead = vi.fn<(file: TFile) => Promise<string>>().mockResolvedValue('');
    getFolderByPath = vi.fn<(path: string) => null | TFolder>().mockReturnValue(null);
    getAbstractFileByPath = vi.fn<(path: string) => null | TAbstractFile>().mockReturnValue(null);
    getFileByPath = vi.fn<(path: string) => null | TFile>().mockImplementation((path) => createFile(path));
    getFileCache = vi.fn<(file: TFile) => CachedMetadataEx | null>().mockReturnValue(null);
    app = strictProxy<App>({
      metadataCache: strictProxy<App['metadataCache']>({
        getFileCache: (file: TFile) => getFileCache(file)
      }),
      vault: strictProxy<App['vault']>({
        cachedRead: (file: TFile) => cachedRead(file),
        getAbstractFileByPath: (path: string) => getAbstractFileByPath(path),
        // The collector reads the unit-folder designation off the patched method, not off the settings.
        getFileByPath: (path: string) => getFileByPath(path),
        getFolderByPath: (path: string) => getFolderByPath(path),
        getMarkdownFiles: () => getMarkdownFiles(),
        getRoot: () => getRoot(),
        readJson: (path: string) => readJson(path)
      })
    });
    pluginSettingsComponent = strictProxy<PluginSettingsComponent>({
      isNoteEx: vi.fn<PluginSettingsComponent['isNoteEx']>().mockReturnValue(false),
      settings: castTo<PluginSettings>(settings)
    });
    getProperAttachmentPath = vi.fn<AttachmentPathManager['getProperAttachmentPath']>().mockResolvedValue('attachments/img.png');
    getSequenceNumberMap = vi.fn<AttachmentPathManager['getSequenceNumberMap']>().mockResolvedValue(new Map());
    attachmentPathManager = strictProxy<AttachmentPathManager>({
      getProperAttachmentPath: (params) => getProperAttachmentPath(params),
      getSequenceNumberMap: (noteFilePath) => getSequenceNumberMap(noteFilePath),
      originalAttachmentNamesComponent: strictProxy<OriginalAttachmentNamesComponent>({ rememberFormerName: mockRememberFormerName })
    });
    abortSignalComponent = strictProxy<AbortSignalComponent>({
      abortSignal: new AbortController().signal
    });
    consoleDebug = vi.fn<(message: string, ...$arguments: unknown[]) => void>();
    consoleDebugComponent = strictProxy<ConsoleDebugComponent>({
      consoleDebug: (message: string, ...$arguments: unknown[]) => {
        consoleDebug(message, ...$arguments);
      }
    });
    networkImageDownloader = strictProxy<NetworkImageDownloader>({
      downloadNetworkImagesForNote: vi.fn().mockResolvedValue(undefined)
    });
    pluginNoticeComponent = new PluginNoticeComponent({ app, pluginName: PLUGIN_NAME });
    resourceLockComponent = strictProxy<ResourceLockComponent>({});
    const handedOverSettingsComponent = strictProxy<HandedOverSettingsComponent>({
      isPathIgnored: (path) => settings.isPathIgnored(path),
      settings: castTo<HandedOverSettings>(settings)
    });
    collector = new AttachmentCollector({
      abortSignalComponent,
      app,
      attachmentPathManager,
      consoleDebugComponent,
      handedOverSettingsComponent,
      networkImageDownloader,
      pluginNoticeComponent,
      pluginSettingsComponent,
      resourceLockComponent
    });
    warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
    errorSpy = vi.spyOn(console, 'error').mockImplementation(() => undefined);
  });

  afterEach(() => {
    designationComponent.unload();
    warnSpy.mockRestore();
    errorSpy.mockRestore();
  });

  describe('collectAttachmentsEntireVault', () => {
    it('should enqueue an operation for the vault root', async () => {
      await collector.collectAttachmentsEntireVault();
      const params = castTo<QueueParamsLike>(mockAddToQueueAndWait.mock.calls[0]?.[0]);
      expect(params.operationName).toBe('Collect attachments in entire vault');
    });

    it('should run the operation against the vault root', async () => {
      mockAbortSignalAny.mockReturnValue(new AbortController().signal);
      mockLoop.mockResolvedValue(undefined);
      shouldConfirmMock.mockResolvedValue(true);
      isFileMock.mockReturnValue(false);
      isFolderMock.mockReturnValue(false);
      await collector.collectAttachmentsEntireVault();
      const params = castTo<QueueParamsLike>(mockAddToQueueAndWait.mock.calls[0]?.[0]);
      await params.operationFunction(new AbortController().signal);
      expect(getRoot).toHaveBeenCalled();
      expect(mockLoop).toHaveBeenCalled();
    });
  });

  describe('collectAttachmentsInAbstractFiles', () => {
    it('should enqueue an operation for the given files', () => {
      const files = [strictProxy<TAbstractFile>({ path: 'a.md' })];
      collector.collectAttachmentsInAbstractFiles(files);
      const params = castTo<QueueParamsLike>(mockAddToQueue.mock.calls[0]?.[0]);
      expect(params.operationName).toBe('Collect attachments in file');
    });
  });

  describe('collectAttachmentsInAbstractFilesAndWait', () => {
    // The published API's shape: the caller sequences on the collect, so the queue's settling is handed back.
    it('should settle only once the queued operation has', async () => {
      let finishQueuedOperation: () => void = noop;
      mockAddToQueueAndWait.mockReturnValue(
        new Promise<void>((resolve) => {
          finishQueuedOperation = resolve;
        })
      );
      let isSettled = false;

      const collectPromise = collector.collectAttachmentsInAbstractFilesAndWait([strictProxy<TAbstractFile>({ path: 'a.md' })]).then(() => {
        isSettled = true;
      });
      await noopAsync();
      expect(isSettled).toBe(false);

      finishQueuedOperation();
      await collectPromise;
      expect(isSettled).toBe(true);
    });

    it('should queue the same collect the fire-and-forget method does', async () => {
      mockAddToQueueAndWait.mockResolvedValue(undefined);
      isFileMock.mockReturnValue(false);
      shouldConfirmMock.mockResolvedValue(false);

      // A folder is confirmed with the user first, which is how the shared implementation shows itself.
      await collector.collectAttachmentsInAbstractFilesAndWait([strictProxy<TAbstractFile>({ path: 'folder' })]);
      const params = castTo<QueueParamsLike>(mockAddToQueueAndWait.mock.calls[0]?.[0]);
      expect(params.operationName).toBe('Collect attachments in file');
      await params.operationFunction(new AbortController().signal);

      expect(shouldConfirmMock).toHaveBeenCalled();
    });
  });

  describe('collectAttachmentsAutomatically', () => {
    it('should skip a note this plugin leaves alone without telling the user, since nobody asked', () => {
      vi.mocked(settings.isPathIgnored).mockReturnValue(true);
      const showNoticeSpy = vi.spyOn(pluginNoticeComponent, 'showNotice');

      collector.collectAttachmentsAutomatically(createFile('ignored.md'));

      expect(mockAddToQueue).not.toHaveBeenCalled();
      expect(showNoticeSpy).not.toHaveBeenCalled();
    });

    it('should collect the note without a progress notice, which would flash on every save', async () => {
      const note = createFile('note.md');
      isCanvasFileMock.mockReturnValue(false);
      mockGetCacheSafe.mockResolvedValue(strictProxy<CachedMetadataEx>({}));
      mockGetLinks.mockReturnValue([createReference()]);
      mockExtractLinkFile.mockReturnValue(createFile('img.png'));
      mockGetBacklinksForFileSafe.mockResolvedValue(createBacklinks(['note.md']));
      mockRenameSafe.mockResolvedValue('attachments/img.png');
      const showNoticeSpy = vi.spyOn(pluginNoticeComponent, 'showNotice');

      collector.collectAttachmentsAutomatically(note);
      const params = castTo<QueueParamsLike>(mockAddToQueue.mock.calls[0]?.[0]);
      expect(params.operationName).toBe('Collect attachments in file');
      await params.operationFunction(new AbortController().signal);

      expect(mockRenameSafe).toHaveBeenCalled();
      expect(mockLoop).not.toHaveBeenCalled();
      expect(showNoticeSpy).not.toHaveBeenCalled();
    });
  });

  describe('collectAttachments (via queue operationFunction)', () => {
    let note: TFile;

    async function runSingleFile(noteFile: TFile): Promise<void> {
      isFileMock.mockReturnValue(true);
      mockAbortSignalAny.mockReturnValue(new AbortController().signal);
      mockLoop.mockImplementation(async (options) => {
        await castTo<LoopOptionsLike>(options).processItem(noteFile);
      });
      collector.collectAttachmentsInAbstractFiles([noteFile]);
      const params = castTo<QueueParamsLike>(mockAddToQueue.mock.calls[0]?.[0]);
      await params.operationFunction(new AbortController().signal);
    }

    beforeEach(() => {
      note = createFile('note.md');
      isCanvasFileMock.mockReturnValue(false);
      mockGetCacheSafe.mockResolvedValue(strictProxy<CachedMetadataEx>({}));
      mockGetLinks.mockReturnValue([]);
      getProperAttachmentPath.mockResolvedValue('attachments/img.png');
    });

    it('should return when there is no cache', async () => {
      mockGetCacheSafe.mockResolvedValue(null);
      await runSingleFile(note);
      expect(mockGetLinks).not.toHaveBeenCalled();
    });

    it('should read links from a canvas file', async () => {
      isCanvasFileMock.mockReturnValue(true);
      mockGetCanvasReferences.mockResolvedValue([]);
      await runSingleFile(note);
      expect(mockGetCanvasReferences).toHaveBeenCalledWith(app, note);
      expect(mockGetLinks).not.toHaveBeenCalled();
    });

    it('should skip when the attachment cannot be prepared (no link file)', async () => {
      mockGetLinks.mockReturnValue([createReference()]);
      mockExtractLinkFile.mockReturnValue(null);
      await runSingleFile(note);
      expect(mockGetBacklinksForFileSafe).not.toHaveBeenCalled();
    });

    it('should skip when the link file is a note', async () => {
      mockGetLinks.mockReturnValue([createReference()]);
      mockExtractLinkFile.mockReturnValue(createFile('other.md'));
      vi.mocked(pluginSettingsComponent.isNoteEx).mockReturnValue(true);
      await runSingleFile(note);
      expect(mockGetBacklinksForFileSafe).not.toHaveBeenCalled();
    });

    it('should skip when the attachment was already seen', async () => {
      mockGetLinks.mockReturnValue([createReference(), createReference()]);
      mockExtractLinkFile.mockReturnValue(createFile('img.png'));
      mockGetBacklinksForFileSafe.mockResolvedValue(createBacklinks(['note.md']));
      mockRenameSafe.mockResolvedValue('attachments/img.png');
      await runSingleFile(note);
      expect(mockGetBacklinksForFileSafe).toHaveBeenCalledTimes(1);
    });

    it('should skip when the attachment could not be resolved (deleted)', async () => {
      mockGetLinks.mockReturnValue([createReference()]);
      mockExtractLinkFile.mockReturnValue(createFile('img.png', true));
      await runSingleFile(note);
      expect(warnSpy).toHaveBeenCalledWith(expect.stringContaining('could not be resolved'));
    });

    it('should skip when the attachment is excluded from collecting', async () => {
      mockGetLinks.mockReturnValue([createReference()]);
      mockExtractLinkFile.mockReturnValue(createFile('img.png'));
      vi.mocked(settings.isExcludedFromAttachmentCollecting).mockReturnValue(true);
      await runSingleFile(note);
      expect(warnSpy).toHaveBeenCalledWith(expect.stringContaining('excluded from attachment collecting'));
    });

    it('should move a single-referenced attachment', async () => {
      mockGetLinks.mockReturnValue([createReference()]);
      mockExtractLinkFile.mockReturnValue(createFile('img.png'));
      mockGetBacklinksForFileSafe.mockResolvedValue(createBacklinks(['note.md']));
      mockRenameSafe.mockResolvedValue('attachments/img.png');
      await runSingleFile(note);
      expect(mockRenameSafe).toHaveBeenCalledWith({
        app,
        newPath: 'attachments/img.png',
        oldPathOrAbstractFile: 'img.png'
      });
    });

    it('keeps linked transport metadata in place instead of collecting it as an attachment', async () => {
      const metadata = createFile('Plugin data/plugin/store/log-1.json');
      mockGetLinks.mockReturnValue([createReference()]);
      mockExtractLinkFile.mockReturnValue(metadata);
      vi.mocked(settings.isPathIgnored).mockImplementation((path) => path === metadata.path);
      mockGetBacklinksForFileSafe.mockResolvedValue(createBacklinks(['note.md']));
      await runSingleFile(note);
      expect(mockRenameSafe).not.toHaveBeenCalled();
      expect(mockCopySafe).not.toHaveBeenCalled();
    });

    it('should merge into an identical file at the destination instead of moving beside it', async () => {
      mockGetLinks.mockReturnValue([createReference()]);
      const attachmentFile = createFile('old-folder/img.png');
      const identicalFile = createFile('attachments/img.png');
      mockExtractLinkFile.mockReturnValue(attachmentFile);
      getFileByPath.mockImplementation((path) => path === 'old-folder/img.png' ? attachmentFile : createFile(path));
      mockGetBacklinksForFileSafe.mockResolvedValue(createBacklinks(['note.md']));
      mockFindIdenticalAttachmentFile.mockResolvedValue(identicalFile);
      await runSingleFile(note);
      expect(mockFindIdenticalAttachmentFile).toHaveBeenCalledExactlyOnceWith({
        app,
        attachmentPathOrFile: attachmentFile,
        destinationPath: 'attachments/img.png',
        pluginSettingsComponent
      });
      expect(mockMergeIntoIdenticalAttachment).toHaveBeenCalledExactlyOnceWith({
        app,
        attachmentFile,
        identicalFile,
        pluginNoticeComponent,
        pluginSettingsComponent,
        resourceLockComponent,
        skippedCanvasPaths: new Set(['note.md'])
      });
      expect(mockRenameSafe).not.toHaveBeenCalled();
      // The merged file's folder is vacated just as a moved one's is.
      expect(mockCleanupEmptyFolders).toHaveBeenCalledWith(expect.objectContaining({ folderPaths: ['old-folder'] }));
    });

    it('should move as before when the attachment file can no longer be resolved', async () => {
      mockGetLinks.mockReturnValue([createReference()]);
      mockExtractLinkFile.mockReturnValue(createFile('img.png'));
      getFileByPath.mockReturnValue(null);
      mockGetBacklinksForFileSafe.mockResolvedValue(createBacklinks(['note.md']));
      mockRenameSafe.mockResolvedValue('attachments/img.png');
      await runSingleFile(note);
      expect(mockFindIdenticalAttachmentFile).not.toHaveBeenCalled();
      expect(mockRenameSafe).toHaveBeenCalledOnce();
    });

    it('should clean up the vacated source folder after moving an attachment', async () => {
      mockGetLinks.mockReturnValue([createReference()]);
      mockExtractLinkFile.mockReturnValue(createFile('old-folder/img.png'));
      mockGetBacklinksForFileSafe.mockResolvedValue(createBacklinks(['note.md']));
      mockRenameSafe.mockResolvedValue('attachments/img.png');
      await runSingleFile(note);
      expect(mockCleanupEmptyFolders).toHaveBeenCalledWith({
        app,
        emptyFolderBehavior: EmptyFolderBehavior.DeleteWithEmptyParents,
        folderPaths: ['old-folder']
      });
    });

    it('should not rename when the new attachment path is null (single-ref)', async () => {
      mockGetLinks.mockReturnValue([createReference()]);
      mockExtractLinkFile.mockReturnValue(createFile('img.png'));
      getProperAttachmentPath.mockResolvedValue(null);
      mockGetBacklinksForFileSafe.mockResolvedValue(createBacklinks(['note.md']));
      await runSingleFile(note);
      expect(mockRenameSafe).not.toHaveBeenCalled();
    });

    describe('a run that collected nothing (issue #81)', () => {
      beforeEach(() => {
        mockGetLinks.mockReturnValue([createReference()]);
        mockExtractLinkFile.mockReturnValue(createFile('img.png'));
        mockGetBacklinksForFileSafe.mockResolvedValue(createBacklinks(['note.md']));
        getProperAttachmentPath.mockResolvedValue(null);
      });

      it('should warn that a singly-referenced attachment is already in its destination folder', async () => {
        // The commonest attachment of all, and the one path that used to report nothing at all -
        // not even to the console, while both multiple-notes branches warned.
        await runSingleFile(note);

        expect(warnSpy).toHaveBeenCalledWith('Skipping collecting attachment img.png as it is already in the destination folder.');
      });

      it('should tell the user the run moved nothing', async () => {
        // The reporter read the console-only skip as an inert command and filed a bug against it.
        const noticeTexts = captureFragmentNoticeTexts(pluginNoticeComponent);

        await runSingleFile(note);

        expect(noticeTexts.join('\n')).toContain('Nothing to collect in \'note.md\'');
      });

      it('should name the collected file name setting when renaming is on and the template is empty', async () => {
        // The reporter's own configuration, and the one that makes the outcome inevitable: the
        // toggle says rename, the empty template says keep the name, so only the folder could differ.
        settings.shouldRenameCollectedAttachments = true;
        settings.collectedAttachmentFileName = '';
        const noticeTexts = captureFragmentNoticeTexts(pluginNoticeComponent);

        await runSingleFile(note);

        expect(noticeTexts.join('\n')).toContain('Collected attachment file name');
      });

      it('should not name the setting when the template is set', async () => {
        settings.shouldRenameCollectedAttachments = true;
        settings.collectedAttachmentFileName = 'collected-attachment';
        const noticeTexts = captureFragmentNoticeTexts(pluginNoticeComponent);

        await runSingleFile(note);

        const noticeText = noticeTexts.join('\n');
        expect(noticeText).toContain('Nothing to collect');
        expect(noticeText).not.toContain('Collected attachment file name');
      });

      it('should not name the setting when renaming collected attachments is off', async () => {
        settings.shouldRenameCollectedAttachments = false;
        const noticeTexts = captureFragmentNoticeTexts(pluginNoticeComponent);

        await runSingleFile(note);

        expect(noticeTexts.join('\n')).not.toContain('Collected attachment file name');
      });

      it('should stay quiet when the attachment did move', async () => {
        getProperAttachmentPath.mockResolvedValue('attachments/img.png');
        mockRenameSafe.mockResolvedValue('attachments/img.png');
        const noticeTexts = captureFragmentNoticeTexts(pluginNoticeComponent);

        await runSingleFile(note);

        expect(noticeTexts).toEqual([]);
      });

      it('should stay quiet when an attachment was skipped for another reason', async () => {
        // An excluded attachment is not one that is already in place, so a message saying everything
        // is already in place would be false. The examined and already-in-place counts disagree.
        vi.mocked(settings.isExcludedFromAttachmentCollecting).mockReturnValue(true);
        const noticeTexts = captureFragmentNoticeTexts(pluginNoticeComponent);

        await runSingleFile(note);

        expect(noticeTexts).toEqual([]);
      });

      it('should stay quiet when the note has no attachments at all', async () => {
        // Nothing was examined, so there is nothing to explain - the command found no attachment
        // rather than declining to move one.
        mockGetLinks.mockReturnValue([]);
        const noticeTexts = captureFragmentNoticeTexts(pluginNoticeComponent);

        await runSingleFile(note);

        expect(noticeTexts).toEqual([]);
      });

      it('should stay quiet outside a single-note run', async () => {
        // A folder-wide or vault-wide collect visits notes the user never singled out, so the same
        // report there would be a box per note.
        const noticeTexts = captureFragmentNoticeTexts(pluginNoticeComponent);
        isFileMock.mockReturnValue(false);
        isFolderMock.mockReturnValue(false);
        shouldConfirmMock.mockResolvedValue(true);
        mockAbortSignalAny.mockReturnValue(new AbortController().signal);
        mockLoop.mockImplementation(async (options) => {
          await castTo<LoopOptionsLike>(options).processItem(note);
        });

        collector.collectAttachmentsInAbstractFiles([strictProxy<TAbstractFile>({ path: 'folder' })]);
        const queueParams = castTo<QueueParamsLike>(mockAddToQueue.mock.calls[0]?.[0]);
        await queueParams.operationFunction(new AbortController().signal);

        expect(noticeTexts).toEqual([]);
      });
    });

    describe('note priorities', () => {
      beforeEach(() => {
        mockGetLinks.mockReturnValue([createReference()]);
        mockExtractLinkFile.mockReturnValue(createFile('img.png'));
        mockGetBacklinksForFileSafe.mockResolvedValue(createBacklinks(['drawing.excalidraw.md', 'note.md']));
        getProperAttachmentPath.mockResolvedValue('attachments/img.png');
        mockRenameSafe.mockResolvedValue('attachments/img.png');
      });

      it('should move the attachment into the highest-priority referencing note', async () => {
        // The reporter's scenario: an image shared by a drawing and a markdown note, with markdown
        // ranked first, belongs to the markdown note.
        settings.notePriorities = ['.md', '.excalidraw.md'];

        await runSingleFile(note);

        expect(getProperAttachmentPath).toHaveBeenLastCalledWith(expect.objectContaining({ noteFilePath: 'note.md' }));
        expect(mockRenameSafe).toHaveBeenCalled();
        expect(mockSelectMode).not.toHaveBeenCalled();
      });

      it('should move it into a note other than the one being collected', async () => {
        // The command runs on `note.md`, but the drawing outranks it, so the image goes to the
        // drawing's folder. That is the point of the setting, and why it is empty by default.
        settings.notePriorities = ['.excalidraw.md', '.md'];

        await runSingleFile(note);

        expect(getProperAttachmentPath).toHaveBeenLastCalledWith(expect.objectContaining({ noteFilePath: 'drawing.excalidraw.md' }));
      });

      it('should rank a note by a frontmatter property', async () => {
        settings.notePriorities = ['property:excalidraw-plugin'];
        getFileCache.mockImplementation((file) =>
          file.path === 'drawing.excalidraw.md'
            ? castTo<CachedMetadataEx>({ frontmatter: { 'excalidraw-plugin': 'parsed' } })
            : null
        );

        await runSingleFile(note);

        expect(getProperAttachmentPath).toHaveBeenLastCalledWith(expect.objectContaining({ noteFilePath: 'drawing.excalidraw.md' }));
      });

      it('should fall back to the mode when the priority list is empty', async () => {
        settings.notePriorities = [];
        settings.collectAttachmentUsedByMultipleNotesMode = CollectAttachmentUsedByMultipleNotesMode.Skip;

        await runSingleFile(note);

        expect(mockRenameSafe).not.toHaveBeenCalled();
        expect(warnSpy).toHaveBeenCalledWith(expect.stringContaining('referenced by multiple notes'));
      });

      it('should fall back to the mode when several notes tie on the best entry', async () => {
        // Two notes of equal priority is the ambiguity the mode setting already exists for, so the
        // priority list must not silently pick one of them.
        mockGetBacklinksForFileSafe.mockResolvedValue(createBacklinks(['a.md', 'b.md']));
        settings.notePriorities = ['.md'];
        settings.collectAttachmentUsedByMultipleNotesMode = CollectAttachmentUsedByMultipleNotesMode.Skip;

        await runSingleFile(note);

        expect(mockRenameSafe).not.toHaveBeenCalled();
        expect(warnSpy).toHaveBeenCalledWith(expect.stringContaining('referenced by multiple notes'));
      });

      it('should list only the tied notes in the dialog, not the ones ranked below them', async () => {
        // Issue #74: the drawing also ends with `.md`, but the longer entry demotes it. It cannot
        // resolve the tie between the two plain notes, so offering it is noise the reporter had to
        // read past.
        mockGetBacklinksForFileSafe.mockResolvedValue(createBacklinks(['a.md', 'b.md', 'drawing.excalidraw.md']));
        settings.notePriorities = ['.md', '.excalidraw.md'];
        settings.collectAttachmentUsedByMultipleNotesMode = CollectAttachmentUsedByMultipleNotesMode.Cancel;

        await runSingleFile(note);

        expect(mockSelectMode).toHaveBeenCalledWith({
          app,
          attachmentPath: 'img.png',
          backlinks: ['a.md', 'b.md'],
          isCancelMode: true,
          noPriorityWinnerReason: NoPriorityWinnerReason.Tie
        });
      });

      it('should name the same notes in the log as in the dialog', async () => {
        // A user reading the console must not see a note the box omitted, or the two disagree about
        // what the ambiguity even is.
        mockGetBacklinksForFileSafe.mockResolvedValue(createBacklinks(['a.md', 'b.md', 'drawing.excalidraw.md']));
        settings.notePriorities = ['.md', '.excalidraw.md'];
        settings.collectAttachmentUsedByMultipleNotesMode = CollectAttachmentUsedByMultipleNotesMode.Skip;

        await runSingleFile(note);

        expect(warnSpy).toHaveBeenCalledWith(expect.stringContaining('- a.md\n- b.md'));
        expect(warnSpy).not.toHaveBeenCalledWith(expect.stringContaining('drawing.excalidraw.md'));
      });

      it('should keep every note when the list ranks none of them', async () => {
        // Nothing ruled any of them out, so narrowing here would hide a note that can still answer.
        mockGetBacklinksForFileSafe.mockResolvedValue(createBacklinks(['a.md', 'b.md', 'drawing.excalidraw.md']));
        settings.notePriorities = ['.canvas'];
        settings.collectAttachmentUsedByMultipleNotesMode = CollectAttachmentUsedByMultipleNotesMode.Cancel;

        await runSingleFile(note);

        expect(mockSelectMode).toHaveBeenCalledWith({
          app,
          attachmentPath: 'img.png',
          backlinks: ['a.md', 'b.md', 'drawing.excalidraw.md'],
          isCancelMode: true,
          noPriorityWinnerReason: NoPriorityWinnerReason.NoMatch
        });
      });

      it('should fall back to the mode when no note matches any entry', async () => {
        settings.notePriorities = ['.canvas'];
        settings.collectAttachmentUsedByMultipleNotesMode = CollectAttachmentUsedByMultipleNotesMode.Skip;

        await runSingleFile(note);

        expect(mockRenameSafe).not.toHaveBeenCalled();
      });

      it('should leave the attachment alone when the winning note already holds it', async () => {
        // Issue #73: the collected note outranks the drawing and already stores the image, so nothing
        // is ambiguous and nothing is left to do. An unambiguous collect must stay as quiet as a
        // singly-referenced one - the shared-attachment box reported an ambiguity that was settled.
        settings.notePriorities = ['.md', '.excalidraw.md'];
        settings.collectAttachmentUsedByMultipleNotesMode = CollectAttachmentUsedByMultipleNotesMode.Skip;
        // Already in place for every note, which is what makes the destination null.
        getProperAttachmentPath.mockResolvedValue(null);

        await runSingleFile(note);

        expect(mockRenameSafe).not.toHaveBeenCalled();
        expect(mockSelectMode).not.toHaveBeenCalled();
        expect(warnSpy).not.toHaveBeenCalledWith(expect.stringContaining('referenced by multiple notes'));
      });

      it('should not cancel the run when the winning note already holds the attachment', async () => {
        // Cancel is the loudest mode: it aborted the whole run over an attachment that was already
        // exactly where the priority list wanted it.
        settings.notePriorities = ['.md', '.excalidraw.md'];
        settings.collectAttachmentUsedByMultipleNotesMode = CollectAttachmentUsedByMultipleNotesMode.Cancel;
        getProperAttachmentPath.mockResolvedValue(null);

        await runSingleFile(note);

        expect(mockSelectMode).not.toHaveBeenCalled();
        expect(errorSpy).not.toHaveBeenCalled();
        expect(mockRenameSafe).not.toHaveBeenCalled();
      });

      it('should skip without dispatching the mode when the attachment file cannot be resolved', async () => {
        // The winner is settled either way, so a missing file is a skip, never a shared-attachment box.
        settings.notePriorities = ['.excalidraw.md'];
        settings.collectAttachmentUsedByMultipleNotesMode = CollectAttachmentUsedByMultipleNotesMode.Skip;
        getFileByPath.mockReturnValue(null);

        await runSingleFile(note);

        expect(mockRenameSafe).not.toHaveBeenCalled();
        expect(mockSelectMode).not.toHaveBeenCalled();
        expect(warnSpy).toHaveBeenCalledWith(expect.stringContaining('could not be resolved'));
      });

      it('should name the higher-priority note when the winner is not the collected note', async () => {
        // Issue #75: the image is handed to the drawing, which outranks `note.md`. Doing that in
        // silence leaves the user unable to see who really owns it - "allows user to see the notes of
        // higher priority that are referencing the image".
        settings.notePriorities = ['.excalidraw.md', '.md'];
        const noticeTexts = captureFragmentNoticeTexts(pluginNoticeComponent);

        await runSingleFile(note);

        expect(noticeTexts.join('\n')).toContain('drawing.excalidraw.md');
        // It only informs, so it hides by itself, but a second one must not replace it.
        expect(vi.mocked(pluginNoticeComponent).showNotice).toHaveBeenCalledWith(expect.anything(), { mode: PluginNoticeMode.Separate });
      });

      it('should name every note above the collected one, not only the winner', async () => {
        // `a.md` wins, but `b.md` also outranks the drawing, and the question the report answers is
        // "who outranks me?" rather than "who won?".
        mockGetBacklinksForFileSafe.mockResolvedValue(createBacklinks(['a.md', 'b.md', 'drawing.excalidraw.md']));
        settings.notePriorities = ['a.md', '.md', '.excalidraw.md'];
        const noticeTexts = captureFragmentNoticeTexts(pluginNoticeComponent);

        await runSingleFile(createFile('drawing.excalidraw.md'));

        const noticeText = noticeTexts.join('\n');
        expect(noticeText).toContain('a.md');
        expect(noticeText).toContain('b.md');
      });

      it('should report the higher-priority note when it already holds the attachment', async () => {
        // The reporter's own screenshot: nothing moves, so without this the collect says nothing at
        // all. Issue #73's silence was about the collected note BEING the winner, which is not this.
        settings.notePriorities = ['.excalidraw.md', '.md'];
        getProperAttachmentPath.mockResolvedValue(null);
        const noticeTexts = captureFragmentNoticeTexts(pluginNoticeComponent);

        await runSingleFile(note);

        expect(mockRenameSafe).not.toHaveBeenCalled();
        expect(noticeTexts.join('\n')).toContain('drawing.excalidraw.md');
      });

      it('should name the same notes in the log as in the higher-priority notice', async () => {
        settings.notePriorities = ['.excalidraw.md', '.md'];

        await runSingleFile(note);

        expect(consoleDebug).toHaveBeenCalledWith(expect.stringContaining('- drawing.excalidraw.md'));
      });

      it('should stay quiet when the collected note is the winner', async () => {
        // Issue #73's rule, which issue #75 must not undo: nothing outranks the collected note, so
        // there is nobody to name.
        settings.notePriorities = ['.md', '.excalidraw.md'];
        const noticeTexts = captureFragmentNoticeTexts(pluginNoticeComponent);

        await runSingleFile(note);

        expect(noticeTexts).toEqual([]);
      });

      it('should stay quiet outside a single-note run', async () => {
        // A folder-wide or vault-wide collect visits notes the user never singled out, so the same
        // report there would be a box per attachment.
        settings.notePriorities = ['.excalidraw.md', '.md'];
        const noticeTexts = captureFragmentNoticeTexts(pluginNoticeComponent);
        isFileMock.mockReturnValue(false);
        isFolderMock.mockReturnValue(false);
        shouldConfirmMock.mockResolvedValue(true);
        mockAbortSignalAny.mockReturnValue(new AbortController().signal);
        mockLoop.mockImplementation(async (options) => {
          await castTo<LoopOptionsLike>(options).processItem(note);
        });

        collector.collectAttachmentsInAbstractFiles([strictProxy<TAbstractFile>({ path: 'folder' })]);
        const queueParams = castTo<QueueParamsLike>(mockAddToQueue.mock.calls[0]?.[0]);
        await queueParams.operationFunction(new AbortController().signal);

        expect(noticeTexts).toEqual([]);
      });

      it('should leave a singly-referenced attachment alone', async () => {
        settings.notePriorities = ['.md'];
        mockGetBacklinksForFileSafe.mockResolvedValue(createBacklinks(['note.md']));

        await runSingleFile(note);

        expect(getProperAttachmentPath).toHaveBeenLastCalledWith(expect.objectContaining({ noteFilePath: 'note.md' }));
        expect(mockRenameSafe).toHaveBeenCalledTimes(1);
      });
    });

    describe('attachment unit folders', () => {
      const UNIT_FOLDER_PATH = 'old-folder/page_files';

      beforeEach(() => {
        vi.mocked(settings.isAttachmentUnitFolder).mockImplementation((path) => path === UNIT_FOLDER_PATH);
        mockGetBacklinksForFileSafe.mockResolvedValue(createBacklinks(['note.md']));
        getProperAttachmentPath.mockResolvedValue('attachments/img.png');
      });

      it('should move the whole folder instead of the single linked file', async () => {
        // The folder lands in the note's attachment folder under its own name, so the tree's internal
        // shape - and every relative link inside it - survives.
        const unitFolder = strictProxy<TFolder>({ path: UNIT_FOLDER_PATH });
        getFolderByPath.mockReturnValue(unitFolder);
        mockGetLinks.mockReturnValue([createReference()]);
        mockExtractLinkFile.mockReturnValue(createFile(`${UNIT_FOLDER_PATH}/img/logo.png`));
        mockRenameSafe.mockResolvedValue('attachments/page_files');

        await runSingleFile(note);

        expect(mockRenameSafe).toHaveBeenCalledWith({
          app,
          newPath: 'attachments/page_files',
          oldPathOrAbstractFile: unitFolder
        });
      });

      it('should clean up the folder the unit folder vacated, not one carried away with it', async () => {
        // The attachment's own parent is carried away inside the tree, so cleaning it up sweeps a path
        // that no longer exists and leaves the folder the unit folder actually left behind (issue #69).
        getFolderByPath.mockReturnValue(strictProxy<TFolder>({ path: UNIT_FOLDER_PATH }));
        mockGetLinks.mockReturnValue([createReference()]);
        mockExtractLinkFile.mockReturnValue(createFile(`${UNIT_FOLDER_PATH}/img/logo.png`));
        mockRenameSafe.mockResolvedValue('attachments/page_files');

        await runSingleFile(note);

        expect(mockCleanupEmptyFolders).toHaveBeenCalledWith({
          app,
          emptyFolderBehavior: EmptyFolderBehavior.DeleteWithEmptyParents,
          folderPaths: ['old-folder']
        });
      });

      it('should skip a second link that the first link already carried away inside the folder', async () => {
        // The link snapshot still names the old path, so without this the file reads as unresolvable
        // and would be reported as a broken link rather than as work already done.
        getFolderByPath.mockReturnValue(strictProxy<TFolder>({ path: UNIT_FOLDER_PATH }));
        mockGetLinks.mockReturnValue([createReference(), createReference()]);
        mockExtractLinkFile
          .mockReturnValueOnce(createFile(`${UNIT_FOLDER_PATH}/first.png`))
          .mockReturnValueOnce(createFile(`${UNIT_FOLDER_PATH}/second.png`));
        mockRenameSafe.mockResolvedValue('attachments/page_files');

        await runSingleFile(note);

        expect(mockRenameSafe).toHaveBeenCalledTimes(1);
      });

      it('should still move a later attachment that sits outside the folder already carried away', async () => {
        getFolderByPath.mockReturnValue(strictProxy<TFolder>({ path: UNIT_FOLDER_PATH }));
        mockGetLinks.mockReturnValue([createReference(), createReference()]);
        mockExtractLinkFile
          .mockReturnValueOnce(createFile(`${UNIT_FOLDER_PATH}/inside.png`))
          .mockReturnValueOnce(createFile('elsewhere/outside.png'));
        mockRenameSafe.mockResolvedValue('attachments/whatever');

        await runSingleFile(note);

        expect(mockRenameSafe).toHaveBeenCalledTimes(2);
        expect(mockRenameSafe).toHaveBeenLastCalledWith({
          app,
          newPath: 'attachments/img.png',
          oldPathOrAbstractFile: 'elsewhere/outside.png'
        });
      });

      it('should warn and move nothing when the folder cannot be resolved', async () => {
        getFolderByPath.mockReturnValue(null);
        mockGetLinks.mockReturnValue([createReference()]);
        mockExtractLinkFile.mockReturnValue(createFile(`${UNIT_FOLDER_PATH}/img.png`));

        await runSingleFile(note);

        expect(mockRenameSafe).not.toHaveBeenCalled();
        expect(warnSpy).toHaveBeenCalledWith(expect.stringContaining(`attachment unit folder ${UNIT_FOLDER_PATH}`));
      });

      it('should still move a single file that belongs to no unit folder', async () => {
        mockGetLinks.mockReturnValue([createReference()]);
        mockExtractLinkFile.mockReturnValue(createFile('old-folder/img.png'));
        mockRenameSafe.mockResolvedValue('attachments/img.png');

        await runSingleFile(note);

        expect(mockRenameSafe).toHaveBeenCalledWith({
          app,
          newPath: 'attachments/img.png',
          oldPathOrAbstractFile: 'old-folder/img.png'
        });
      });

      it('should skip rather than copy a unit-folder attachment referenced by multiple notes', async () => {
        // Copying the lone file out of the folder produces exactly the broken attachment the unit
        // designation exists to prevent.
        settings.collectAttachmentUsedByMultipleNotesMode = CollectAttachmentUsedByMultipleNotesMode.Copy;
        getFolderByPath.mockReturnValue(strictProxy<TFolder>({ path: UNIT_FOLDER_PATH }));
        mockGetLinks.mockReturnValue([createReference()]);
        mockExtractLinkFile.mockReturnValue(createFile(`${UNIT_FOLDER_PATH}/img.png`));
        mockGetBacklinksForFileSafe.mockResolvedValue(createBacklinks(['note.md', 'other.md']));

        await runSingleFile(note);

        expect(mockCopySafe).not.toHaveBeenCalled();
        expect(mockRenameSafe).not.toHaveBeenCalled();
      });
    });

    describe('multiple backlinks', () => {
      beforeEach(() => {
        mockGetLinks.mockReturnValue([createReference()]);
        mockExtractLinkFile.mockReturnValue(createFile('img.png'));
        mockGetBacklinksForFileSafe.mockResolvedValue(createBacklinks(['note.md', 'other.md']));
      });

      it('should cancel and abort in Cancel mode', async () => {
        settings.collectAttachmentUsedByMultipleNotesMode = CollectAttachmentUsedByMultipleNotesMode.Cancel;
        await runSingleFile(note);
        expect(errorSpy).toHaveBeenCalledWith(expect.stringContaining('referenced by multiple notes'));
        expect(mockSelectMode).toHaveBeenCalledWith({
          app,
          attachmentPath: 'img.png',
          backlinks: ['note.md', 'other.md'],
          isCancelMode: true,
          noPriorityWinnerReason: NoPriorityWinnerReason.EmptyList
        });
      });

      it('should not re-invoke selectMode in Cancel mode when the setting is not Cancel', async () => {
        // Setting is Prompt; selectMode resolves to Cancel. The recursive apply then logs the
        // cancel error but does NOT call selectMode again, since the setting itself is not Cancel.
        settings.collectAttachmentUsedByMultipleNotesMode = CollectAttachmentUsedByMultipleNotesMode.Prompt;
        mockSelectMode.mockResolvedValue({
          mode: CollectAttachmentUsedByMultipleNotesMode.Cancel,
          shouldUseSameActionForOtherProblematicAttachments: false
        });
        await runSingleFile(note);
        expect(mockSelectMode).toHaveBeenCalledTimes(1);
        expect(errorSpy).toHaveBeenCalledWith(expect.stringContaining('referenced by multiple notes'));
      });

      it('copies unlinked companions beside the base in Copy mode', async () => {
        settings.sidecarExtensions.push('p7s');
        settings.collectAttachmentUsedByMultipleNotesMode = CollectAttachmentUsedByMultipleNotesMode.Copy;
        app.vault.getFiles = (): TFile[] => [createFile('img.png'), createFile('img.png.p7s')];
        app.vault.getAbstractFileByPathInsensitive = (): null => null;
        mockCopySafe.mockImplementation(({ newPath }) => Promise.resolve(newPath));
        await runSingleFile(note);
        expect(mockCopySafe).toHaveBeenCalledWith({ app, newPath: 'attachments/img.png.p7s', oldPathOrFile: 'img.png.p7s' });
      });

      it('should copy and rewrite links in Copy mode', async () => {
        settings.collectAttachmentUsedByMultipleNotesMode = CollectAttachmentUsedByMultipleNotesMode.Copy;
        mockCopySafe.mockResolvedValue('attachments/img.png');
        let matchingResult: unknown;
        let nonMatchingResult: unknown;
        mockEditLinks.mockImplementation(async ({ referenceConverter }) => {
          matchingResult = await referenceConverter(createReference({ link: 'img.png' }));
          nonMatchingResult = await referenceConverter(createReference({ link: 'other.png' }));
        });
        mockExtractLinkFile.mockImplementation(({ reference }) => createFile(reference.link === 'other.png' ? 'other.png' : 'img.png'));
        mockUpdateLink.mockReturnValue('![](attachments/img.png)');
        await runSingleFile(note);
        expect(mockCopySafe).toHaveBeenCalledWith({
          app,
          newPath: 'attachments/img.png',
          oldPathOrFile: 'img.png'
        });
        expect(matchingResult).toBe('![](attachments/img.png)');
        expect(nonMatchingResult).toBeUndefined();
        expect(mockUpdateLink).toHaveBeenCalledWith(expect.objectContaining({ shouldUpdateFileNameAlias: false }));
        expect(mockRememberFormerName).toHaveBeenCalledExactlyOnceWith({ fileName: 'img.png', newPath: 'attachments/img.png', oldPath: 'img.png' });
      });

      it('should point the note at an identical copy already at the destination instead of copying again', async () => {
        settings.collectAttachmentUsedByMultipleNotesMode = CollectAttachmentUsedByMultipleNotesMode.Copy;
        mockFindIdenticalAttachmentFile.mockResolvedValue(createFile('attachments/img.png'));
        let matchingResult: unknown;
        mockEditLinks.mockImplementation(async ({ referenceConverter }) => {
          matchingResult = await referenceConverter(createReference({ link: 'img.png' }));
        });
        mockExtractLinkFile.mockReturnValue(createFile('img.png'));
        mockUpdateLink.mockReturnValue('![](attachments/img.png)');
        await runSingleFile(note);
        expect(mockFindIdenticalAttachmentFile).toHaveBeenCalledExactlyOnceWith({
          app,
          attachmentPathOrFile: 'img.png',
          destinationPath: 'attachments/img.png',
          pluginSettingsComponent
        });
        expect(mockCopySafe).not.toHaveBeenCalled();
        // The other notes still use the original, so nothing is merged or trashed.
        expect(mockMergeIntoIdenticalAttachment).not.toHaveBeenCalled();
        expect(mockRememberFormerName).not.toHaveBeenCalled();
        expect(mockUpdateLink).toHaveBeenCalledWith(expect.objectContaining({ newTargetPathOrFile: 'attachments/img.png' }));
        expect(matchingResult).toBe('![](attachments/img.png)');
      });

      it('should not record any vacated folder in Copy mode', async () => {
        settings.collectAttachmentUsedByMultipleNotesMode = CollectAttachmentUsedByMultipleNotesMode.Copy;
        mockCopySafe.mockResolvedValue('attachments/img.png');
        await runSingleFile(note);
        expect(mockCleanupEmptyFolders).toHaveBeenCalledWith({
          app,
          emptyFolderBehavior: EmptyFolderBehavior.DeleteWithEmptyParents,
          folderPaths: []
        });
      });

      it('should skip Copy mode when the new attachment path is null', async () => {
        settings.collectAttachmentUsedByMultipleNotesMode = CollectAttachmentUsedByMultipleNotesMode.Copy;
        getProperAttachmentPath.mockResolvedValue(null);
        await runSingleFile(note);
        expect(mockCopySafe).not.toHaveBeenCalled();
        expect(warnSpy).toHaveBeenCalledWith(expect.stringContaining('already in the destination folder'));
      });

      it('should move in Move mode', async () => {
        settings.collectAttachmentUsedByMultipleNotesMode = CollectAttachmentUsedByMultipleNotesMode.Move;
        mockRenameSafe.mockResolvedValue('attachments/img.png');
        await runSingleFile(note);
        expect(mockRenameSafe).toHaveBeenCalledWith({
          app,
          newPath: 'attachments/img.png',
          oldPathOrAbstractFile: 'img.png'
        });
      });

      it('should skip Move mode when the new attachment path is null', async () => {
        settings.collectAttachmentUsedByMultipleNotesMode = CollectAttachmentUsedByMultipleNotesMode.Move;
        getProperAttachmentPath.mockResolvedValue(null);
        await runSingleFile(note);
        expect(mockRenameSafe).not.toHaveBeenCalled();
        expect(warnSpy).toHaveBeenCalledWith(expect.stringContaining('already in the destination folder'));
      });

      it('should skip in Skip mode', async () => {
        settings.collectAttachmentUsedByMultipleNotesMode = CollectAttachmentUsedByMultipleNotesMode.Skip;
        await runSingleFile(note);
        expect(warnSpy).toHaveBeenCalledWith(expect.stringContaining('referenced by multiple notes'));
        expect(mockRenameSafe).not.toHaveBeenCalled();
      });

      it('should prompt and apply the chosen mode', async () => {
        settings.collectAttachmentUsedByMultipleNotesMode = CollectAttachmentUsedByMultipleNotesMode.Prompt;
        mockSelectMode.mockResolvedValue({
          mode: CollectAttachmentUsedByMultipleNotesMode.Move,
          shouldUseSameActionForOtherProblematicAttachments: false
        });
        mockRenameSafe.mockResolvedValue('attachments/img.png');
        await runSingleFile(note);
        expect(mockSelectMode).toHaveBeenCalledWith({
          app,
          attachmentPath: 'img.png',
          backlinks: ['note.md', 'other.md'],
          noPriorityWinnerReason: NoPriorityWinnerReason.EmptyList
        });
        expect(mockRenameSafe).toHaveBeenCalled();
      });

      it('should remember the chosen mode for other attachments when requested', async () => {
        settings.collectAttachmentUsedByMultipleNotesMode = CollectAttachmentUsedByMultipleNotesMode.Prompt;
        mockSelectMode.mockResolvedValue({
          mode: CollectAttachmentUsedByMultipleNotesMode.Skip,
          shouldUseSameActionForOtherProblematicAttachments: true
        });
        await runSingleFile(note);
        // Second link in the same note must reuse the remembered Skip mode without re-prompting.
        mockGetLinks.mockReturnValue([createReference({ link: 'a.png' }), createReference({ link: 'b.png' })]);
        mockExtractLinkFile.mockImplementation(({ reference }) => createFile(reference.link));
        mockGetBacklinksForFileSafe.mockResolvedValue(createBacklinks(['note.md', 'other.md']));
        mockSelectMode.mockClear();
        await runSingleFile(note);
        expect(mockSelectMode).toHaveBeenCalledTimes(1);
      });

      it('should throw for an unknown mode', async () => {
        settings.collectAttachmentUsedByMultipleNotesMode = castTo<CollectAttachmentUsedByMultipleNotesMode>('Unknown');
        await expect(runSingleFile(note)).rejects.toThrow('Unknown collect attachment used by multiple notes mode');
        expect(mockRenameSafe).not.toHaveBeenCalled();
      });

      it('should use the context mode when present', async () => {
        settings.collectAttachmentUsedByMultipleNotesMode = CollectAttachmentUsedByMultipleNotesMode.Prompt;
        mockSelectMode.mockResolvedValue({
          mode: CollectAttachmentUsedByMultipleNotesMode.Skip,
          shouldUseSameActionForOtherProblematicAttachments: true
        });
        mockGetLinks.mockReturnValue([createReference({ link: 'a.png' }), createReference({ link: 'b.png' })]);
        mockExtractLinkFile.mockImplementation(({ reference }) => createFile(reference.link));
        await runSingleFile(note);
        // Prompt chosen once, then context mode (Skip) reused for the second link.
        expect(mockSelectMode).toHaveBeenCalledTimes(1);
        expect(warnSpy).toHaveBeenCalledWith(expect.stringContaining('referenced by multiple notes'));
      });

      it('should return early on a subsequent link iteration once context becomes aborted', async () => {
        // Two links: the first triggers Cancel (aborting context), so the second link
        // iteration returns early before requesting its backlinks.
        settings.collectAttachmentUsedByMultipleNotesMode = CollectAttachmentUsedByMultipleNotesMode.Cancel;
        mockGetLinks.mockReturnValue([createReference({ link: 'a.png' }), createReference({ link: 'b.png' })]);
        mockExtractLinkFile.mockImplementation(({ reference }) => createFile(reference.link));
        await runSingleFile(note);
        expect(mockGetBacklinksForFileSafe).toHaveBeenCalledTimes(1);
      });

      it('should collect normally when the only extra backlink is an excluded note', async () => {
        // Configured Cancel, but the second backlink matches the multiple-notes-check exclusion,
        // so the effective count drops to one and the attachment is moved normally.
        settings.collectAttachmentUsedByMultipleNotesMode = CollectAttachmentUsedByMultipleNotesMode.Cancel;
        vi.mocked(settings.isExcludedFromMultipleNotesCheck).mockImplementation((path) => path === 'other.md');
        mockRenameSafe.mockResolvedValue('attachments/img.png');
        await runSingleFile(note);
        expect(mockSelectMode).not.toHaveBeenCalled();
        expect(errorSpy).not.toHaveBeenCalled();
        expect(mockRenameSafe).toHaveBeenCalledWith({
          app,
          newPath: 'attachments/img.png',
          oldPathOrAbstractFile: 'img.png'
        });
      });

      it('should still handle multiple notes when only one of several backlinks is excluded', async () => {
        // Three backlinks, one is an excluded note; the two real notes still trigger the Cancel handling,
        // and the modal lists only the two real notes.
        settings.collectAttachmentUsedByMultipleNotesMode = CollectAttachmentUsedByMultipleNotesMode.Cancel;
        mockGetBacklinksForFileSafe.mockResolvedValue(createBacklinks(['note.md', 'other.md', 'drawing.excalidraw.md']));
        vi.mocked(settings.isExcludedFromMultipleNotesCheck).mockImplementation((path) => path === 'drawing.excalidraw.md');
        await runSingleFile(note);
        expect(mockSelectMode).toHaveBeenCalledWith({
          app,
          attachmentPath: 'img.png',
          backlinks: ['note.md', 'other.md'],
          isCancelMode: true,
          noPriorityWinnerReason: NoPriorityWinnerReason.EmptyList
        });
      });

      it('should collect an attachment whose file type is exempt, however many notes reference it', async () => {
        // Issue #80: the point of the extension list is that a deliberately shared file type never asks the
        // question at all, so the configured Cancel is never reached and the attachment moves like any other.
        settings.collectAttachmentUsedByMultipleNotesMode = CollectAttachmentUsedByMultipleNotesMode.Cancel;
        mockGetBacklinksForFileSafe.mockResolvedValue(createBacklinks(['note.md', 'other.md', 'third.md']));
        vi.mocked(settings.isExtensionExcludedFromMultipleNotesCheck).mockImplementation((path) => path === 'img.png');
        mockRenameSafe.mockResolvedValue('attachments/img.png');

        await runSingleFile(note);

        expect(mockSelectMode).not.toHaveBeenCalled();
        expect(errorSpy).not.toHaveBeenCalled();
        expect(mockRenameSafe).toHaveBeenCalledWith({
          app,
          newPath: 'attachments/img.png',
          oldPathOrAbstractFile: 'img.png'
        });
      });

      it('should ask about an attachment whose file type is NOT exempt, so the list is not a blanket switch', async () => {
        settings.collectAttachmentUsedByMultipleNotesMode = CollectAttachmentUsedByMultipleNotesMode.Cancel;
        vi.mocked(settings.isExtensionExcludedFromMultipleNotesCheck).mockImplementation((path) => path === 'other-file.af');

        await runSingleFile(note);

        expect(mockSelectMode).toHaveBeenCalledTimes(1);
      });

      it('should judge the exemption by the ATTACHMENT path, not by any of the referencing notes', async () => {
        // The two axes are easy to conflate, and conflating them here would exempt every attachment of a
        // note that happens to share the listed suffix.
        settings.collectAttachmentUsedByMultipleNotesMode = CollectAttachmentUsedByMultipleNotesMode.Cancel;

        await runSingleFile(note);

        expect(vi.mocked(settings.isExtensionExcludedFromMultipleNotesCheck)).toHaveBeenCalledWith('img.png');
        expect(vi.mocked(settings.isExtensionExcludedFromMultipleNotesCheck)).not.toHaveBeenCalledWith('note.md');
        expect(vi.mocked(settings.isExtensionExcludedFromMultipleNotesCheck)).not.toHaveBeenCalledWith('other.md');
      });
    });

    it('should show the notice while running and hide it in the finally block', async () => {
      const hideSpy = vi.spyOn(Notice.prototype, 'hide');
      mockGetLinks.mockReturnValue([]);
      await runSingleFile(note);
      expect(hideSpy).toHaveBeenCalled();
      hideSpy.mockRestore();
    });

    describe('raw path safety scan', () => {
      beforeEach(() => {
        mockGetLinks.mockReturnValue([createReference()]);
        mockExtractLinkFile.mockReturnValue(createFile('img.png'));
        mockGetBacklinksForFileSafe.mockResolvedValue(createBacklinks(['note.md']));
        mockRenameSafe.mockResolvedValue('attachments/img.png');
        settings.shouldSkipCollectingAttachmentsReferencedByRawPath = true;
      });

      it('should not scan when the setting is off', async () => {
        settings.shouldSkipCollectingAttachmentsReferencedByRawPath = false;
        await runSingleFile(note);
        expect(getMarkdownFiles).not.toHaveBeenCalled();
        expect(mockRenameSafe).toHaveBeenCalled();
      });

      it('should skip and report an attachment referenced by a raw path in a non-indexed note', async () => {
        getMarkdownFiles.mockReturnValue([createFile('other.md')]);
        cachedRead.mockResolvedValue('<img src="img.png">');
        const showNoticeSpy = vi.spyOn(pluginNoticeComponent, 'showNotice');
        await runSingleFile(note);
        expect(mockRenameSafe).not.toHaveBeenCalled();
        expect(warnSpy).toHaveBeenCalledWith(expect.stringContaining('referenced by a raw path'));
        expect(showNoticeSpy.mock.calls.some((call) => typeof call[0] === 'string' && call[0].includes('raw path'))).toBe(true);
        showNoticeSpy.mockRestore();
      });

      it('should collect normally when no non-indexed note references the attachment', async () => {
        getMarkdownFiles.mockReturnValue([createFile('unrelated.md')]);
        cachedRead.mockResolvedValue('no references here');
        await runSingleFile(note);
        expect(cachedRead).toHaveBeenCalled();
        expect(mockRenameSafe).toHaveBeenCalledWith({
          app,
          newPath: 'attachments/img.png',
          oldPathOrAbstractFile: 'img.png'
        });
      });

      it('should ignore notes that reference the attachment via an indexed link', async () => {
        // The note holding the indexed backlink is skipped by the scan, so its own embed does not
        // count as a raw-path reference and the attachment is still collected.
        getMarkdownFiles.mockReturnValue([createFile('note.md')]);
        cachedRead.mockResolvedValue('![[img.png]]');
        await runSingleFile(note);
        expect(cachedRead).not.toHaveBeenCalled();
        expect(mockRenameSafe).toHaveBeenCalled();
      });
    });

    describe('canvas references', () => {
      beforeEach(() => {
        isCanvasFileMock.mockReturnValue(true);
        mockExtractLinkFile.mockReturnValue(createFile('img.png'));
        mockGetBacklinksForFileSafe.mockResolvedValue(createBacklinks(['note.md']));
        mockRenameSafe.mockResolvedValue('attachments/img.png');
        mockCopySafe.mockResolvedValue('attachments/img.png');
        mockUpdateLink.mockReturnValue('![[attachments/img.png]]');
      });

      it('should rewrite a canvas text-node embed after moving the attachment', async () => {
        const textRef = createCanvasTextNodeReference();
        mockGetCanvasReferences.mockResolvedValue([textRef]);
        await runSingleFile(note);
        expect(mockRenameSafe).toHaveBeenCalledWith({
          app,
          newPath: 'attachments/img.png',
          oldPathOrAbstractFile: 'img.png'
        });
        expect(mockUpdateLink).toHaveBeenCalledWith(expect.objectContaining({
          newTargetPathOrFile: 'attachments/img.png',
          oldTargetPathOrFile: 'img.png',
          reference: textRef.originalReference,
          shouldUpdateFileNameAlias: false
        }));
        expect(mockApplyFileChanges).toHaveBeenCalledTimes(1);
        const applyParams = castTo<ApplyFileChangesParamsLike>(mockApplyFileChanges.mock.calls[0]?.[0]);
        expect(applyParams.pathOrFile).toBe(note);
        expect(applyParams.changesProvider).toHaveLength(1);
        expect(applyParams.changesProvider[0]?.newContent).toBe('![[attachments/img.png]]');
        expect(applyParams.changesProvider[0]?.reference).toBe(textRef);
      });

      it('should not rewrite a canvas file-node link on move (Obsidian core handles it)', async () => {
        mockGetCanvasReferences.mockResolvedValue([createCanvasFileNodeReference()]);
        await runSingleFile(note);
        expect(mockRenameSafe).toHaveBeenCalled();
        expect(mockApplyFileChanges).not.toHaveBeenCalled();
      });

      it('should rewrite a canvas file-node link when the attachment is copied', async () => {
        const fileRef = createCanvasFileNodeReference();
        settings.collectAttachmentUsedByMultipleNotesMode = CollectAttachmentUsedByMultipleNotesMode.Copy;
        mockGetBacklinksForFileSafe.mockResolvedValue(createBacklinks(['note.md', 'other.md']));
        mockGetCanvasReferences.mockResolvedValue([fileRef]);
        await runSingleFile(note);
        expect(mockCopySafe).toHaveBeenCalled();
        expect(mockApplyFileChanges).toHaveBeenCalledTimes(1);
        const applyParams = castTo<ApplyFileChangesParamsLike>(mockApplyFileChanges.mock.calls[0]?.[0]);
        expect(applyParams.changesProvider).toHaveLength(1);
        // A file-node prop is a raw path, not a formatted embed.
        expect(applyParams.changesProvider[0]?.newContent).toBe('attachments/img.png');
        expect(applyParams.changesProvider[0]?.reference).toBe(fileRef);
      });

      it('should rewrite the collected canvas itself when the attachment is merged into an identical file', async () => {
        const fileRef = createCanvasFileNodeReference();
        mockGetCanvasReferences.mockResolvedValue([fileRef]);
        mockFindIdenticalAttachmentFile.mockResolvedValue(createFile('attachments/img.png'));
        await runSingleFile(note);
        expect(mockRenameSafe).not.toHaveBeenCalled();
        // Nothing was renamed, so Obsidian core rewrites no file node: the collector has to.
        const applyParams = castTo<ApplyFileChangesParamsLike>(mockApplyFileChanges.mock.calls[0]?.[0]);
        expect(applyParams.pathOrFile).toBe(note);
        expect(applyParams.changesProvider[0]?.newContent).toBe('attachments/img.png');
        expect(applyParams.changesProvider[0]?.reference).toBe(fileRef);
      });

      it('should rewrite a canvas text-node embed when the attachment is copied', async () => {
        const textRef = createCanvasTextNodeReference();
        settings.collectAttachmentUsedByMultipleNotesMode = CollectAttachmentUsedByMultipleNotesMode.Copy;
        mockGetBacklinksForFileSafe.mockResolvedValue(createBacklinks(['note.md', 'other.md']));
        mockGetCanvasReferences.mockResolvedValue([textRef]);
        await runSingleFile(note);
        expect(mockCopySafe).toHaveBeenCalled();
        const applyParams = castTo<ApplyFileChangesParamsLike>(mockApplyFileChanges.mock.calls[0]?.[0]);
        expect(applyParams.changesProvider).toHaveLength(1);
        expect(applyParams.changesProvider[0]?.newContent).toBe('![[attachments/img.png]]');
        expect(applyParams.changesProvider[0]?.reference).toBe(textRef);
      });

      it('should rewrite the text embed even when the same attachment is also a file node', async () => {
        const fileRef = createCanvasFileNodeReference();
        const textRef = createCanvasTextNodeReference();
        mockGetCanvasReferences.mockResolvedValue([fileRef, textRef]);
        await runSingleFile(note);
        // The attachment is moved only once (deduplicated), yet both references are handled.
        // The file node is rewritten by Obsidian core; the text embed by our rewrite.
        expect(mockRenameSafe).toHaveBeenCalledTimes(1);
        const applyParams = castTo<ApplyFileChangesParamsLike>(mockApplyFileChanges.mock.calls[0]?.[0]);
        expect(applyParams.changesProvider).toHaveLength(1);
        expect(applyParams.changesProvider[0]?.reference).toBe(textRef);
      });

      it('should not rewrite canvas references when no attachment is moved', async () => {
        mockGetCanvasReferences.mockResolvedValue([createCanvasTextNodeReference()]);
        getProperAttachmentPath.mockResolvedValue(null);
        await runSingleFile(note);
        expect(mockRenameSafe).not.toHaveBeenCalled();
        expect(mockApplyFileChanges).not.toHaveBeenCalled();
      });

      it('should skip a canvas reference that cannot be resolved to a file', async () => {
        mockGetCanvasReferences.mockResolvedValue([createCanvasTextNodeReference()]);
        mockExtractLinkFile.mockReturnValue(null);
        await runSingleFile(note);
        expect(mockApplyFileChanges).not.toHaveBeenCalled();
      });
    });
  });

  describe('collectAttachmentsInAbstractFilesImpl (via queue operationFunction)', () => {
    async function runOperation(abstractFiles: TAbstractFile[]): Promise<void> {
      collector.collectAttachmentsInAbstractFiles(abstractFiles);
      const params = castTo<QueueParamsLike>(mockAddToQueue.mock.calls[0]?.[0]);
      await params.operationFunction(new AbortController().signal);
    }

    beforeEach(() => {
      mockAbortSignalAny.mockReturnValue(new AbortController().signal);
      mockLoop.mockResolvedValue(undefined);
    });

    it('should throw when the signal is already aborted', async () => {
      collector.collectAttachmentsInAbstractFiles([]);
      const params = castTo<QueueParamsLike>(mockAddToQueue.mock.calls[0]?.[0]);
      const controller = new AbortController();
      controller.abort();
      await expect(params.operationFunction(controller.signal)).rejects.toThrow();
    });

    it('should notice and return when the single file path is ignored', async () => {
      isFileMock.mockReturnValue(true);
      vi.mocked(settings.isPathIgnored).mockReturnValue(true);
      await runOperation([createFile('ignored.md')]);
      expect(mockLoop).not.toHaveBeenCalled();
      expect(warnSpy).toHaveBeenCalledWith(expect.stringContaining('note path is ignored'));
    });

    it('should return when confirmation is declined for multiple files', async () => {
      isFileMock.mockReturnValue(true);
      shouldConfirmMock.mockResolvedValue(false);
      await runOperation([createFile('a.md'), createFile('b.md')]);
      expect(mockLoop).not.toHaveBeenCalled();
    });

    it('should collect notes from files and folders and run the loop', async () => {
      const noteFile = createFile('a.md');
      const folder = strictProxy<TAbstractFile>({ path: 'folder' });
      const childNote = createFile('folder/c.md');
      isFileMock.mockImplementation((f) => f === noteFile || f === childNote);
      isFolderMock.mockImplementation((f) => f === folder);
      isNoteMock.mockReturnValue(true);
      shouldConfirmMock.mockResolvedValue(true);
      const recurseSpy = vi.spyOn(Vault, 'recurseChildren').mockImplementation((_root, callback) => {
        callback(childNote);
      });
      try {
        await runOperation([noteFile, folder]);
      } finally {
        recurseSpy.mockRestore();
      }
      const loopOptions = castTo<LoopOptionsLike>(mockLoop.mock.calls[0]?.[0]);
      expect(loopOptions.items).toEqual([noteFile, childNote]);
      expect(consoleDebug).toHaveBeenCalledWith(expect.stringContaining('Collect attachments in files'));
    });

    it('should skip a non-note child during folder recursion', async () => {
      const folder = strictProxy<TAbstractFile>({ path: 'folder' });
      const childNonNote = createFile('folder/img.png');
      isFileMock.mockReturnValue(false);
      isFolderMock.mockImplementation((f) => f === folder);
      isNoteMock.mockReturnValue(false);
      shouldConfirmMock.mockResolvedValue(true);
      const recurseSpy = vi.spyOn(Vault, 'recurseChildren').mockImplementation((_root, callback) => {
        callback(childNonNote);
      });
      try {
        await runOperation([folder]);
      } finally {
        recurseSpy.mockRestore();
      }
      const loopOptions = castTo<LoopOptionsLike>(mockLoop.mock.calls[0]?.[0]);
      expect(loopOptions.items).toEqual([]);
    });

    it('should not collect a single file that is not a note', async () => {
      const fileNote = createFile('a.md');
      isFileMock.mockReturnValue(true);
      isNoteMock.mockReturnValue(false);
      shouldConfirmMock.mockResolvedValue(true);
      await runOperation([fileNote]);
      const loopOptions = castTo<LoopOptionsLike>(mockLoop.mock.calls[0]?.[0]);
      expect(loopOptions.items).toEqual([]);
    });

    it('should skip an ignored note inside loop processItem', async () => {
      const noteFile = createFile('a.md');
      const otherFile = createFile('b.md');
      isFileMock.mockReturnValue(true);
      isNoteMock.mockReturnValue(true);
      shouldConfirmMock.mockResolvedValue(true);
      vi.mocked(settings.isPathIgnored).mockImplementation((path: string) => path === 'a.md');
      // The plan reads the other note's cache; only what the collect itself reads is under test.
      shouldConfirmMock.mockImplementation(() => {
        mockGetCacheSafe.mockClear();
        return Promise.resolve(true);
      });
      mockLoop.mockImplementation(async (options) => {
        await castTo<LoopOptionsLike>(options).processItem(noteFile);
      });
      await runOperation([noteFile, otherFile]);
      expect(warnSpy).toHaveBeenCalledWith(expect.stringContaining('note path is ignored'));
      expect(mockGetCacheSafe).not.toHaveBeenCalled();
    });

    it('should abort the controller when the context becomes aborted in processItem', async () => {
      const noteFile = createFile('a.md');
      isFileMock.mockReturnValue(true);
      isCanvasFileMock.mockReturnValue(false);
      mockGetLinks.mockReturnValue([createReference()]);
      mockExtractLinkFile.mockReturnValue(createFile('img.png'));
      mockGetCacheSafe.mockResolvedValue(strictProxy<CachedMetadataEx>({}));
      getProperAttachmentPath.mockResolvedValue('attachments/img.png');
      mockGetBacklinksForFileSafe.mockResolvedValue(createBacklinks(['note.md', 'other.md']));
      settings.collectAttachmentUsedByMultipleNotesMode = CollectAttachmentUsedByMultipleNotesMode.Cancel;
      mockLoop.mockImplementation(async (options) => {
        await castTo<LoopOptionsLike>(options).processItem(noteFile);
      });
      await runOperation([noteFile]);
      expect(errorSpy).toHaveBeenCalled();
    });

    it('should return early for a later note once the shared context is aborted', async () => {
      // The first note triggers Cancel (aborting the shared context); the second note then
      // enters collectAttachments with context already aborted and returns before reading its cache.
      const noteFile1 = createFile('a.md');
      const noteFile2 = createFile('b.md');
      isFileMock.mockReturnValue(true);
      isNoteMock.mockReturnValue(true);
      shouldConfirmMock.mockResolvedValue(true);
      isCanvasFileMock.mockReturnValue(false);
      mockGetLinks.mockReturnValue([createReference()]);
      mockExtractLinkFile.mockReturnValue(createFile('img.png'));
      mockGetBacklinksForFileSafe.mockResolvedValue(createBacklinks(['note.md', 'other.md']));
      getProperAttachmentPath.mockResolvedValue('attachments/img.png');
      settings.collectAttachmentUsedByMultipleNotesMode = CollectAttachmentUsedByMultipleNotesMode.Cancel;
      // The plan reads both notes' caches first; only what the collect itself reads is under test.
      shouldConfirmMock.mockImplementation(() => {
        mockGetCacheSafe.mockClear();
        return Promise.resolve(true);
      });
      mockLoop.mockImplementation(async (options) => {
        const typed = castTo<LoopOptionsLike>(options);
        await typed.processItem(noteFile1);
        await typed.processItem(noteFile2);
      });
      await runOperation([noteFile1, noteFile2]);
      // getCacheSafe runs only for the first note; the second returns early on the aborted context.
      expect(mockGetCacheSafe).toHaveBeenCalledTimes(1);
    });

    it('should return when the shared context becomes aborted during the cache read', async () => {
      // The second note is awaiting its cache read when the first note aborts the shared context,
      // so it returns right after the cache read without requesting any backlinks.
      const noteFile1 = createFile('a.md');
      const noteFile2 = createFile('b.md');
      isFileMock.mockReturnValue(true);
      isNoteMock.mockReturnValue(true);
      shouldConfirmMock.mockResolvedValue(true);
      isCanvasFileMock.mockReturnValue(false);
      mockGetLinks.mockReturnValue([createReference()]);
      mockExtractLinkFile.mockReturnValue(createFile('img.png'));
      mockGetBacklinksForFileSafe.mockResolvedValue(createBacklinks(['note.md', 'other.md']));
      getProperAttachmentPath.mockResolvedValue('attachments/img.png');
      settings.collectAttachmentUsedByMultipleNotesMode = CollectAttachmentUsedByMultipleNotesMode.Cancel;

      let resolveNote2Cache: (() => void) | undefined;
      const note2CacheGate = new Promise<void>((resolve) => {
        resolveNote2Cache = resolve;
      });
      // The plan reads both caches and backlinks before the confirm; the gate holds only the collect's read.
      let isConfirmed = false;
      shouldConfirmMock.mockImplementation(() => {
        isConfirmed = true;
        mockGetBacklinksForFileSafe.mockClear();
        return Promise.resolve(true);
      });
      mockGetCacheSafe.mockImplementation(async (_app, fileOrPath) => {
        if (isConfirmed && fileOrPath === noteFile2) {
          await note2CacheGate;
        }
        return strictProxy<CachedMetadataEx>({});
      });

      mockLoop.mockImplementation(async (options) => {
        const typed = castTo<LoopOptionsLike>(options);
        const note2Promise = typed.processItem(noteFile2);
        await typed.processItem(noteFile1);
        // The first note has now aborted the shared context; release the second note's cache read.
        resolveNote2Cache?.();
        await note2Promise;
      });
      await runOperation([noteFile1, noteFile2]);
      // Only the first note reaches the backlinks request; the second returns after its cache read.
      expect(mockGetBacklinksForFileSafe).toHaveBeenCalledTimes(1);
    });

    it('should build progress bar and notice messages', async () => {
      const noteFile = createFile('a.md');
      isFileMock.mockReturnValue(true);
      isNoteMock.mockReturnValue(true);
      shouldConfirmMock.mockResolvedValue(true);
      let noticeMessage: string | undefined;
      mockLoop.mockImplementation(async (options) => {
        noticeMessage = castTo<LoopOptionsLike>(options).buildNoticeMessage({ item: noteFile, iterationString: '1/1' });
        await noopAsync();
      });
      await runOperation([noteFile]);
      expect(noticeMessage).toContain('a.md');
    });
  });
  describe('collect plan for a folder or vault run', () => {
    const NOTE_A = createFile('a.md');
    const NOTE_B = createFile('b.md');
    let referencesByNotePath: Map<string, Reference[]>;

    async function planFor(notes: TFile[], shouldApply = false): Promise<CollectPlan> {
      isFileMock.mockImplementation((f) => notes.includes(castTo<TFile>(f)));
      isNoteMock.mockReturnValue(true);
      shouldConfirmMock.mockResolvedValue(shouldApply);
      collector.collectAttachmentsInAbstractFiles(notes);
      const params = castTo<QueueParamsLike>(mockAddToQueue.mock.calls[0]?.[0]);
      await params.operationFunction(new AbortController().signal);
      const planCall = consoleDebug.mock.calls.find(([message]) => message === 'Collect plan:');
      return castTo<CollectPlan>(planCall?.[1]);
    }

    beforeEach(() => {
      referencesByNotePath = new Map([['a.md', [createReference()]]]);
      mockAbortSignalAny.mockReturnValue(new AbortController().signal);
      mockLoop.mockResolvedValue(undefined);
      isCanvasFileMock.mockReturnValue(false);
      mockGetCacheSafe.mockImplementation((_app, file) => Promise.resolve(castTo<CachedMetadataEx>({ notePath: castTo<TFile>(file).path })));
      mockGetLinks.mockImplementation(({ cache }) => referencesByNotePath.get(castTo<PlanCacheLike>(cache).notePath) ?? []);
      mockExtractLinkFile.mockImplementation(({ reference }) => createFile(reference.link));
      mockGetBacklinksForFileSafe.mockResolvedValue(createBacklinks(['a.md']));
      getProperAttachmentPath.mockResolvedValue('attachments/img.png');
    });

    it('should show the plan in the confirm, with an Apply plan button, and collect nothing when it is cancelled', async () => {
      const plan = await planFor([NOTE_A, NOTE_B]);

      expect(plan.entries).toEqual([
        {
          attachmentPath: 'img.png',
          isUnitFolder: false,
          kind: CollectPlanEntryKind.Move,
          notePath: 'a.md',
          ownerNotePath: null,
          skipReason: null,
          targetPath: 'attachments/img.png'
        }
      ]);
      expect(plan.conflicts).toEqual([]);
      expect(shouldConfirmMock).toHaveBeenCalledWith(expect.objectContaining({ okButtonText: 'Apply plan' }));
      expect(mockLoop).not.toHaveBeenCalled();
      expect(mockRenameSafe).not.toHaveBeenCalled();
      // The dry run asks with its own context, so no token prompts and no original-name notice fires.
      expect(getProperAttachmentPath).toHaveBeenCalledWith(expect.objectContaining({ actionContext: ActionContext.PlanCollectAttachments }));
    });

    it('should collect once the plan is applied', async () => {
      await planFor([NOTE_A, NOTE_B], true);
      expect(mockLoop).toHaveBeenCalled();
    });

    it('should tell a rename from a move and a kept attachment', async () => {
      referencesByNotePath.set('a.md', [createReference({ link: 'r.png' }), createReference({ link: 'k.png' })]);
      getProperAttachmentPath.mockImplementation(({ attachmentFile }) => Promise.resolve(attachmentFile.path === 'r.png' ? 'r-1.png' : null));
      const plan = await planFor([NOTE_A, NOTE_B]);
      expect(plan.entries.map((entry) => [entry.attachmentPath, entry.kind, entry.targetPath])).toEqual([
        ['r.png', CollectPlanEntryKind.Rename, 'r-1.png'],
        ['k.png', CollectPlanEntryKind.Keep, null]
      ]);
    });

    it('should plan a merge into an identical file at the destination', async () => {
      mockFindIdenticalAttachmentFile.mockResolvedValue(createFile('attachments/img.png'));
      const plan = await planFor([NOTE_A, NOTE_B]);
      expect(plan.entries[0]?.kind).toBe(CollectPlanEntryKind.Merge);
    });

    it('should skip an excluded attachment', async () => {
      vi.mocked(settings.isExcludedFromAttachmentCollecting).mockReturnValue(true);
      const plan = await planFor([NOTE_A, NOTE_B]);
      expect(plan.entries[0]).toEqual(expect.objectContaining({ kind: CollectPlanEntryKind.Skip, skipReason: CollectPlanSkipReason.Excluded }));
    });

    it('should skip an attachment referenced by a raw path, without a notice', async () => {
      settings.shouldSkipCollectingAttachmentsReferencedByRawPath = true;
      getMarkdownFiles.mockReturnValue([createFile('other.md')]);
      cachedRead.mockResolvedValue('<img src="img.png">');
      const showNoticeSpy = vi.spyOn(pluginNoticeComponent, 'showNotice');
      const plan = await planFor([NOTE_A, NOTE_B]);
      expect(plan.entries[0]).toEqual(expect.objectContaining({ kind: CollectPlanEntryKind.Skip, skipReason: CollectPlanSkipReason.RawPath }));
      expect(showNoticeSpy).not.toHaveBeenCalledWith(expect.stringContaining('raw path'));
    });

    it('should move an attachment the raw path scan finds no note for', async () => {
      settings.shouldSkipCollectingAttachmentsReferencedByRawPath = true;
      getMarkdownFiles.mockReturnValue([createFile('a.md'), createFile('other.md')]);
      const plan = await planFor([NOTE_A, NOTE_B]);
      expect(plan.entries[0]?.kind).toBe(CollectPlanEntryKind.Move);
    });

    it('should leave out ignored notes, notes with no cache and unresolved references', async () => {
      vi.mocked(settings.isPathIgnored).mockImplementation((path) => path === 'b.md');
      referencesByNotePath.set('b.md', [createReference()]);
      referencesByNotePath.set('c.md', [createReference()]);
      mockGetCacheSafe.mockImplementation((_app, file) => Promise.resolve(castTo<TFile>(file).path === 'c.md' ? null : castTo<CachedMetadataEx>({ notePath: castTo<TFile>(file).path })));
      mockExtractLinkFile.mockReturnValue(null);
      const plan = await planFor([NOTE_A, NOTE_B, createFile('c.md')]);
      expect(plan.entries).toEqual([]);
    });

    it('should read a canvas through its canvas references', async () => {
      isCanvasFileMock.mockImplementation((file) => castTo<TFile>(file).path === 'a.md');
      mockGetCanvasReferences.mockResolvedValue([createCanvasFileNodeReference()]);
      const plan = await planFor([NOTE_A, NOTE_B]);
      expect(mockGetCanvasReferences).toHaveBeenCalled();
      expect(plan.entries).toHaveLength(1);
    });

    it('should plan a unit folder whole, once for all its attachments', async () => {
      vi.mocked(settings.isAttachmentUnitFolder).mockImplementation((path) => path === 'units/u');
      getFolderByPath.mockImplementation((path) => path.startsWith('units') ? strictProxy<TFolder>({ path }) : null);
      referencesByNotePath.set('a.md', [createReference({ link: 'units/u/one.png' }), createReference({ link: 'units/u/two.png' })]);
      const plan = await planFor([NOTE_A, NOTE_B]);
      expect(plan.entries).toEqual([
        expect.objectContaining({ attachmentPath: 'units/u', isUnitFolder: true, kind: CollectPlanEntryKind.Move, targetPath: 'attachments/u' })
      ]);
    });

    it('should report a destination another file holds', async () => {
      getAbstractFileByPath.mockImplementation((path) => path === 'attachments/img.png' ? createFile(path) : null);
      const plan = await planFor([NOTE_A, NOTE_B]);
      expect(plan.conflicts.map((conflict) => conflict.reason)).toEqual([CollectPlanConflictReason.DestinationTaken]);
    });

    describe('an attachment several notes reference', () => {
      beforeEach(() => {
        mockGetBacklinksForFileSafe.mockResolvedValue(createBacklinks(['a.md', 'b.md']));
      });

      it.each([
        [CollectAttachmentUsedByMultipleNotesMode.Copy, CollectPlanEntryKind.Copy, null],
        [CollectAttachmentUsedByMultipleNotesMode.Move, CollectPlanEntryKind.Move, null],
        [CollectAttachmentUsedByMultipleNotesMode.Skip, CollectPlanEntryKind.Skip, CollectPlanSkipReason.Shared],
        [CollectAttachmentUsedByMultipleNotesMode.Prompt, CollectPlanEntryKind.Shared, null],
        [CollectAttachmentUsedByMultipleNotesMode.Cancel, CollectPlanEntryKind.Shared, null]
      ])('should plan mode %s as %s', async (mode, kind, skipReason) => {
        settings.collectAttachmentUsedByMultipleNotesMode = mode;
        const plan = await planFor([NOTE_A, NOTE_B]);
        expect(plan.entries[0]).toEqual(expect.objectContaining({ kind, skipReason }));
        expect(mockSelectMode).not.toHaveBeenCalled();
      });

      it('should keep a copy-mode attachment already in place', async () => {
        settings.collectAttachmentUsedByMultipleNotesMode = CollectAttachmentUsedByMultipleNotesMode.Copy;
        getProperAttachmentPath.mockResolvedValue(null);
        const plan = await planFor([NOTE_A, NOTE_B]);
        expect(plan.entries[0]?.kind).toBe(CollectPlanEntryKind.Keep);
      });

      it('should skip a copy-mode attachment inside a unit folder', async () => {
        settings.collectAttachmentUsedByMultipleNotesMode = CollectAttachmentUsedByMultipleNotesMode.Copy;
        vi.mocked(settings.isAttachmentUnitFolder).mockImplementation((path) => path === 'units/u');
        getFolderByPath.mockImplementation((path) => path.startsWith('units') ? strictProxy<TFolder>({ path }) : null);
        referencesByNotePath.set('a.md', [createReference({ link: 'units/u/one.png' })]);
        const plan = await planFor([NOTE_A, NOTE_B]);
        expect(plan.entries[0]).toEqual(expect.objectContaining({ kind: CollectPlanEntryKind.Skip, skipReason: CollectPlanSkipReason.UnitFolderShared }));
      });

      it('should plan the priority winner once, naming it for the note it outranks', async () => {
        settings.notePriorities = ['b.md'];
        referencesByNotePath.set('b.md', [createReference()]);
        const plan = await planFor([NOTE_A, NOTE_B]);
        expect(plan.entries).toEqual([expect.objectContaining({ kind: CollectPlanEntryKind.Move, notePath: 'a.md', ownerNotePath: 'b.md' })]);
        expect(getProperAttachmentPath).toHaveBeenLastCalledWith(expect.objectContaining({ noteFilePath: 'b.md' }));
      });

      it('should name no owner when the collected note is the winner', async () => {
        settings.notePriorities = ['a.md'];
        const plan = await planFor([NOTE_A, NOTE_B]);
        expect(plan.entries[0]?.ownerNotePath).toBeNull();
      });

      it('should leave out an attachment the winner cannot resolve', async () => {
        settings.notePriorities = ['b.md'];
        getFileByPath.mockReturnValue(null);
        const plan = await planFor([NOTE_A, NOTE_B]);
        expect(plan.entries).toEqual([]);
      });
    });
  });
});
