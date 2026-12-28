import type { AbortSignalComponent } from '@mnaoumov/obsidian-lib/components/abort-signal-component';
import type { CachedMetadataEx } from '@mnaoumov/obsidian-lib/metadata-cache';
import type { CanvasReference } from '@mnaoumov/obsidian-lib/reference';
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
import { PluginNoticeComponent } from '@mnaoumov/obsidian-lib/components/plugin-notice-component';
import {
  isCanvasFile,
  isFile,
  isFolder
} from '@mnaoumov/obsidian-lib/file-system';
import { initI18N } from '@mnaoumov/obsidian-lib/i18n/i18n';
import { extractReferenceFile } from '@mnaoumov/obsidian-lib/link';
import { renderInternalLink } from '@mnaoumov/obsidian-lib/markdown';
import {
  getBacklinksForFileSafe,
  getCacheSafe,
  getReferences
} from '@mnaoumov/obsidian-lib/metadata-cache';
import { publishPluginApi } from '@mnaoumov/obsidian-lib/plugin/plugin-api';
import { addToQueueAndWait } from '@mnaoumov/obsidian-lib/queue';
import {
  cleanupEmptyFolders,
  EmptyFolderBehavior,
  trashSafe
} from '@mnaoumov/obsidian-lib/vault';
import { noopAsync } from '@mnaoumov/typescript-lib/function';
import { castTo } from '@mnaoumov/typescript-lib/object-utils';
import { strictProxy } from '@mnaoumov/typescript-test-toolkit/strict-proxy';
import {
  Component,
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
import type { CustomAttachmentLocationApi } from '../plugin-api/plugin-api.ts';
import type { PluginSettingsComponent } from '../settings/plugin-settings-component.ts';
import type { PluginSettings } from '../settings/plugin-settings.ts';

import { translationsMap } from '../i18n/locales/translations-map.ts';
import { PLUGIN_API_VERSION } from '../plugin-api/plugin-api.ts';
import { confirmMinimizable } from './minimizable-confirm-modal.ts';
import { UnusedAttachmentsRemover } from './unused-attachments-remover.ts';

interface QueueParamsLike {
  readonly operationFunction: (abortSignal: AbortSignal) => Promise<void>;
  readonly operationName: string;
}

interface RenderInternalLinkParamsLike {
  readonly pathOrAbstractFile: string | TAbstractFile;
}

interface SettingsLike {
  readonly emptyFolderBehavior: EmptyFolderBehavior;
  readonly getTimeoutInMilliseconds: () => number;
  readonly isAttachmentUnitFolder: (path: string) => boolean;
  readonly isExcludedFromMultipleNotesCheck: (path: string) => boolean;
  readonly isOrphanAttachmentScanCandidate: (path: string) => boolean;
  readonly isPathIgnored: (path: string) => boolean;
  readonly sidecarExtensions: string[];
}

vi.mock('@mnaoumov/obsidian-lib/canvas', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@mnaoumov/obsidian-lib/canvas')>()),
  getCanvasReferences: vi.fn()
}));

vi.mock('@mnaoumov/obsidian-lib/file-system', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@mnaoumov/obsidian-lib/file-system')>()),
  isCanvasFile: vi.fn(),
  isFile: vi.fn(),
  isFolder: vi.fn()
}));

vi.mock('@mnaoumov/obsidian-lib/link', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@mnaoumov/obsidian-lib/link')>()),
  extractReferenceFile: vi.fn()
}));

vi.mock('@mnaoumov/obsidian-lib/metadata-cache', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@mnaoumov/obsidian-lib/metadata-cache')>()),
  getBacklinksForFileSafe: vi.fn(),
  getCacheSafe: vi.fn(),
  getReferences: vi.fn()
}));

// The real renderer goes through Obsidian's markdown renderer; a bare anchor naming the path is all the
// dialog's text needs.
vi.mock('@mnaoumov/obsidian-lib/markdown', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@mnaoumov/obsidian-lib/markdown')>()),
  renderInternalLink: vi.fn(async (params: RenderInternalLinkParamsLike) => {
    await noopAsync();
    const path = typeof params.pathOrAbstractFile === 'string' ? params.pathOrAbstractFile : params.pathOrAbstractFile.path;
    return createEl('a', { text: path });
  })
}));

vi.mock('./minimizable-confirm-modal.ts', () => ({
  confirmMinimizable: vi.fn()
}));

vi.mock('@mnaoumov/obsidian-lib/queue', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@mnaoumov/obsidian-lib/queue')>()),
  addToQueueAndWait: vi.fn()
}));

vi.mock('@mnaoumov/obsidian-lib/vault', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@mnaoumov/obsidian-lib/vault')>()),
  cleanupEmptyFolders: vi.fn(),
  trashSafe: vi.fn()
}));

const mockGetCanvasReferences = vi.mocked(getCanvasReferences);
const isCanvasFileMock = vi.mocked(isCanvasFile);
const isFileMock = vi.mocked(isFile);
const isFolderMock = vi.mocked(isFolder);
const mockExtractLinkFile = vi.mocked(extractReferenceFile);
const mockGetBacklinksForFileSafe = vi.mocked(getBacklinksForFileSafe);
const mockGetCacheSafe = vi.mocked(getCacheSafe);
const mockGetLinks = vi.mocked(getReferences);
const shouldConfirmMock = vi.mocked(confirmMinimizable);
const mockRenderInternalLink = vi.mocked(renderInternalLink);
const mockAddToQueueAndWait = vi.mocked(addToQueueAndWait);
const mockCleanupEmptyFolders = vi.mocked(cleanupEmptyFolders);
const didTrashSafeMock = vi.mocked(trashSafe);

const PLUGIN_NAME = 'Custom Attachment Location';
const ATTACHMENT_FOLDER_PATH = 'assets/note';

interface ConfirmParamsLike {
  readonly message: DocumentFragment;
}

function createBacklinks(keys: string[]): CustomArrayDict<Reference> {
  return strictProxy<CustomArrayDict<Reference>>({
    keys: () => keys
  });
}

function createFile(path: string): TFile {
  return strictProxy<TFile>({
    name: path.split('/').at(-1) ?? '',
    path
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
let vaultRootFolder: TFolder;

function createCanvasReference(link: string): CanvasReference {
  return strictProxy<CanvasReference>({
    isCanvas: true,
    key: '',
    link,
    nodeIndex: 0,
    original: `![[${link}]]`,
    type: 'file'
  });
}

function createFolder(path: string): TFolder {
  return strictProxy<TFolder>({
    name: path.split('/').at(-1) ?? '',
    path
  });
}

function createReference(link: string): Reference {
  return strictProxy<Reference>({
    link,
    original: `![[${link}]]`
  });
}

function getConfirmMessageText(): string {
  return castTo<ConfirmParamsLike>(shouldConfirmMock.mock.calls[0]?.[0]).message.textContent;
}

beforeAll(async () => {
  await initI18N(translationsMap);
});

describe('UnusedAttachmentsRemover', () => {
  let abortSignalComponent: AbortSignalComponent;
  let app: App;
  let attachmentFolder: TFolder;
  let attachmentPathManager: AttachmentPathManager;
  let cachedRead: Mock<(file: TFile) => Promise<string>>;
  let getAttachmentFolderFullPathForPath: Mock<AttachmentPathManager['getAttachmentFolderFullPathForPath']>;
  let getFolderByPath: Mock<(path: string) => null | TFolder>;
  let pluginNoticeComponent: PluginNoticeComponent;
  let pluginSettingsComponent: PluginSettingsComponent;
  let designationComponent: Component;
  let remover: UnusedAttachmentsRemover;
  let settings: SettingsLike;
  let showNoticeSpy: Mock;
  let warnSpy: MockInstance<typeof console.warn>;

  beforeEach(() => {
    vi.clearAllMocks();
    settings = {
      emptyFolderBehavior: EmptyFolderBehavior.DeleteWithEmptyParents,
      getTimeoutInMilliseconds: vi.fn<() => number>().mockReturnValue(1000),
      isAttachmentUnitFolder: vi.fn<(path: string) => boolean>().mockReturnValue(false),
      isExcludedFromMultipleNotesCheck: vi.fn<(path: string) => boolean>().mockReturnValue(false),
      // The shipped default is `None`, so every pre-existing test runs with the orphan pass off.
      isOrphanAttachmentScanCandidate: vi.fn<(path: string) => boolean>().mockReturnValue(false),
      isPathIgnored: vi.fn<(path: string) => boolean>().mockReturnValue(false),
      sidecarExtensions: []
    };
    attachmentFolder = strictProxy<TFolder>({ children: [], path: ATTACHMENT_FOLDER_PATH });
    getFolderByPath = vi.fn<(path: string) => null | TFolder>().mockReturnValue(attachmentFolder);
    cachedRead = vi.fn<(file: TFile) => Promise<string>>().mockResolvedValue('');
    app = strictProxy<App>({
      vault: strictProxy<App['vault']>({
        cachedRead: (file: TFile) => cachedRead(file),
        getFolderByPath: (path: string) => getFolderByPath(path),
        getRoot: () => vaultRootFolder
      })
    });
    vaultRootFolder = createFolder('/');
    designationComponent = publishAttachmentUnitFolderDesignation(settings);
    pluginSettingsComponent = strictProxy<PluginSettingsComponent>({
      isNoteEx: vi.fn<PluginSettingsComponent['isNoteEx']>().mockReturnValue(false),
      settings: castTo<PluginSettings>(settings)
    });
    getAttachmentFolderFullPathForPath = vi.fn<AttachmentPathManager['getAttachmentFolderFullPathForPath']>().mockResolvedValue(ATTACHMENT_FOLDER_PATH);
    attachmentPathManager = strictProxy<AttachmentPathManager>({
      getAttachmentFolderFullPathForPath: (params) => getAttachmentFolderFullPathForPath(params)
    });
    abortSignalComponent = strictProxy<AbortSignalComponent>({
      abortSignal: new AbortController().signal
    });
    pluginNoticeComponent = new PluginNoticeComponent({ app, pluginName: PLUGIN_NAME });
    showNoticeSpy = vi.fn();
    vi.spyOn(pluginNoticeComponent, 'showNotice').mockImplementation((...$arguments) => castTo<PluginNoticeComponent['showNotice']>(showNoticeSpy)(...$arguments));
    const handedOverSettingsComponent = strictProxy<HandedOverSettingsComponent>({
      isPathIgnored: (path) => settings.isPathIgnored(path),
      settings: castTo<HandedOverSettings>(settings)
    });
    remover = new UnusedAttachmentsRemover({
      abortSignalComponent,
      app,
      attachmentPathManager,
      handedOverSettingsComponent,
      pluginNoticeComponent,
      pluginSettingsComponent
    });
    warnSpy = vi.spyOn(console, 'warn').mockImplementation(() => undefined);
  });

  afterEach(() => {
    designationComponent.unload();
    warnSpy.mockRestore();
  });

  async function runOperation(abstractFiles: TAbstractFile[], abortSignal = new AbortController().signal): Promise<void> {
    await remover.deleteUnusedAttachmentsInAbstractFiles(abstractFiles);
    const params = castTo<QueueParamsLike>(mockAddToQueueAndWait.mock.calls[0]?.[0]);
    await params.operationFunction(abortSignal);
  }

  describe('deleteUnusedAttachmentsInAbstractFiles', () => {
    it('should enqueue an operation for the given files', async () => {
      await remover.deleteUnusedAttachmentsInAbstractFiles([createFile('note.md')]);
      const params = castTo<QueueParamsLike>(mockAddToQueueAndWait.mock.calls[0]?.[0]);
      expect(params.operationName).toBe('Delete unused attachments in file');
    });

    it('should throw when the signal is already aborted', async () => {
      const controller = new AbortController();
      controller.abort();
      await expect(runOperation([], controller.signal)).rejects.toThrow();
    });
  });

  describe('gathering note files', () => {
    it('should skip a single file that is not a note', async () => {
      isFileMock.mockReturnValue(true);
      vi.mocked(pluginSettingsComponent.isNoteEx).mockReturnValue(false);
      isFolderMock.mockReturnValue(false);
      await runOperation([createFile('image.png')]);
      expect(mockGetCacheSafe).not.toHaveBeenCalled();
      expect(showNoticeSpy).toHaveBeenCalledExactlyOnceWith('No unused attachments found.');
    });

    /*
     * A `.excalidraw.md` is Markdown on disk, so the extension-based `isNote` this walk used to ask called
     * it a note and scanned it as one. A drawing is an attachment of the note embedding it, not an owner
     * of an attachment folder, so that scan judged the folder its path resolves to as if it owned it.
     * The plain note beside it is what proves the walk is still running rather than refusing everything.
     */
    it('should skip a drawing the user treats as an attachment while still scanning a plain note', async () => {
      const note = createFile('note.md');
      const drawing = createFile('drawing.excalidraw.md');
      // `recurseChildren` visits the attachment folder itself first, as Obsidian does, so it must not pass for a file.
      isFileMock.mockImplementation((f) => f !== attachmentFolder);
      isFolderMock.mockReturnValue(false);
      vi.mocked(pluginSettingsComponent.isNoteEx).mockImplementation((f) => f === note);
      mockGetCacheSafe.mockResolvedValue(null);
      await runOperation([note, drawing]);
      expect(mockGetCacheSafe).toHaveBeenCalledExactlyOnceWith(app, note);
    });

    it('should collect notes from files and recurse folders (skipping non-note children)', async () => {
      const note = createFile('note.md');
      const folder = strictProxy<TAbstractFile>({ path: 'folder' });
      const childNote = createFile('folder/child.md');
      const childNonNote = createFile('folder/img.png');
      isFileMock.mockImplementation((f) => f !== folder);
      isFolderMock.mockImplementation((f) => f === folder);
      vi.mocked(pluginSettingsComponent.isNoteEx).mockImplementation((f) => f === note || f === childNote);
      mockGetCacheSafe.mockResolvedValue(null);
      const recurseSpy = vi.spyOn(Vault, 'recurseChildren').mockImplementation((root, callback) => {
        if (root !== folder) {
          return;
        }

        callback(childNote);
        callback(childNonNote);
      });
      try {
        await runOperation([note, folder]);
      } finally {
        recurseSpy.mockRestore();
      }
      // Both real notes are scanned; the non-note child is not.
      expect(mockGetCacheSafe).toHaveBeenCalledTimes(2);
      expect(mockGetCacheSafe).toHaveBeenCalledWith(app, note);
      expect(mockGetCacheSafe).toHaveBeenCalledWith(app, childNote);
    });

    // A folder inside a walked folder arrives through the same callback as a file. It is skipped here and
    // reached on its own, so a nested folder is never mistaken for a note and never scanned as one.
    it('should skip a folder child while recursing', async () => {
      const folder = strictProxy<TAbstractFile>({ path: 'folder' });
      const childFolder = strictProxy<TAbstractFile>({ path: 'folder/nested' });
      const childNote = createFile('folder/child.md');
      isFileMock.mockImplementation((f) => f !== folder && f !== childFolder);
      isFolderMock.mockImplementation((f) => f === folder || f === childFolder);
      vi.mocked(pluginSettingsComponent.isNoteEx).mockImplementation((f) => f === childNote);
      mockGetCacheSafe.mockResolvedValue(null);
      const recurseSpy = vi.spyOn(Vault, 'recurseChildren').mockImplementation((root, callback) => {
        if (root !== folder) {
          return;
        }

        callback(childFolder);
        callback(childNote);
      });

      try {
        await runOperation([folder]);
      } finally {
        recurseSpy.mockRestore();
      }

      expect(mockGetCacheSafe).toHaveBeenCalledExactlyOnceWith(app, childNote);
    });

    it('should skip an ignored note without scanning it', async () => {
      const note = createFile('note.md');
      isFileMock.mockReturnValue(true);
      vi.mocked(pluginSettingsComponent.isNoteEx).mockReturnValue(true);
      isFolderMock.mockReturnValue(false);
      vi.mocked(settings.isPathIgnored).mockReturnValue(true);
      await runOperation([note]);
      expect(warnSpy).toHaveBeenCalledWith(expect.stringContaining('note path is ignored'));
      expect(mockGetCacheSafe).not.toHaveBeenCalled();
      expect(showNoticeSpy).toHaveBeenCalledExactlyOnceWith('No unused attachments found.');
    });
  });

  describe('findUnusedAttachments', () => {
    let note: TFile;

    beforeEach(() => {
      note = createFile('note.md');
      // `recurseChildren` visits the attachment folder itself first, as Obsidian does, so it must not pass for a file.
      isFileMock.mockImplementation((f) => f !== attachmentFolder);
      vi.mocked(pluginSettingsComponent.isNoteEx).mockImplementation((f) => f === note);
      isFolderMock.mockReturnValue(false);
      isCanvasFileMock.mockReturnValue(false);
      mockGetCacheSafe.mockResolvedValue(strictProxy<CachedMetadataEx>({}));
      mockGetLinks.mockReturnValue([]);
    });

    it('keeps an unlinked signature and its chain when the base is linked', async () => {
      settings.sidecarExtensions.push('p7s', 'asc');
      const base = createFile(`${ATTACHMENT_FOLDER_PATH}/doc.html`);
      const signature = createFile(`${base.path}.p7s`);
      const chain = createFile(`${signature.path}.asc`);
      const files = [base, signature, chain];
      app.vault.getFiles = (): TFile[] => files;
      mockGetLinks.mockReturnValue([createReference('doc.html')]);
      mockExtractLinkFile.mockReturnValue(base);
      mockGetBacklinksForFileSafe.mockResolvedValue(createBacklinks([]));
      shouldConfirmMock.mockResolvedValue(true);
      const recurseSpy = vi.spyOn(Vault, 'recurseChildren').mockImplementation((_root, callback) => {
        for (const file of files) {
          callback(file);
        }
      });
      try {
        await runOperation([note]);
      } finally {
        recurseSpy.mockRestore();
      }
      expect(didTrashSafeMock).not.toHaveBeenCalled();
      expect(shouldConfirmMock).not.toHaveBeenCalled();
    });

    it.each([
      { deletedNames: [], names: ['doc.html', 'doc.html.p7s'], referencedName: 'doc.html.p7s', sharedName: '' },
      { deletedNames: [], names: ['doc.html', 'doc.html.p7s'], referencedName: '', sharedName: 'doc.html' },
      { deletedNames: ['orphan.asc'], names: ['doc.html', 'doc.html.p7s', 'orphan.asc'], referencedName: 'doc.html', sharedName: '' },
      { deletedNames: ['doc.html', 'doc.html.p7s'], names: ['doc.html', 'doc.html.p7s'], referencedName: '', sharedName: '' },
      { deletedNames: ['doc.p7s', 'doc.pdf', 'orphan.asc'], names: ['doc.html', 'doc.pdf', 'doc.p7s', 'orphan.asc'], referencedName: 'doc.html', sharedName: '' }
    ])('judges companion use conservatively: $names, linked $referencedName, shared $sharedName', async ({ deletedNames, names, referencedName, sharedName }) => {
      settings.sidecarExtensions.push('p7s', 'asc');
      const files = names.map((name) => createFile(`${ATTACHMENT_FOLDER_PATH}/${name}`));
      app.vault.getFiles = (): TFile[] => files;
      mockGetLinks.mockReturnValue(referencedName ? [createReference(referencedName)] : []);
      mockExtractLinkFile.mockReturnValue(files.find((file) => file.name === referencedName) ?? null);
      mockGetBacklinksForFileSafe.mockImplementation(({ pathOrFile }) => Promise.resolve(createBacklinks(typeof pathOrFile !== 'string' && pathOrFile.name === sharedName ? ['other.md'] : [])));
      shouldConfirmMock.mockResolvedValue(true);
      const recurseSpy = vi.spyOn(Vault, 'recurseChildren').mockImplementation((_root, callback) => {
        for (const file of files) {
          callback(file);
        }
      });
      try {
        await runOperation([note]);
      } finally {
        recurseSpy.mockRestore();
      }
      expect(didTrashSafeMock.mock.calls.map(([, file]) => typeof file === 'string' ? file : file.name)).toEqual(deletedNames);
    });

    it('should skip a note without a cache', async () => {
      mockGetCacheSafe.mockResolvedValue(null);
      await runOperation([note]);
      expect(mockGetLinks).not.toHaveBeenCalled();
      expect(showNoticeSpy).toHaveBeenCalledExactlyOnceWith('No unused attachments found.');
    });

    it('should read references from a canvas note', async () => {
      isCanvasFileMock.mockReturnValue(true);
      mockGetCanvasReferences.mockResolvedValue([]);
      await runOperation([note]);
      expect(mockGetCanvasReferences).toHaveBeenCalledWith(app, note);
      expect(mockGetLinks).not.toHaveBeenCalled();
    });

    it('should ignore a reference that cannot be resolved to a file', async () => {
      mockGetLinks.mockReturnValue([createReference('missing.png')]);
      mockExtractLinkFile.mockReturnValue(null);
      const orphan = createFile(`${ATTACHMENT_FOLDER_PATH}/orphan.png`);
      const recurseSpy = vi.spyOn(Vault, 'recurseChildren').mockImplementation((_root, callback) => {
        callback(orphan);
      });
      mockGetBacklinksForFileSafe.mockResolvedValue(createBacklinks([]));
      shouldConfirmMock.mockResolvedValue(true);
      try {
        await runOperation([note]);
      } finally {
        recurseSpy.mockRestore();
      }
      // The unresolved reference does not protect any file, so the orphan is trashed.
      expect(didTrashSafeMock).toHaveBeenCalledExactlyOnceWith(app, orphan);
    });

    it('should return nothing when the attachment folder does not exist', async () => {
      getFolderByPath.mockReturnValue(null);
      await runOperation([note]);
      expect(mockGetBacklinksForFileSafe).not.toHaveBeenCalled();
      expect(showNoticeSpy).toHaveBeenCalledExactlyOnceWith('No unused attachments found.');
    });

    it('should skip folder children that are not files, are notes, or are still referenced', async () => {
      const referenced = createFile(`${ATTACHMENT_FOLDER_PATH}/referenced.png`);
      const noteInFolder = createFile(`${ATTACHMENT_FOLDER_PATH}/inner.md`);
      const subFolder = strictProxy<TAbstractFile>({ path: `${ATTACHMENT_FOLDER_PATH}/sub` });
      const unused = createFile(`${ATTACHMENT_FOLDER_PATH}/unused.png`);
      mockGetLinks.mockReturnValue([createReference('referenced.png')]);
      mockExtractLinkFile.mockReturnValue(referenced);
      isFileMock.mockImplementation((f) => f !== subFolder);
      // One predicate answers both halves now: `note` is the note the sweep scans, and `noteInFolder` is a
      // note sitting INSIDE the attachment folder, which is therefore never a candidate to trash.
      vi.mocked(pluginSettingsComponent.isNoteEx).mockImplementation((f) => f === note || f === noteInFolder);
      const recurseSpy = vi.spyOn(Vault, 'recurseChildren').mockImplementation((_root, callback) => {
        callback(subFolder);
        callback(noteInFolder);
        callback(referenced);
        callback(unused);
      });
      mockGetBacklinksForFileSafe.mockResolvedValue(createBacklinks([]));
      shouldConfirmMock.mockResolvedValue(true);
      try {
        await runOperation([note]);
      } finally {
        recurseSpy.mockRestore();
      }
      expect(mockGetBacklinksForFileSafe).toHaveBeenCalledExactlyOnceWith({
        app,
        pathOrFile: unused,
        timeoutInMilliseconds: 1000
      });
      expect(didTrashSafeMock).toHaveBeenCalledExactlyOnceWith(app, unused);
    });

    it('should keep an attachment still referenced by another non-excluded note', async () => {
      const shared = createFile(`${ATTACHMENT_FOLDER_PATH}/shared.png`);
      const recurseSpy = vi.spyOn(Vault, 'recurseChildren').mockImplementation((_root, callback) => {
        callback(shared);
      });
      mockGetBacklinksForFileSafe.mockResolvedValue(createBacklinks(['other.md']));
      try {
        await runOperation([note]);
      } finally {
        recurseSpy.mockRestore();
      }
      expect(didTrashSafeMock).not.toHaveBeenCalled();
      expect(showNoticeSpy).toHaveBeenCalledExactlyOnceWith('No unused attachments found.');
    });

    it('should trash an attachment whose only backlinks are the note itself and excluded notes', async () => {
      const unused = createFile(`${ATTACHMENT_FOLDER_PATH}/unused.png`);
      const recurseSpy = vi.spyOn(Vault, 'recurseChildren').mockImplementation((_root, callback) => {
        callback(unused);
      });
      // `note.md` is the source note (self-reference) and `drawing.excalidraw.md` is excluded, so the
      // effective backlink count is zero and the attachment is treated as unused.
      mockGetBacklinksForFileSafe.mockResolvedValue(createBacklinks(['note.md', 'drawing.excalidraw.md']));
      vi.mocked(settings.isExcludedFromMultipleNotesCheck).mockImplementation((path) => path === 'drawing.excalidraw.md');
      shouldConfirmMock.mockResolvedValue(true);
      try {
        await runOperation([note]);
      } finally {
        recurseSpy.mockRestore();
      }
      expect(didTrashSafeMock).toHaveBeenCalledExactlyOnceWith(app, unused);
    });

    /*
     * Issue #89. Obsidian's parser folds an embed that follows a math block opened right after a list
     * into the math block, so the cache and the backlink index both miss it. The note's own text still
     * names the file, and that is enough to keep it.
     */
    it('should keep an attachment the note text embeds when the cache misses the embed', async () => {
      const image = createFile(`${ATTACHMENT_FOLDER_PATH}/test.png`);
      cachedRead.mockResolvedValue('- Item\n$$\nx\n\n$$\n![[test.png]]\n');
      mockExtractLinkFile.mockImplementation((params) => params.reference.link === 'test.png' ? image : null);
      const recurseSpy = vi.spyOn(Vault, 'recurseChildren').mockImplementation((_root, callback) => {
        callback(image);
      });
      mockGetBacklinksForFileSafe.mockResolvedValue(createBacklinks([]));
      try {
        await runOperation([note]);
      } finally {
        recurseSpy.mockRestore();
      }
      expect(cachedRead).toHaveBeenCalledExactlyOnceWith(note);
      expect(mockGetBacklinksForFileSafe).not.toHaveBeenCalled();
      expect(didTrashSafeMock).not.toHaveBeenCalled();
      expect(showNoticeSpy).toHaveBeenCalledExactlyOnceWith('No unused attachments found.');
    });

    it('should not resolve an external link found in the note text', async () => {
      cachedRead.mockResolvedValue('[site](https://example.com/test.png)\n');
      await runOperation([note]);
      expect(mockExtractLinkFile).not.toHaveBeenCalled();
    });

    it('should not read the text of a canvas note', async () => {
      isCanvasFileMock.mockReturnValue(true);
      mockGetCanvasReferences.mockResolvedValue([]);
      await runOperation([note]);
      expect(cachedRead).not.toHaveBeenCalled();
    });

    describe('references from other scanned notes', () => {
      let image: TFile;
      let other: TFile;

      beforeEach(() => {
        image = createFile(`${ATTACHMENT_FOLDER_PATH}/test.png`);
        other = createFile('other.md');
        vi.mocked(pluginSettingsComponent.isNoteEx).mockImplementation((f) => f === note || f === other);
        // Only the other note's text names the image, and the backlink index knows nothing of it.
        cachedRead.mockImplementation((file) => Promise.resolve(file === other ? '![[test.png]]\n' : ''));
        mockExtractLinkFile.mockImplementation((params) => params.reference.link === 'test.png' ? image : null);
        getAttachmentFolderFullPathForPath.mockImplementation((params) => Promise.resolve(params.notePath === note.path ? ATTACHMENT_FOLDER_PATH : 'none'));
        getFolderByPath.mockImplementation((path) => path === ATTACHMENT_FOLDER_PATH ? attachmentFolder : null);
        vi.spyOn(Vault, 'recurseChildren').mockImplementation((_root, callback) => {
          callback(image);
        });
        mockGetBacklinksForFileSafe.mockResolvedValue(createBacklinks([]));
        shouldConfirmMock.mockResolvedValue(true);
      });

      it('should keep an attachment another scanned note names in its text', async () => {
        await runOperation([note, other]);
        expect(didTrashSafeMock).not.toHaveBeenCalled();
        expect(showNoticeSpy).toHaveBeenCalledExactlyOnceWith('No unused attachments found.');
      });

      it('should keep an attachment several other scanned notes name', async () => {
        const third = createFile('third.md');
        vi.mocked(pluginSettingsComponent.isNoteEx).mockImplementation((f) => [note, other, third].includes(castTo<TFile>(f)));
        cachedRead.mockImplementation((file) => Promise.resolve(file === note ? '' : '![[test.png]]\n'));
        await runOperation([note, other, third]);
        expect(didTrashSafeMock).not.toHaveBeenCalled();
      });

      it('should not let an excluded note keep another note\'s attachment', async () => {
        vi.mocked(settings.isExcludedFromMultipleNotesCheck).mockImplementation((path) => path === other.path);
        await runOperation([note, other]);
        expect(didTrashSafeMock).toHaveBeenCalledExactlyOnceWith(app, image);
      });
    });
  });

  /*
   * Issue #72. A designated attachment unit folder is ONE attachment, so the sweep judges the folder
   * rather than its members: links from inside it do not keep it alive, and when nothing outside
   * references anything inside, the whole folder goes.
   */
  describe('attachment unit folders', () => {
    const UNIT_FOLDER_PATH = `${ATTACHMENT_FOLDER_PATH}/page_files`;

    let backlinksByPath: Map<string, string[]>;
    let drawing: TFile;
    let image: TFile;
    let note: TFile;
    let unitFolder: TFolder;
    let unitMembers: TFile[];

    beforeEach(() => {
      note = createFile('note.md');
      /*
       * A `.excalidraw.md` rather than a plain note on purpose: Obsidian indexes it, so it really does
       * produce backlinks, while `treatAsAttachmentExtensions` keeps `isNoteEx` false. That is exactly
       * the self-referencing unit the issue is about.
       */
      drawing = createFile(`${UNIT_FOLDER_PATH}/page.excalidraw.md`);
      image = createFile(`${UNIT_FOLDER_PATH}/img.png`);
      unitMembers = [drawing, image];
      unitFolder = createFolder(UNIT_FOLDER_PATH);

      isFileMock.mockReturnValue(true);
      vi.mocked(pluginSettingsComponent.isNoteEx).mockImplementation((f) => f === note);
      isFolderMock.mockReturnValue(false);
      isCanvasFileMock.mockReturnValue(false);
      mockGetCacheSafe.mockResolvedValue(strictProxy<CachedMetadataEx>({}));
      mockGetLinks.mockReturnValue([]);
      shouldConfirmMock.mockResolvedValue(true);

      vi.mocked(settings.isAttachmentUnitFolder).mockImplementation((path) => path === UNIT_FOLDER_PATH);
      getFolderByPath.mockImplementation((path) => path === UNIT_FOLDER_PATH ? unitFolder : attachmentFolder);

      // The attachment folder's walk finds the members; the unit's walk re-reads them as one unit.
      vi.spyOn(Vault, 'recurseChildren').mockImplementation((_root, callback) => {
        for (const member of unitMembers) {
          callback(member);
        }
      });

      backlinksByPath = new Map<string, string[]>();
      mockGetBacklinksForFileSafe.mockImplementation((params) => {
        const path = castTo<TFile>(params.pathOrFile).path;
        return Promise.resolve(createBacklinks(backlinksByPath.get(path) ?? []));
      });
    });

    it('should trash the whole unit folder when its members only reference each other', async () => {
      // The drawing embeds its sibling image. That is the unit describing itself, so it must not count.
      backlinksByPath.set(image.path, [drawing.path]);
      await runOperation([note]);
      expect(didTrashSafeMock).toHaveBeenCalledExactlyOnceWith(app, unitFolder);
    });

    it('preserves an entire attachment unit that intersects protected transport metadata', async () => {
      vi.mocked(settings.isPathIgnored).mockImplementation((path) => path === UNIT_FOLDER_PATH);
      await runOperation([note]);
      expect(didTrashSafeMock).not.toHaveBeenCalled();
      expect(shouldConfirmMock).not.toHaveBeenCalled();
    });

    it('should clean up the unit folder parent rather than the unit folder itself', async () => {
      backlinksByPath.set(image.path, [drawing.path]);
      await runOperation([note]);
      expect(mockCleanupEmptyFolders).toHaveBeenCalledExactlyOnceWith({
        app,
        emptyFolderBehavior: EmptyFolderBehavior.DeleteWithEmptyParents,
        folderPaths: [ATTACHMENT_FOLDER_PATH]
      });
    });

    it('should keep the unit whole when another note references any member', async () => {
      backlinksByPath.set(image.path, ['other.md']);
      await runOperation([note]);
      // The unreferenced drawing survives too: a unit that travels as one dies as one.
      expect(didTrashSafeMock).not.toHaveBeenCalled();
      expect(showNoticeSpy).toHaveBeenCalledExactlyOnceWith('No unused attachments found.');
    });

    it('should keep the unit whole when the scanning note itself references a member', async () => {
      /*
       * The deliberate asymmetry with the per-file rule, which filters the scanning note out. The note
       * sits OUTSIDE the unit, so its link in is a genuine outside reference.
       */
      backlinksByPath.set(image.path, [note.path]);
      await runOperation([note]);
      expect(didTrashSafeMock).not.toHaveBeenCalled();
    });

    it('should keep the unit whole when only the text of a note outside it names a member (#89)', async () => {
      const other = createFile('other.md');
      vi.mocked(pluginSettingsComponent.isNoteEx).mockImplementation((f) => f === note || f === other);
      cachedRead.mockImplementation((file) => Promise.resolve(file === other ? '![[img.png]]\n' : ''));
      mockExtractLinkFile.mockImplementation((params) => params.reference.link === 'img.png' ? image : null);
      backlinksByPath.set(image.path, [drawing.path]);
      await runOperation([note, other]);
      expect(didTrashSafeMock).not.toHaveBeenCalled();
    });

    it('should not let the text of a drawing inside the unit keep it alive', async () => {
      /*
       * The drawing is an `.md`, and a wider scope used to scan it as a note. It is treated as an
       * attachment, so the sweep neither scans it nor reads its text — and its embed of a sibling is the
       * unit describing itself either way.
       */
      cachedRead.mockImplementation((file) => Promise.resolve(file === drawing ? '![[img.png]]\n' : ''));
      mockExtractLinkFile.mockImplementation((params) => params.reference.link === 'img.png' ? image : null);
      backlinksByPath.set(image.path, [drawing.path]);
      await runOperation([note, drawing]);
      expect(cachedRead).not.toHaveBeenCalledWith(drawing);
      expect(didTrashSafeMock).toHaveBeenCalledExactlyOnceWith(app, unitFolder);
    });

    it('should keep the unit whole when a member is referenced from both inside and outside', async () => {
      // Guards against the inside-the-unit filter swallowing the outside hit alongside it.
      backlinksByPath.set(image.path, [drawing.path, 'other.md']);
      await runOperation([note]);
      expect(didTrashSafeMock).not.toHaveBeenCalled();
    });

    it('should ignore an excluded note when deciding the unit is unreferenced', async () => {
      backlinksByPath.set(image.path, ['excluded.md']);
      vi.mocked(settings.isExcludedFromMultipleNotesCheck).mockImplementation((path) => path === 'excluded.md');
      await runOperation([note]);
      expect(didTrashSafeMock).toHaveBeenCalledExactlyOnceWith(app, unitFolder);
    });

    it('should fall back to the per-file rule when a real note lives inside the unit', async () => {
      /*
       * An attachment sweep never trashes a note on the user's behalf, so the whole folder comes off
       * the table and its members are judged one at a time again.
       */
      const scratch = createFile(`${UNIT_FOLDER_PATH}/scratch.md`);
      unitMembers = [drawing, image, scratch];
      vi.mocked(pluginSettingsComponent.isNoteEx).mockImplementation((f) => f === note || f === scratch);
      cachedRead.mockResolvedValue('Some notes.');
      backlinksByPath.set(image.path, [drawing.path]);
      await runOperation([note]);
      // The folder survives; only the drawing, which nothing references at all, is trashed.
      expect(didTrashSafeMock).toHaveBeenCalledExactlyOnceWith(app, drawing);
    });

    it('should trash the whole unit folder when the only note inside it is empty', async () => {
      // The `Untitled.md` Obsidian leaves behind when a note is created and never written in (#83).
      const untitled = createFile(`${UNIT_FOLDER_PATH}/Untitled.md`);
      unitMembers = [drawing, image, untitled];
      vi.mocked(pluginSettingsComponent.isNoteEx).mockImplementation((f) => f === note || f === untitled);
      backlinksByPath.set(image.path, [drawing.path]);
      await runOperation([note]);
      // The scanning note is read for its links (#89); of the unit, only the note is read.
      expect(cachedRead.mock.calls).toEqual([[note], [untitled]]);
      expect(didTrashSafeMock).toHaveBeenCalledExactlyOnceWith(app, unitFolder);
    });

    it('should treat a note holding only whitespace as empty', async () => {
      const blank = createFile(`${UNIT_FOLDER_PATH}/blank.md`);
      unitMembers = [drawing, image, blank];
      vi.mocked(pluginSettingsComponent.isNoteEx).mockImplementation((f) => f === note || f === blank);
      cachedRead.mockResolvedValue(' \n\t\n');
      backlinksByPath.set(image.path, [drawing.path]);
      await runOperation([note]);
      expect(didTrashSafeMock).toHaveBeenCalledExactlyOnceWith(app, unitFolder);
    });

    it('should keep the unit when an empty note sits beside one with content', async () => {
      const untitled = createFile(`${UNIT_FOLDER_PATH}/Untitled.md`);
      const scratch = createFile(`${UNIT_FOLDER_PATH}/scratch.md`);
      unitMembers = [drawing, image, untitled, scratch];
      vi.mocked(pluginSettingsComponent.isNoteEx).mockImplementation((f) => [note, scratch, untitled].includes(castTo<TFile>(f)));
      cachedRead.mockImplementation((file) => Promise.resolve(file === scratch ? 'Some notes.' : ''));
      backlinksByPath.set(image.path, [drawing.path]);
      await runOperation([note]);
      // Per-file again: only the drawing, which nothing references, goes.
      expect(didTrashSafeMock).toHaveBeenCalledExactlyOnceWith(app, drawing);
    });

    it('should read no file of the unit when it holds attachments alone', async () => {
      backlinksByPath.set(image.path, [drawing.path]);
      await runOperation([note]);
      // The one read is the scanning note's own, for its links (#89).
      expect(cachedRead).toHaveBeenCalledExactlyOnceWith(note);
    });

    it('should name the folder in the confirmation and say it goes whole', async () => {
      backlinksByPath.set(image.path, [drawing.path]);
      shouldConfirmMock.mockResolvedValue(false);
      await runOperation([note]);

      const text = getConfirmMessageText();
      expect(text).toContain('1 attachment unit folder(s) will be moved to the trash with everything inside them.');
      expect(text).toContain(UNIT_FOLDER_PATH);
      // No individual-file section at all, so the dialog cannot read as "0 attachments".
      expect(text).not.toContain('attachment(s) will be moved to the trash.');
      // The folder itself is linked, so its folder note opens or the folder is revealed.
      expect(mockRenderInternalLink).toHaveBeenCalledExactlyOnceWith({ app, pathOrAbstractFile: unitFolder, shouldRevealFile: true });
    });

    it('should trash a unit folder once when several notes reach it', async () => {
      // Every note whose attachment folder holds the unit reports it, so it has to be deduplicated
      // before the trash loop: trashing the same folder twice throws on the second call.
      const otherNote = createFile('other-note.md');
      vi.mocked(pluginSettingsComponent.isNoteEx).mockImplementation((f) => f === note || f === otherNote);
      backlinksByPath.set(image.path, [drawing.path]);

      await runOperation([note, otherNote]);

      expect(didTrashSafeMock).toHaveBeenCalledExactlyOnceWith(app, unitFolder);
    });

    it('should fall back to the per-file rule when the designated folder is not in the vault', async () => {
      /*
       * The designation is a published answer about a PATH, so it can outlive the folder it names —
       * a stale designated path, or a folder deleted between the walk and the judging. There is no
       * unit to judge then, and the members have to stay open to judgement rather than silently immortal.
       */
      getFolderByPath.mockImplementation((path) => path === UNIT_FOLDER_PATH ? null : attachmentFolder);
      backlinksByPath.set(image.path, [drawing.path]);

      await runOperation([note]);

      // Per-file again: the image keeps the drawing's link, and the drawing itself has none.
      expect(didTrashSafeMock).toHaveBeenCalledExactlyOnceWith(app, drawing);
    });

    it('should skip a folder inside the unit when reading its members', async () => {
      // The walk yields folders as well as files, and only the files are the unit's members.
      const subFolder = createFolder(`${UNIT_FOLDER_PATH}/sub`);
      unitMembers = [drawing, image, castTo<TFile>(subFolder)];
      isFileMock.mockImplementation((abstractFile) => abstractFile !== subFolder);
      backlinksByPath.set(image.path, [drawing.path]);

      await runOperation([note]);

      expect(didTrashSafeMock).toHaveBeenCalledExactlyOnceWith(app, unitFolder);
    });

    it('should trash several unit folders in path order, ahead of the loose attachments', async () => {
      const otherUnitFolderPath = `${ATTACHMENT_FOLDER_PATH}/other_files`;
      const otherUnitFolder = createFolder(otherUnitFolderPath);
      const otherImage = createFile(`${otherUnitFolderPath}/other.png`);
      const loose = createFile(`${ATTACHMENT_FOLDER_PATH}/loose.png`);
      const otherUnitMembers = [otherImage];

      vi.mocked(settings.isAttachmentUnitFolder).mockImplementation((path) => path === UNIT_FOLDER_PATH || path === otherUnitFolderPath);
      getFolderByPath.mockImplementation((path) => {
        switch (path) {
          case otherUnitFolderPath: {
            return otherUnitFolder;
          }
          case UNIT_FOLDER_PATH: {
            return unitFolder;
          }
          default: {
            return attachmentFolder;
          }
        }
      });

      // Each unit's walk sees only its own members; the attachment folder's walk sees everything.
      vi.spyOn(Vault, 'recurseChildren').mockImplementation((root, callback) => {
        let children: TFile[];
        if (root === unitFolder) {
          children = unitMembers;
        } else if (root === otherUnitFolder) {
          children = otherUnitMembers;
        } else {
          children = [...unitMembers, ...otherUnitMembers, loose];
        }
        for (const child of children) {
          callback(child);
        }
      });

      backlinksByPath.set(image.path, [drawing.path]);

      await runOperation([note]);

      /*
       * Folders first and in path order, then the attachment that belongs to no unit. The order is
       * the point: a folder takes everything inside it, so anything below it must not be trashed
       * again afterwards.
       */
      expect(didTrashSafeMock.mock.calls.map((call) => castTo<TAbstractFile>(call[1]).path)).toStrictEqual([
        otherUnitFolderPath,
        UNIT_FOLDER_PATH,
        loose.path
      ]);
    });
  });

  describe('confirmation and trashing', () => {
    let note: TFile;
    let unusedA: TFile;
    let unusedB: TFile;

    beforeEach(() => {
      note = createFile('note.md');
      unusedA = createFile(`${ATTACHMENT_FOLDER_PATH}/a.png`);
      unusedB = createFile('other-folder/b.png');
      isFileMock.mockReturnValue(true);
      vi.mocked(pluginSettingsComponent.isNoteEx).mockImplementation((f) => f === note);
      isFolderMock.mockReturnValue(false);
      isCanvasFileMock.mockReturnValue(false);
      mockGetCacheSafe.mockResolvedValue(strictProxy<CachedMetadataEx>({}));
      mockGetLinks.mockReturnValue([]);
      mockGetBacklinksForFileSafe.mockResolvedValue(createBacklinks([]));
      vi.spyOn(Vault, 'recurseChildren').mockImplementation((_root, callback) => {
        callback(unusedA);
        callback(unusedB);
      });
    });

    it('should trash the confirmed attachments and clean up their folders', async () => {
      shouldConfirmMock.mockResolvedValue(true);
      await runOperation([note]);
      expect(didTrashSafeMock).toHaveBeenCalledTimes(2);
      expect(didTrashSafeMock).toHaveBeenCalledWith(app, unusedA);
      expect(didTrashSafeMock).toHaveBeenCalledWith(app, unusedB);
      expect(mockCleanupEmptyFolders).toHaveBeenCalledExactlyOnceWith({
        app,
        emptyFolderBehavior: EmptyFolderBehavior.DeleteWithEmptyParents,
        folderPaths: [ATTACHMENT_FOLDER_PATH, 'other-folder']
      });
    });

    it('keeps protected metadata inside a scanned attachment folder while deleting ordinary unused files', async () => {
      vi.mocked(settings.isPathIgnored).mockImplementation((path) => path === unusedA.path);
      shouldConfirmMock.mockResolvedValue(true);
      await runOperation([note]);
      expect(didTrashSafeMock).toHaveBeenCalledExactlyOnceWith(app, unusedB);
    });

    // An attachment at the top level of the vault has no parent folder to clean up: `dirname` answers `.`,
    // A path no folder in the vault has, and the empty-folder cleanup walks UPWARDS from whatever it is
    // handed. Recording it would send that walk above the vault root.
    it('should not record the vault root as a folder to clean up', async () => {
      const unusedRoot = createFile('root.png');
      vi.spyOn(Vault, 'recurseChildren').mockImplementation((_root, callback) => {
        callback(unusedRoot);
      });
      shouldConfirmMock.mockResolvedValue(true);

      await runOperation([note]);

      expect(didTrashSafeMock).toHaveBeenCalledExactlyOnceWith(app, unusedRoot);
      expect(mockCleanupEmptyFolders).toHaveBeenCalledExactlyOnceWith({
        app,
        emptyFolderBehavior: EmptyFolderBehavior.DeleteWithEmptyParents,
        folderPaths: []
      });
    });

    it('should not trash anything when the confirmation is declined', async () => {
      shouldConfirmMock.mockResolvedValue(false);
      await runOperation([note]);
      expect(didTrashSafeMock).not.toHaveBeenCalled();
      expect(mockCleanupEmptyFolders).not.toHaveBeenCalled();
    });

    it('should state the count in the confirmation', async () => {
      shouldConfirmMock.mockResolvedValue(false);
      await runOperation([note]);
      expect(getConfirmMessageText()).toContain('2 attachment(s) will be moved to the trash.');
    });

    it('should list every path while there are few of them', async () => {
      shouldConfirmMock.mockResolvedValue(false);
      await runOperation([note]);
      const text = getConfirmMessageText();
      expect(text).toContain(unusedA.path);
      expect(text).toContain(unusedB.path);
      expect(text).not.toContain('... and');
    });

    it('should list every path as a link to the file it names', async () => {
      // #87: the dialog is the last gate before a delete, so each entry has to be something the user can open.
      shouldConfirmMock.mockResolvedValue(false);
      await runOperation([note]);
      expect(mockRenderInternalLink).toHaveBeenCalledTimes(2);
      expect(mockRenderInternalLink).toHaveBeenCalledWith({ app, pathOrAbstractFile: unusedA, shouldRevealFile: true });
      expect(mockRenderInternalLink).toHaveBeenCalledWith({ app, pathOrAbstractFile: unusedB, shouldRevealFile: true });
    });

    it('should cap the list and summarize the rest', async () => {
      // Vault-wide this dialog can be handed thousands of paths; an unbounded list is a wall the user
      // scrolls past rather than a safety check.
      const many = Array.from({ length: 60 }, (_unused, index) => createFile(`${ATTACHMENT_FOLDER_PATH}/many-${String(index).padStart(2, '0')}.png`));
      vi.spyOn(Vault, 'recurseChildren').mockImplementation((_root, callback) => {
        for (const file of many) {
          callback(file);
        }
      });
      shouldConfirmMock.mockResolvedValue(false);
      await runOperation([note]);

      const text = getConfirmMessageText();
      expect(text).toContain('60 attachment(s) will be moved to the trash.');
      expect(text).toContain('... and 10 more.');
      expect(text).toContain(many[0]?.path ?? '');
      expect(text).not.toContain(many[59]?.path ?? '');
    });
  });

  describe('deleteUnusedAttachmentsEntireVault', () => {
    it('should enqueue an operation over the vault root under its own name', async () => {
      await remover.deleteUnusedAttachmentsEntireVault();
      const params = castTo<QueueParamsLike>(mockAddToQueueAndWait.mock.calls[0]?.[0]);
      expect(params.operationName).toBe('Delete unused attachments in entire vault');
    });

    it('should scan every note in the vault', async () => {
      const rootFolder = vaultRootFolder;
      const note = createFile('deep/note.md');
      isFileMock.mockImplementation((f) => f === note);
      vi.mocked(pluginSettingsComponent.isNoteEx).mockReturnValue(true);
      isFolderMock.mockImplementation((f) => f === rootFolder);
      mockGetCacheSafe.mockResolvedValue(null);
      vi.spyOn(Vault, 'recurseChildren').mockImplementation((root, callback) => {
        if (root === rootFolder) {
          callback(note);
        }
      });

      await remover.deleteUnusedAttachmentsEntireVault();
      const params = castTo<QueueParamsLike>(mockAddToQueueAndWait.mock.calls[0]?.[0]);
      await params.operationFunction(new AbortController().signal);

      expect(mockGetCacheSafe).toHaveBeenCalledWith(app, note);
    });
  });

  /*
   * The attachment-driven pass. Everything here goes through the VAULT-WIDE command, because that
   * is the only entry point that runs it — the per-note and per-folder scopes deliberately do not, since
   * "no note references this" is only trustworthy from a scan that read every note there is.
   */
  describe('attachments no note owns', () => {
    const ORPHAN_FOLDER_PATH = 'lost/assets';

    let noteFiles: TFile[];
    let orphan: TFile;
    let vaultFiles: TFile[];

    /**
     * Points the vault-root walk at {@link vaultFiles}, and every other walk at the files given.
     *
     * The remover recurses the root to build its scope and then recurses each attachment or unit folder it
     * resolves, so one mock has to answer both and tell them apart by which folder it was handed.
     *
     * @param otherFolderChildren - What a non-root walk yields.
     */
    function mockVaultWalk(otherFolderChildren: TFile[] = []): void {
      vi.spyOn(Vault, 'recurseChildren').mockImplementation((root, callback) => {
        for (const child of root === vaultRootFolder ? vaultFiles : otherFolderChildren) {
          callback(child);
        }
      });
    }

    async function runEntireVaultOperation(): Promise<void> {
      await remover.deleteUnusedAttachmentsEntireVault();
      const params = castTo<QueueParamsLike>(mockAddToQueueAndWait.mock.calls[0]?.[0]);
      await params.operationFunction(new AbortController().signal);
    }

    beforeEach(() => {
      orphan = createFile(`${ORPHAN_FOLDER_PATH}/orphan.png`);
      vaultFiles = [orphan];
      // Nothing in these vaults is a note unless a test says so - that is the whole scenario.
      noteFiles = [];

      isFileMock.mockImplementation((f) => f !== vaultRootFolder);
      isFolderMock.mockImplementation((f) => f === vaultRootFolder);
      /*
       * ONE predicate drives both halves of the walk — the notes it gathers and the orphan candidates it
       * rejects — because the sweep reads them against each other, and two answers that disagree make a
       * note its own attachment, which no real vault does. They used to be two (`isNote` and `isNoteEx`),
       * and a `.excalidraw.md` is exactly where they disagreed.
       */
      vi.mocked(pluginSettingsComponent.isNoteEx).mockImplementation((f) => noteFiles.includes(castTo<TFile>(f)));
      isCanvasFileMock.mockReturnValue(false);
      mockGetCacheSafe.mockResolvedValue(strictProxy<CachedMetadataEx>({}));
      mockGetLinks.mockReturnValue([]);
      mockGetBacklinksForFileSafe.mockResolvedValue(createBacklinks([]));
      shouldConfirmMock.mockResolvedValue(true);
      mockVaultWalk();
    });

    it('should not look at anything when the mode is off', async () => {
      await runEntireVaultOperation();
      expect(settings.isOrphanAttachmentScanCandidate).toHaveBeenCalledWith(orphan.path);
      expect(mockGetBacklinksForFileSafe).not.toHaveBeenCalled();
      expect(showNoticeSpy).toHaveBeenCalledExactlyOnceWith('No unused attachments found.');
    });

    it('should trash an attachment whose owning note is gone', async () => {
      vi.mocked(settings.isOrphanAttachmentScanCandidate).mockReturnValue(true);
      await runEntireVaultOperation();
      expect(didTrashSafeMock).toHaveBeenCalledExactlyOnceWith(app, orphan);
    });

    it('should confine the scan to the listed paths', async () => {
      const elsewhere = createFile('elsewhere/other.png');
      vaultFiles = [orphan, elsewhere];
      mockVaultWalk();
      vi.mocked(settings.isOrphanAttachmentScanCandidate).mockImplementation((path) => path.startsWith(`${ORPHAN_FOLDER_PATH}/`));

      await runEntireVaultOperation();

      expect(didTrashSafeMock).toHaveBeenCalledExactlyOnceWith(app, orphan);
    });

    it('should skip an attachment whose own path is ignored', async () => {
      vi.mocked(settings.isOrphanAttachmentScanCandidate).mockReturnValue(true);
      vi.mocked(settings.isPathIgnored).mockImplementation((path) => path === orphan.path);

      await runEntireVaultOperation();

      expect(mockGetBacklinksForFileSafe).not.toHaveBeenCalled();
      expect(didTrashSafeMock).not.toHaveBeenCalled();
      expect(warnSpy).toHaveBeenCalledWith(`Cannot delete unused attachment as its path is ignored: ${orphan.path}.`);
    });

    it('should keep an attachment a canvas embeds, which carries no backlink', async () => {
      /*
       * The regression this pass most needs. Obsidian does not index a canvas's embeds, so the file has no
       * backlink at all and a backlink lookup alone calls it unreferenced. Only the reference the canvas
       * scan reported keeps it alive.
       */
      const canvas = createFile('board.canvas');
      const embedded = createFile(`${ORPHAN_FOLDER_PATH}/embedded.png`);
      vaultFiles = [canvas, embedded];
      mockVaultWalk();
      noteFiles = [canvas];
      isCanvasFileMock.mockImplementation((f) => f === canvas);
      mockGetCanvasReferences.mockResolvedValue([createCanvasReference(embedded.path)]);
      mockExtractLinkFile.mockReturnValue(embedded);
      vi.mocked(settings.isOrphanAttachmentScanCandidate).mockReturnValue(true);
      // The canvas owns no attachment folder of its own, so the note-driven pass contributes nothing.
      getFolderByPath.mockReturnValue(null);

      await runEntireVaultOperation();

      expect(didTrashSafeMock).not.toHaveBeenCalled();
      expect(showNoticeSpy).toHaveBeenCalledExactlyOnceWith('No unused attachments found.');
    });

    it('should keep an attachment an ignored note still references', async () => {
      const ignoredNote = createFile('ignored/note.md');
      const referenced = createFile(`${ORPHAN_FOLDER_PATH}/referenced.png`);
      vaultFiles = [ignoredNote, referenced];
      mockVaultWalk();
      noteFiles = [ignoredNote];
      mockGetLinks.mockReturnValue([createReference(referenced.path)]);
      mockExtractLinkFile.mockReturnValue(referenced);
      vi.mocked(settings.isOrphanAttachmentScanCandidate).mockReturnValue(true);
      vi.mocked(settings.isPathIgnored).mockImplementation((path) => path === ignoredNote.path);

      await runEntireVaultOperation();

      expect(didTrashSafeMock).not.toHaveBeenCalled();
    });

    it('should trash an unowned attachment unit folder whole', async () => {
      const unitFolderPath = `${ORPHAN_FOLDER_PATH}/page_files`;
      const member = createFile(`${unitFolderPath}/img.png`);
      const unitFolder = createFolder(unitFolderPath);
      vaultFiles = [member];
      mockVaultWalk([member]);
      getFolderByPath.mockImplementation((path) => path === unitFolderPath ? unitFolder : null);
      vi.mocked(settings.isAttachmentUnitFolder).mockImplementation((path) => path === unitFolderPath);
      vi.mocked(settings.isOrphanAttachmentScanCandidate).mockReturnValue(true);

      await runEntireVaultOperation();

      expect(didTrashSafeMock).toHaveBeenCalledExactlyOnceWith(app, unitFolder);
    });

    // More than one candidate is what turns this pass's progress bar on and what makes the ordering
    // observable at all: the candidates are sorted by path so the confirmation lists them the same way
    // twice running, rather than in whatever order the vault walk happened to yield them.
    it('should judge several unowned attachments in path order, behind a progress bar', async () => {
      const later = createFile(`${ORPHAN_FOLDER_PATH}/b-later.png`);
      const earlier = createFile(`${ORPHAN_FOLDER_PATH}/a-earlier.png`);
      // Yielded out of order deliberately, so a missing sort would show up in the calls below.
      vaultFiles = [later, earlier];
      mockVaultWalk();
      vi.mocked(settings.isOrphanAttachmentScanCandidate).mockReturnValue(true);

      await runEntireVaultOperation();

      const judgedPaths = mockGetBacklinksForFileSafe.mock.calls.map((call) => castTo<TFile>(call[0].pathOrFile).path);
      expect(judgedPaths).toStrictEqual([earlier.path, later.path]);
      expect(didTrashSafeMock).toHaveBeenCalledTimes(2);
    });

    it('should not judge an attachment the note-driven pass already listed', async () => {
      const note = createFile('note.md');
      const unused = createFile(`${ATTACHMENT_FOLDER_PATH}/unused.png`);
      vaultFiles = [note, unused];
      noteFiles = [note];
      mockVaultWalk([unused]);
      vi.mocked(settings.isOrphanAttachmentScanCandidate).mockReturnValue(true);

      await runEntireVaultOperation();

      // Judged once by the note that owns it, and not a second time by the pass for files nothing owns.
      expect(mockGetBacklinksForFileSafe).toHaveBeenCalledExactlyOnceWith({
        app,
        pathOrFile: unused,
        timeoutInMilliseconds: 1000
      });
      expect(didTrashSafeMock).toHaveBeenCalledExactlyOnceWith(app, unused);
    });
  });
});
