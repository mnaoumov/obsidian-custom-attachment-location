import type {
  MarkdownView as MarkdownViewOriginal,
  TAbstractFile,
  TFile
} from 'obsidian';
import type { MockInstance } from 'vitest';

import { printError } from '@mnaoumov/typescript-lib/error';
import { noopAsync } from '@mnaoumov/typescript-lib/function';
import { dirname } from '@mnaoumov/typescript-lib/path';
import { strictProxy } from '@mnaoumov/typescript-test-toolkit/strict-proxy';
import { ViewType } from '@obsidian-typings/obsidian-public-latest/implementations';
import {
  App,
  Editor,
  MarkdownView
} from 'obsidian-test-mocks/obsidian';
import {
  afterEach,
  beforeEach,
  describe,
  expect,
  it,
  vi
} from 'vitest';

import type { HandedOverSettingsComponent } from '../advanced-rename-and-delete-handler/handed-over-settings-component.ts';
import type { AttachmentPathManager } from '../attachment-location/attachment-path-manager.ts';
import type { OriginalAttachmentNamesComponent } from '../original-attachment-names/original-attachment-names-component.ts';
import type { PluginSettingsComponent } from '../settings/plugin-settings-component.ts';
import type { TokenValidator } from '../tokens/token-validator.ts';

import { mergeIntoIdenticalAttachment } from '../attachment-location/identical-attachment.ts';
import {
  PluginSettings,
  RenameAttachmentsCreatedByOtherPluginsMode
} from '../settings/plugin-settings.ts';
import { ExternallyCreatedAttachmentHandlerComponent } from './externally-created-attachment-handler-component.ts';
import { foreignWriteRegistry } from './foreign-write-registry.ts';
import {
  SelfWriteClaim,
  selfWriteRegistry
} from './self-write-registry.ts';

vi.mock('@mnaoumov/typescript-lib/error', () => ({
  printError: vi.fn<(error: unknown) => void>()
}));

// The comparison runs for real; the merge needs a link index the mock App does not model, and is tested on its own.
vi.mock('../attachment-location/identical-attachment.ts', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../attachment-location/identical-attachment.ts')>()),
  mergeIntoIdenticalAttachment: vi.fn()
}));

interface GetAttachmentFolderFullPathForPathParams {
  readonly notePath?: string | undefined;
  readonly readAttachmentFileContent?: (() => Promise<ArrayBuffer>) | undefined;
}

interface SettingsOverrides {
  readonly isPathIgnored?: (path: string) => boolean;
  readonly otherPluginIdsForAttachmentRename?: string[];
  readonly renameAttachmentsCreatedByOtherPluginsMode?: RenameAttachmentsCreatedByOtherPluginsMode;
  readonly shouldDeduplicateIdenticalAttachments?: boolean;
}

interface SetupOverrides {
  readonly generatedAttachmentFileBaseName?: string;
  readonly isNoteEx?: (pathOrFile: unknown) => boolean;
  readonly onGetAttachmentFolderFullPathForPath?: (params: GetAttachmentFolderFullPathForPathParams) => void;
  readonly settings?: SettingsOverrides;
}

const NOTE_PATH = 'notes/my-note.md';
const FOREIGN_ATTACHMENT_PATH = 'wherever/mx-img-abc.png';
// Mirrors FRESHLY_CREATED_THRESHOLD_IN_MILLISECONDS in the component under test.
const FRESHLY_CREATED_THRESHOLD_IN_MILLISECONDS = 10_000;
// Mirrors NOTE_REFERENCE_WAIT_IN_MILLISECONDS in the component under test.
const NOTE_REFERENCE_WAIT_IN_MILLISECONDS = 5000;

const mockMergeIntoIdenticalAttachment = vi.mocked(mergeIntoIdenticalAttachment);
const mockPrintError = vi.mocked(printError);

describe('ExternallyCreatedAttachmentHandlerComponent', () => {
  let app: App;
  let component: ExternallyCreatedAttachmentHandlerComponent;
  let originalAttachmentNames: Map<string, string>;
  let renameFileSpy: MockInstance<(file: TAbstractFile, newPath: string) => Promise<void>>;

  beforeEach(() => {
    app = App.createConfigured__();
    mockPrintError.mockClear();
    mockMergeIntoIdenticalAttachment.mockReset();
  });

  afterEach(() => {
    component.unload();
    vi.restoreAllMocks();
  });

  function getApp(): ReturnType<App['asOriginalType__']> {
    return app.asOriginalType__();
  }

  function getPath(pathOrFile: unknown): string {
    return typeof pathOrFile === 'string' ? pathOrFile : (pathOrFile as TAbstractFile).path;
  }

  /*
   * A REAL `PluginSettings` rather than a proxy: the component now delegates the include / exclude decision
   * to `shouldRenameAttachmentCreatedByPlugin`, and stubbing that would test the stub instead of the rule.
   */
  function createSettings(overrides?: SettingsOverrides): PluginSettings {
    const settings = new PluginSettings();
    settings.renameAttachmentsCreatedByOtherPluginsMode = overrides?.renameAttachmentsCreatedByOtherPluginsMode
      ?? RenameAttachmentsCreatedByOtherPluginsMode.All;
    settings.otherPluginIdsForAttachmentRename = overrides?.otherPluginIdsForAttachmentRename ?? [];
    settings.shouldDeduplicateIdenticalAttachments = overrides?.shouldDeduplicateIdenticalAttachments ?? false;
    return settings;
  }

  async function setUp(overrides?: SetupOverrides): Promise<void> {
    originalAttachmentNames = new Map<string, string>();
    const attachmentPathManager = strictProxy<AttachmentPathManager>({
      getAttachmentFolderFullPathForPath: (params: GetAttachmentFolderFullPathForPathParams): Promise<string> => {
        overrides?.onGetAttachmentFolderFullPathForPath?.(params);
        return Promise.resolve('notes/assets');
      },
      getGeneratedAttachmentFileBaseName: (): Promise<string> => Promise.resolve(overrides?.generatedAttachmentFileBaseName ?? 'renamed'),
      originalAttachmentNamesComponent: strictProxy<OriginalAttachmentNamesComponent>({
        get: (path: string) => originalAttachmentNames.get(path) ?? null,
        set: (path: string, fileName: string): void => {
          originalAttachmentNames.set(path, fileName);
        }
      })
    });

    const pluginSettingsComponent = strictProxy<PluginSettingsComponent>({
      // A note is anything ending in `.md`, which is all that matters to the gates under test.
      isNoteEx: overrides?.isNoteEx ?? ((pathOrFile: unknown): boolean => getPath(pathOrFile).endsWith('.md')),
      settings: createSettings(overrides?.settings)
    });

    /*
     * Obsidian always carries a link format; the mock models none, and link generation refuses an unknown
     * one. `shortest` is Obsidian's own default.
     */
    getApp().vault.setConfig('newLinkFormat', 'shortest');
    // Shortest-form link generation asks which files share the name; the mock models no such lookup.
    // eslint-disable-next-line unicorn/name-replacements -- `getLinkpathDest` is Obsidian's own spelling; the stub has to answer to it.
    getApp().metadataCache.getLinkpathDest = (linkpath: string): TFile[] => getApp().vault.getFiles().filter((file) => file.name === linkpath || file.basename === linkpath);
    await getApp().vault.createFolder('notes');
    await getApp().vault.create(NOTE_PATH, '');
    vi.spyOn(getApp().workspace, 'getActiveFile').mockReturnValue(getApp().vault.getFileByPath(NOTE_PATH));

    renameFileSpy = vi.spyOn(getApp().fileManager, 'renameFile');

    component = new ExternallyCreatedAttachmentHandlerComponent({
      app: getApp(),
      attachmentPathManager,
      handedOverSettingsComponent: strictProxy<HandedOverSettingsComponent>({
        isPathIgnored: overrides?.settings?.isPathIgnored ?? ((): boolean => false)
      }),
      pluginSettingsComponent,
      tokenValidator: strictProxy<TokenValidator>({})
    });
    component.load();
  }

  /**
   * Creates a file the way a foreign plugin does — a path of its own, straight through
   * `createBinary`.
   *
   * That single call is the whole simulation: `obsidian-test-mocks` stats the new file from the
   * adapter and fires `create` for it, exactly as the real vault does, so nothing here stamps a
   * `ctime` or fires the event by hand.
   *
   * The note links to the file unless `isLinked` is `false`: only a linked file is an attachment at all
   * (issue #88), and every case but the ones about that boundary is about what happens to an attachment.
   */
  async function createForeignAttachment(path = FOREIGN_ATTACHMENT_PATH, isLinked = true): Promise<TFile> {
    const parentFolderPath = dirname(path);
    if (!await getApp().vault.exists(parentFolderPath)) {
      await getApp().vault.createFolder(parentFolderPath);
    }

    if (isLinked) {
      getApp().metadataCache.resolvedLinks[NOTE_PATH] = { [path]: 1 };
    }

    const file = await getApp().vault.createBinary(path, new ArrayBuffer(4));
    await flush();
    return file;
  }

  async function fireCreate(abstractFile: TAbstractFile): Promise<void> {
    getApp().vault.trigger('create', abstractFile);
    await flush();
  }

  async function flush(): Promise<void> {
    for (let index = 0; index < 20; index++) {
      await noopAsync();
    }
  }

  it('should move and rename an attachment another plugin created', async () => {
    await setUp();

    await createForeignAttachment();

    expect(renameFileSpy).toHaveBeenCalledOnce();
    expect(renameFileSpy.mock.calls[0]?.[1]).toBe('notes/assets/renamed.png');
  });

  it('should remember the name the attachment arrived with before renaming it', async () => {
    await setUp();

    await createForeignAttachment();

    expect(originalAttachmentNames.get(FOREIGN_ATTACHMENT_PATH)).toBe('mx-img-abc.png');
  });

  it('should keep an arrival name already on record for the path', async () => {
    await setUp();
    originalAttachmentNames.set(FOREIGN_ATTACHMENT_PATH, 'asked-for.png');

    await createForeignAttachment();

    expect(originalAttachmentNames.get(FOREIGN_ATTACHMENT_PATH)).toBe('asked-for.png');
  });

  it('should merge into an identical file already at the destination instead of renaming beside it', async () => {
    await setUp({ settings: { shouldDeduplicateIdenticalAttachments: true } });
    await getApp().vault.createFolder('notes/assets');
    // The same four zero bytes `createForeignAttachment` writes.
    const identicalFile = await getApp().vault.createBinary('notes/assets/renamed.png', new ArrayBuffer(4));

    const attachmentFile = await createForeignAttachment();

    expect(renameFileSpy).not.toHaveBeenCalled();
    expect(mockMergeIntoIdenticalAttachment).toHaveBeenCalledExactlyOnceWith({
      app: getApp(),
      attachmentFile,
      identicalFile,
      pluginNoticeComponent: null,
      pluginSettingsComponent: expect.objectContaining({ settings: expect.any(PluginSettings) as PluginSettings }) as PluginSettingsComponent,
      resourceLockComponent: null
    });
  });

  it('should rename beside a file holding different bytes, as before', async () => {
    await setUp({ settings: { shouldDeduplicateIdenticalAttachments: true } });
    await getApp().vault.createFolder('notes/assets');
    await getApp().vault.createBinary('notes/assets/renamed.png', new Uint8Array([1, 2, 3, 4]).buffer);

    await createForeignAttachment();

    expect(mockMergeIntoIdenticalAttachment).not.toHaveBeenCalled();
    expect(renameFileSpy.mock.calls[0]?.[1]).toBe('notes/assets/renamed 1.png');
  });

  it('should create the destination folder the template resolves to', async () => {
    await setUp();
    expect(await getApp().vault.exists('notes/assets')).toBe(false);

    await createForeignAttachment();

    expect(await getApp().vault.exists('notes/assets')).toBe(true);
  });

  it('should offer the attachment content on demand, so content-based tokens can resolve', async () => {
    let readContent: (() => Promise<ArrayBuffer>) | undefined;
    await setUp({
      onGetAttachmentFolderFullPathForPath: (params): void => {
        readContent = params.readAttachmentFileContent;
      }
    });

    await createForeignAttachment();

    expect(readContent).toBeTypeOf('function');
    // The bytes are read on demand only; a template that never asks for them never pays for the read.
    const content = await readContent?.();
    expect(content?.byteLength).toBe(4);
  });

  it('should reuse the destination folder when it already exists', async () => {
    await setUp();
    await getApp().vault.createFolder('notes/assets');
    const createFolderSpy = vi.spyOn(getApp().vault, 'createFolder');

    await createForeignAttachment();

    expect(createFolderSpy).not.toHaveBeenCalledWith('notes/assets');
    expect(renameFileSpy).toHaveBeenCalledOnce();
  });

  it('should do nothing when the setting is off', async () => {
    await setUp({ settings: { renameAttachmentsCreatedByOtherPluginsMode: RenameAttachmentsCreatedByOtherPluginsMode.None } });

    await createForeignAttachment();

    expect(renameFileSpy).not.toHaveBeenCalled();
  });

  it('should rename an attachment created by a listed plugin', async () => {
    await setUp({
      settings: {
        otherPluginIdsForAttachmentRename: ['media-extended'],
        renameAttachmentsCreatedByOtherPluginsMode: RenameAttachmentsCreatedByOtherPluginsMode.OnlyListedPlugins
      }
    });
    foreignWriteRegistry.register(FOREIGN_ATTACHMENT_PATH, 'media-extended');

    await createForeignAttachment();

    expect(renameFileSpy).toHaveBeenCalledOnce();
  });

  it('should leave an attachment created by an unlisted plugin alone', async () => {
    await setUp({
      settings: {
        otherPluginIdsForAttachmentRename: ['media-extended'],
        renameAttachmentsCreatedByOtherPluginsMode: RenameAttachmentsCreatedByOtherPluginsMode.OnlyListedPlugins
      }
    });
    foreignWriteRegistry.register(FOREIGN_ATTACHMENT_PATH, 'excalidraw');

    await createForeignAttachment();

    expect(renameFileSpy).not.toHaveBeenCalled();
  });

  it('should leave an attachment it cannot attribute alone when only listed plugins are renamed', async () => {
    await setUp({
      settings: {
        otherPluginIdsForAttachmentRename: ['media-extended'],
        renameAttachmentsCreatedByOtherPluginsMode: RenameAttachmentsCreatedByOtherPluginsMode.OnlyListedPlugins
      }
    });

    await createForeignAttachment();

    expect(renameFileSpy).not.toHaveBeenCalled();
  });

  it('should skip an excluded plugin and rename everything else, attributable or not', async () => {
    await setUp({
      settings: {
        otherPluginIdsForAttachmentRename: ['media-extended'],
        renameAttachmentsCreatedByOtherPluginsMode: RenameAttachmentsCreatedByOtherPluginsMode.AllExceptListedPlugins
      }
    });
    foreignWriteRegistry.register(FOREIGN_ATTACHMENT_PATH, 'media-extended');

    await createForeignAttachment();

    expect(renameFileSpy).not.toHaveBeenCalled();
  });

  it('should rename an attachment it cannot attribute when all but the listed plugins are renamed', async () => {
    await setUp({
      settings: {
        otherPluginIdsForAttachmentRename: ['media-extended'],
        renameAttachmentsCreatedByOtherPluginsMode: RenameAttachmentsCreatedByOtherPluginsMode.AllExceptListedPlugins
      }
    });

    await createForeignAttachment();

    expect(renameFileSpy).toHaveBeenCalledOnce();
  });

  it('should ignore a file the plugin wrote itself', async () => {
    await setUp();
    // The plugin claims the path BEFORE writing it, which is the order the component documents.
    selfWriteRegistry.register(FOREIGN_ATTACHMENT_PATH);

    await createForeignAttachment();

    expect(renameFileSpy).not.toHaveBeenCalled();
  });

  it('should ignore a newly created note', async () => {
    await setUp();

    await getApp().vault.create('notes/another.md', '');
    await flush();

    expect(renameFileSpy).not.toHaveBeenCalled();
  });

  it('should ignore a folder', async () => {
    await setUp();

    await getApp().vault.createFolder('some-folder');
    await flush();

    expect(renameFileSpy).not.toHaveBeenCalled();
  });

  it('should ignore a file that already existed, such as one arriving from a sync', async () => {
    /*
     * Written before the component is listening, so its own `create` goes unheard — then `create`
     * replays for it, the way a sync catching up or a folder import replays one for a file that
     * already existed.
     */
    await getApp().vault.createFolder('wherever');
    const file = await getApp().vault.createBinary(FOREIGN_ATTACHMENT_PATH, new ArrayBuffer(4));
    await setUp();
    // Backdated past the window, the way a synced or imported file looks when `create` replays.
    file.stat.ctime = Date.now() - FRESHLY_CREATED_THRESHOLD_IN_MILLISECONDS - 1;

    await fireCreate(file);

    expect(renameFileSpy).not.toHaveBeenCalled();
  });

  it('should ignore an attachment on an ignored path', async () => {
    await setUp({ settings: { isPathIgnored: (path: string): boolean => path === FOREIGN_ATTACHMENT_PATH } });

    await createForeignAttachment();

    expect(renameFileSpy).not.toHaveBeenCalled();
  });

  it('should ignore an attachment created while the active note is on an ignored path', async () => {
    await setUp({ settings: { isPathIgnored: (path: string): boolean => path === NOTE_PATH } });

    await createForeignAttachment();

    expect(renameFileSpy).not.toHaveBeenCalled();
  });

  it('should do nothing when there is no active note to resolve the templates against', async () => {
    await setUp();
    vi.spyOn(getApp().workspace, 'getActiveFile').mockReturnValue(null);

    await createForeignAttachment();

    expect(renameFileSpy).not.toHaveBeenCalled();
  });

  it('should do nothing when the active file is not a note', async () => {
    const videoFile = await getApp().vault.createBinary('some-video.mp4', new ArrayBuffer(4));
    await setUp();
    vi.spyOn(getApp().workspace, 'getActiveFile').mockReturnValue(videoFile);

    await createForeignAttachment();

    expect(renameFileSpy).not.toHaveBeenCalled();
  });

  it('should file an attachment under a drawing the user treats as an attachment (issue #65)', async () => {
    /*
     * A drawing is listed in `treatAsAttachmentExtensions` by default, so `isNoteEx` says it is not a note. It
     * still OWNS the images it shows — the same call `AttachmentPathManager` makes when it resolves the folder a
     * drawing's paste lands in — and `Excalidraw` writes each one as an indexed `[[link]]` line, which
     * `renameFile` rewrites like any other.
     */
    const drawingPath = 'notes/sketch.excalidraw.md';
    let chosenNotePath: string | undefined;
    await setUp({
      isNoteEx: (pathOrFile: unknown): boolean => getPath(pathOrFile).endsWith('.md') && !getPath(pathOrFile).endsWith('.excalidraw.md'),
      onGetAttachmentFolderFullPathForPath: (params): void => {
        chosenNotePath = params.notePath;
      }
    });
    await getApp().vault.create(drawingPath, '');
    vi.spyOn(getApp().workspace, 'getActiveFile').mockReturnValue(getApp().vault.getFileByPath(drawingPath));

    await createForeignAttachment();

    expect(renameFileSpy).toHaveBeenCalledOnce();
    expect(chosenNotePath).toBe(drawingPath);
  });

  it('should rename a file a plugin wrote under its own name into a path resolved for it (issue #65)', async () => {
    /*
     * `Excalidraw` asks `getAvailablePathForAttachment` for its `Pasted Image <date>.png` and writes exactly the path
     * it gets back. The resolver kept the caller's name, so this plugin named nothing — the claim it left is
     * no reason to skip the file once a plugin is known to have written it.
     */
    await setUp();
    selfWriteRegistry.register(FOREIGN_ATTACHMENT_PATH, SelfWriteClaim.OutsideCaller);
    foreignWriteRegistry.register(FOREIGN_ATTACHMENT_PATH, 'obsidian-excalidraw-plugin');

    await createForeignAttachment();

    expect(renameFileSpy).toHaveBeenCalledOnce();
  });

  it('should leave a file core Obsidian wrote into a path resolved for it alone', async () => {
    // The audio recorder and the file imports ask the same way, with no plugin on the stack; they are not another plugin's attachments.
    await setUp();
    selfWriteRegistry.register(FOREIGN_ATTACHMENT_PATH, SelfWriteClaim.OutsideCaller);

    await createForeignAttachment();

    expect(renameFileSpy).not.toHaveBeenCalled();
  });

  it('should still leave a path resolved for a plugin alone when that plugin is not one to rename', async () => {
    await setUp({
      settings: {
        otherPluginIdsForAttachmentRename: ['media-extended'],
        renameAttachmentsCreatedByOtherPluginsMode: RenameAttachmentsCreatedByOtherPluginsMode.OnlyListedPlugins
      }
    });
    selfWriteRegistry.register(FOREIGN_ATTACHMENT_PATH, SelfWriteClaim.OutsideCaller);
    foreignWriteRegistry.register(FOREIGN_ATTACHMENT_PATH, 'obsidian-excalidraw-plugin');

    await createForeignAttachment();

    expect(renameFileSpy).not.toHaveBeenCalled();
  });

  it('should leave an attachment already at its proper path alone', async () => {
    await setUp({ generatedAttachmentFileBaseName: 'already-right' });
    await getApp().vault.createFolder('notes/assets');

    await createForeignAttachment('notes/assets/already-right.png');

    expect(renameFileSpy).not.toHaveBeenCalled();
  });

  /**
   * Opens `notePath` in a markdown leaf holding `content`, standing in for the note a foreign plugin has
   * just inserted its embed into but whose editor has not saved yet.
   */
  async function openEditorWith(content: string, notePath = NOTE_PATH): Promise<Editor> {
    const leaf = app.workspace.getLeaf(true);
    // A markdown view state with no `file` is the empty view, as in Obsidian, so the leaf has to open the note.
    await leaf.setViewState({ state: { file: notePath }, type: ViewType.Markdown });
    const view = MarkdownView.fromOriginalType7__(leaf.view as MarkdownViewOriginal);
    view.editor.setValue(content);
    return view.editor;
  }

  /**
   * Opens the note in a markdown leaf, so the leaf carries a `file` the handler can fall back to when
   * the ACTIVE file is not a note at all.
   */
  async function openNoteLeaf(notePath = NOTE_PATH, activeTime?: number): Promise<void> {
    await openEditorWith('', notePath);
    if (activeTime === undefined) {
      return;
    }

    const leaf = getApp().workspace.getLeavesOfType(ViewType.Markdown).at(-1);
    if (leaf) {
      leaf.activeTime = activeTime;
    }
  }

  it('should repoint a link the creating plugin left unsaved in an editor', async () => {
    await setUp();
    /*
     * The rename only rewrites references the metadata cache knows about, and an embed inserted into
     * an unsaved editor is not one of them — without the editor pass the note keeps pointing at a
     * path that no longer exists.
     */
    // The link is regenerated in the vault's own format, so a full-path one needs the absolute format.
    getApp().vault.setConfig('newLinkFormat', 'absolute');
    const editor = await openEditorWith(`intro\n![[${FOREIGN_ATTACHMENT_PATH}]]\noutro`);

    await createForeignAttachment();

    expect(editor.getValue()).toBe('intro\n![[notes/assets/renamed.png]]\noutro');
  });

  it('should repoint a shortest-form wikilink, the spelling Obsidian actually inserts', async () => {
    await setUp();
    /*
     * Media Extended inserts `![[<file name>|<alias>]]` — no folder at all, because shortest-form links
     * are Obsidian's default. Repointing only the full-path spelling left that embed dangling; caught
     * by driving the real plugin, so it is asserted here.
     */
    const editor = await openEditorWith('![[mx-img-abc.png|Some title]]');

    await createForeignAttachment();

    expect(editor.getValue()).toBe('![[renamed.png|Some title]]');
  });

  it('should resolve the note from the most recent markdown leaf when the active file is not a note', async () => {
    /*
     * The creating plugin need not be driven from a note: Media Extended's screenshot command runs in
     * its own player leaf, so the active file is the VIDEO. Taking that at face value abandoned every
     * screenshot taken the way issue #59's reporter takes them.
     *
     * The video is written before the component is listening, so it is a player's media rather than
     * another foreign creation to react to.
     */
    const videoFile = await getApp().vault.createBinary('some-video.mp4', new ArrayBuffer(4));
    await setUp();
    await openNoteLeaf();
    vi.spyOn(getApp().workspace, 'getActiveFile').mockReturnValue(videoFile);

    await createForeignAttachment();

    expect(renameFileSpy).toHaveBeenCalledOnce();
    expect(renameFileSpy.mock.calls[0]?.[1]).toBe('notes/assets/renamed.png');
  });

  it('should remember the name the attachment arrived with before renaming it', async () => {
    await setUp();

    await createForeignAttachment();

    expect(originalAttachmentNames.get(FOREIGN_ATTACHMENT_PATH)).toBe('mx-img-abc.png');
  });

  it('should keep an arrival name already on record for the path', async () => {
    await setUp();
    originalAttachmentNames.set(FOREIGN_ATTACHMENT_PATH, 'asked-for.png');

    await createForeignAttachment();

    expect(originalAttachmentNames.get(FOREIGN_ATTACHMENT_PATH)).toBe('asked-for.png');
  });

  it('should pick the MOST recently active markdown leaf, not merely the first open one', async () => {
    let chosenNotePath: string | undefined;
    await setUp({
      onGetAttachmentFolderFullPathForPath: (params): void => {
        chosenNotePath = params.notePath;
      }
    });
    await getApp().vault.create('notes/stale.md', '');
    await getApp().vault.create('notes/newest.md', '');
    await getApp().vault.create('notes/middling.md', '');
    await openNoteLeaf('notes/stale.md', 1);
    await openNoteLeaf('notes/newest.md', 9);
    await openNoteLeaf('notes/middling.md', 5);
    vi.spyOn(getApp().workspace, 'getActiveFile').mockReturnValue(null);

    await createForeignAttachment();

    expect(chosenNotePath).toBe('notes/newest.md');
  });

  it('should repoint a percent-encoded Markdown link too', async () => {
    await setUp();
    getApp().vault.setConfig('newLinkFormat', 'absolute');
    const editor = await openEditorWith(`![](${encodeURI(FOREIGN_ATTACHMENT_PATH)})`);

    await createForeignAttachment();

    expect(editor.getValue()).toBe('![](notes/assets/renamed.png)');
  });

  it('should repoint a link spelled relative to the note without writing its folder twice (issue #82)', async () => {
    await setUp();
    /*
     * The reporter's shape: the foreign file already sits in the note's attachment folder, the embed is
     * spelled relative to the note, and the vault's link format is relative. Substituting the bare file
     * name inside that link with a link text that carries the folder again produced
     * `./assets/assets/renamed.png`, which resolves to nothing.
     */
    getApp().vault.setConfig('newLinkFormat', 'relative');
    vi.spyOn(getApp().metadataCache, 'fileToLinktext').mockReturnValue('assets/renamed.png');
    await getApp().vault.createFolder('notes/assets');
    const editor = await openEditorWith('before ![](./assets/mx-img-abc.png) after');

    await createForeignAttachment('notes/assets/mx-img-abc.png');

    expect(editor.getValue()).toBe('before ![](./assets/renamed.png) after');
  });

  it('should leave a link to a different file with the same name alone', async () => {
    await setUp();
    const editor = await openEditorWith('![](elsewhere/mx-img-abc.png)');

    await createForeignAttachment();

    expect(editor.getValue()).toBe('![](elsewhere/mx-img-abc.png)');
  });

  it('should repoint a vault-absolute link and leave heading-only and external links on the line alone', async () => {
    await setUp();
    getApp().vault.setConfig('newLinkFormat', 'absolute');
    const editor = await openEditorWith(
      `[[#Intro]] ![](https://example.com/mx-img-abc.png) ![](/${FOREIGN_ATTACHMENT_PATH})`
    );

    await createForeignAttachment();

    expect(editor.getValue()).toBe('[[#Intro]] ![](https://example.com/mx-img-abc.png) ![](/notes/assets/renamed.png)');
  });

  it('should leave an editor that does not mention the attachment untouched', async () => {
    await setUp();
    const editor = await openEditorWith('nothing to do with it');
    const transactionSpy = vi.spyOn(editor, 'transaction');

    await createForeignAttachment();

    expect(transactionSpy).not.toHaveBeenCalled();
    expect(editor.getValue()).toBe('nothing to do with it');
  });

  it('should leave a file no note links to where its plugin wrote it (issue #88)', async () => {
    /*
     * The reporter's shape: a plugin keeps a JSON file of its own under its own folder and reads it back from
     * that path. Nothing links to it, so it is that plugin's data rather than an attachment, and moving it
     * broke the plugin.
     */
    vi.useFakeTimers();
    try {
      await setUp();
      const promise = createForeignAttachment('Lingua Study/Transcripts/abc.json', false);
      await vi.advanceTimersByTimeAsync(NOTE_REFERENCE_WAIT_IN_MILLISECONDS + 1000);
      await promise;
      await flush();
    } finally {
      vi.useRealTimers();
    }

    expect(renameFileSpy).not.toHaveBeenCalled();
    expect(getApp().vault.getFileByPath('Lingua Study/Transcripts/abc.json')).not.toBeNull();
  });

  it('should wait for the creating plugin to insert its embed after the write', async () => {
    vi.useFakeTimers();
    try {
      await setUp();
      const editor = await openEditorWith('');
      const promise = createForeignAttachment(FOREIGN_ATTACHMENT_PATH, false);
      await vi.advanceTimersByTimeAsync(1000);
      expect(renameFileSpy).not.toHaveBeenCalled();

      editor.setValue('![[mx-img-abc.png]]');
      await vi.advanceTimersByTimeAsync(1000);
      await promise;
      await flush();
    } finally {
      vi.useRealTimers();
    }

    expect(renameFileSpy).toHaveBeenCalledOnce();
  });

  it('should resolve a link in an editor with no file of its own against the note', async () => {
    await setUp();
    const leaf = app.workspace.getLeaf(true);
    await leaf.setViewState({ state: { file: NOTE_PATH }, type: ViewType.Markdown });
    const view = MarkdownView.fromOriginalType7__(leaf.view as MarkdownViewOriginal);
    // The view stays a markdown view once its file is unloaded, so the note the templates are evaluated for is the only source path left.
    await view.loadFile(null);
    view.editor.setValue('![](../wherever/mx-img-abc.png)');

    // Unlinked in the metadata cache, so only the editor can tell the handler the note refers to the file.
    await createForeignAttachment(FOREIGN_ATTACHMENT_PATH, false);

    expect(renameFileSpy).toHaveBeenCalledOnce();
  });

  it('should report a failed move instead of swallowing it', async () => {
    await setUp();
    renameFileSpy.mockRejectedValue(new Error('boom'));

    await createForeignAttachment();

    expect(mockPrintError).toHaveBeenCalledOnce();
  });
});
