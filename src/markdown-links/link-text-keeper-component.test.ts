import type { PluginNoticeComponent } from '@mnaoumov/obsidian-lib/components/plugin-notice-component';
import type { CustomArrayDict } from '@obsidian-typings/obsidian-public-latest';
import type {
  App as AppOriginal,
  CachedMetadata,
  Reference,
  TFile
} from 'obsidian';

import {
  editReferences,
  extractReferenceFile
} from '@mnaoumov/obsidian-lib/link';
import { getBacklinksForFileOrPath } from '@mnaoumov/obsidian-lib/metadata-cache';
import { addToQueueAndWait } from '@mnaoumov/obsidian-lib/queue';
import { noopAsync } from '@mnaoumov/typescript-lib/function';
import { castTo } from '@mnaoumov/typescript-lib/object-utils';
import { strictProxy } from '@mnaoumov/typescript-test-toolkit/strict-proxy';
import { App } from 'obsidian-test-mocks/obsidian';
import {
  afterEach,
  beforeEach,
  describe,
  expect,
  it,
  vi
} from 'vitest';

import type { OriginalAttachmentNamesComponent } from '../original-attachment-names/original-attachment-names-component.ts';
import type { PluginSettingsComponent } from '../settings/plugin-settings-component.ts';

import { PluginSettings } from '../settings/plugin-settings.ts';
import { LinkTextKeeperComponent } from './link-text-keeper-component.ts';
import { templateRenameRegistry } from './template-rename-registry.ts';

vi.mock('@mnaoumov/obsidian-lib/link', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@mnaoumov/obsidian-lib/link')>()),
  editReferences: vi.fn(),
  extractReferenceFile: vi.fn()
}));

vi.mock('@mnaoumov/obsidian-lib/metadata-cache', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@mnaoumov/obsidian-lib/metadata-cache')>()),
  getBacklinksForFileOrPath: vi.fn()
}));

vi.mock('@mnaoumov/obsidian-lib/queue', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@mnaoumov/obsidian-lib/queue')>()),
  addToQueueAndWait: vi.fn()
}));

const mockAddToQueueAndWait = vi.mocked(addToQueueAndWait);
const mockEditReferences = vi.mocked(editReferences);
const mockExtractReferenceFile = vi.mocked(extractReferenceFile);
const mockGetBacklinksForFileOrPath = vi.mocked(getBacklinksForFileOrPath);

const OLD_PATH = 'assets/Statement A.pdf';
const NEW_PATH = 'assets/x1.pdf';

describe('LinkTextKeeperComponent', () => {
  let app: AppOriginal;
  let attachmentFile: TFile;
  let component: LinkTextKeeperComponent;
  let noteFile: TFile;
  let operations: Parameters<typeof addToQueueAndWait>[0]['operationFunction'][];
  let rememberFormerName: ReturnType<typeof vi.fn<OriginalAttachmentNamesComponent['rememberFormerName']>>;
  let settings: PluginSettings;

  // What the holder's links say when the texts are put back, and what each became.
  let currentLinks: string[];
  let results: unknown[];

  beforeEach(async () => {
    app = App.createConfigured__().asOriginalType__();
    await app.vault.createFolder('assets');
    attachmentFile = await app.vault.createBinary(OLD_PATH, new ArrayBuffer(1));
    noteFile = await app.vault.create('note.md', '');
    Object.defineProperty(app.fileManager, 'updateQueue', {
      value: {
        queue: async (operation: () => unknown): Promise<void> => {
          await operation();
        }
      }
    });
    settings = new PluginSettings();
    settings.insertedLinkText = '{{originalAttachmentFileName}}';
    operations = [];
    currentLinks = [];
    results = [];
    rememberFormerName = vi.fn();
    mockAddToQueueAndWait.mockReset().mockImplementation(({ operationFunction }) => {
      operations.push(operationFunction);
      return noopAsync();
    });
    mockExtractReferenceFile.mockReset().mockImplementation(() => attachmentFile);
    mockEditReferences.mockReset().mockImplementation(async ({ referenceConverter }) => {
      for (const link of currentLinks) {
        results.push(await referenceConverter(createReference(link)));
      }
    });
    component = new LinkTextKeeperComponent({
      app,
      originalAttachmentNamesComponent: strictProxy<OriginalAttachmentNamesComponent>({ rememberFormerName }),
      pluginNoticeComponent: strictProxy<PluginNoticeComponent>({}),
      pluginSettingsComponent: strictProxy<PluginSettingsComponent>({ settings }),
      resourceLockComponent: null
    });
    component.load();
  });

  afterEach(() => {
    component.unload();
    templateRenameRegistry.delete(OLD_PATH);
  });

  function createReference(original: string): Reference {
    return castTo<Reference>({ link: 'assets/Statement A.pdf', original });
  }

  function setBacklinks(path: string, links: string[]): void {
    const references = new Map([[path, links.map((link) => createReference(link))]]);
    mockGetBacklinksForFileOrPath.mockReturnValue(strictProxy<CustomArrayDict<Reference>>({
      get: (key) => references.get(key) ?? null,
      keys: () => [...references.keys()]
    }));
  }

  async function rename(newPath = NEW_PATH): Promise<void> {
    await app.vault.rename(attachmentFile, newPath);
    await vi.waitFor(() => {
      expect(mockAddToQueueAndWait.mock.calls.length).toBe(operations.length);
    });
    await new Promise((resolve) => {
      window.setTimeout(resolve, 0);
    });
  }

  async function renameByTemplate(links: string[]): Promise<void> {
    setBacklinks('note.md', links);
    templateRenameRegistry.register({ newPath: NEW_PATH, notePath: 'missing.md', oldPath: OLD_PATH });
    await rename();
  }

  async function runOperations(): Promise<void> {
    for (const operation of operations) {
      await operation(new AbortController().signal);
    }
  }

  it('should leave a rename no template decided alone', async () => {
    setBacklinks('note.md', ['[Statement A](<target>)']);
    await rename();
    expect(rememberFormerName).not.toHaveBeenCalled();
    expect(operations).toHaveLength(0);
  });

  it('should leave a folder rename alone', async () => {
    templateRenameRegistry.register({ newPath: 'moved', notePath: 'note.md', oldPath: 'assets' });
    const folder = app.vault.getFolderByPath('assets');
    expect(folder).not.toBeNull();
    if (folder) {
      await app.vault.rename(folder, 'moved');
    }
    expect(rememberFormerName).not.toHaveBeenCalled();
  });

  it('should put back the texts that showed the old name, in every form', async () => {
    await renameByTemplate(['[Statement A](<target>)']);
    currentLinks = ['[x1](<x1.pdf>)', '[x1.pdf](<x1.pdf>)', '[[x1.pdf|x1]]', '![x1|532](<x1.pdf>)', '[my own text](<x1.pdf>)', '[[x1.pdf]]'];
    await runOperations();
    expect(rememberFormerName).toHaveBeenCalledExactlyOnceWith({ fileName: 'Statement A.pdf', newPath: NEW_PATH, oldPath: OLD_PATH });
    expect(results).toStrictEqual(['[Statement A](<x1.pdf>)', '[Statement A.pdf](<x1.pdf>)', '[[x1.pdf|Statement A]]', '![Statement A|532](<x1.pdf>)', null, null]);
  });

  it('should put back a text with the extension that the update dropped from a wikilink', async () => {
    await renameByTemplate(['[[assets/Statement A.pdf|Statement A.pdf]]']);
    currentLinks = ['[[x1.pdf]]'];
    await runOperations();
    expect(results).toStrictEqual(['[[x1.pdf|Statement A.pdf]]']);
  });

  it('should leave a wikilink without a text alone when one had none before', async () => {
    await renameByTemplate(['[[assets/Statement A.pdf|Statement A.pdf]]', '[[Statement A.pdf]]']);
    currentLinks = ['[[x1.pdf]]'];
    await runOperations();
    expect(results).toStrictEqual([null]);
  });

  it('should put back a text with a size in a table', async () => {
    await renameByTemplate([String.raw`![[Statement A.pdf\|Statement A\|532]]`]);
    currentLinks = [String.raw`![[x1.pdf\|x1\|532]]`];
    await runOperations();
    expect(results).toStrictEqual([String.raw`![[x1.pdf\|Statement A\|532]]`]);
  });

  it('should leave the links to other files alone', async () => {
    await renameByTemplate(['[Statement A](<target>)']);
    currentLinks = ['[x1](<elsewhere/x1.pdf>)'];
    mockExtractReferenceFile.mockReturnValue(noteFile);
    await runOperations();
    expect(results).toStrictEqual([null]);
  });

  it.each([
    ['no text shows the old name', ['[my own text](<target>)']],
    ['a text already shows the new name', ['[Statement A](<target>)', '[x1](<target>)']]
  ])('should only record the name when %s', async (_reason, links) => {
    await renameByTemplate(links);
    expect(rememberFormerName).toHaveBeenCalledOnce();
    expect(operations).toHaveLength(0);
  });

  it('should only record the name when the texts are to follow it', async () => {
    settings.insertedLinkText = '{{attachmentFileName}}';
    await renameByTemplate(['[Statement A](<target>)']);
    expect(rememberFormerName).toHaveBeenCalledOnce();
    expect(operations).toHaveLength(0);
  });

  it('should read the note the name was generated for from its own cache', async () => {
    setBacklinks('other.md', []);
    vi.spyOn(app.metadataCache, 'getCache').mockReturnValue(castTo<CachedMetadata>({ links: [createReference('[Statement A](<target>)')] }));
    templateRenameRegistry.register({ newPath: NEW_PATH, notePath: 'note.md', oldPath: OLD_PATH });
    await rename();
    await runOperations();
    expect(mockEditReferences).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ pathOrFile: noteFile }));
  });

  it('should skip a holder that is gone by then', async () => {
    await renameByTemplate(['[Statement A](<target>)']);
    await app.vault.delete(noteFile);
    await runOperations();
    expect(mockEditReferences).not.toHaveBeenCalled();
  });

  it('should go back to the first name when a second generated name comes before the first is settled', async () => {
    let finishFirst: (() => void) | undefined;
    mockAddToQueueAndWait.mockImplementationOnce(({ operationFunction }) => {
      operations.push(operationFunction);
      return new Promise<void>((resolve) => {
        finishFirst = resolve;
      });
    });
    await renameByTemplate(['[Statement A](<target>)']);
    setBacklinks('other.md', []);
    templateRenameRegistry.register({ newPath: 'assets/x2.pdf', notePath: 'missing.md', oldPath: NEW_PATH });
    await rename('assets/x2.pdf');
    currentLinks = ['[x2](<x2.pdf>)'];
    await runOperations();
    expect(operations).toHaveLength(2);
    expect(results).toStrictEqual(['[Statement A](<x2.pdf>)', '[Statement A](<x2.pdf>)']);
    finishFirst?.();
  });

  it('should keep what the first rename saw in a note that the second one finds again', async () => {
    let finishFirst: (() => void) | undefined;
    mockAddToQueueAndWait.mockImplementationOnce(({ operationFunction }) => {
      operations.push(operationFunction);
      return new Promise<void>((resolve) => {
        finishFirst = resolve;
      });
    });
    await renameByTemplate(['[Statement A](<target>)', '[[assets/Statement A.pdf|Statement A.pdf]]']);
    // By now the update dropped the text of the wikilink, so the second rename alone could not know that there was one.
    setBacklinks('note.md', ['[x1](<target>)', '[[x1.pdf]]']);
    templateRenameRegistry.register({ newPath: 'assets/x2.pdf', notePath: 'missing.md', oldPath: NEW_PATH });
    await rename('assets/x2.pdf');
    currentLinks = ['[[x2.pdf]]'];
    await operations.at(-1)?.(new AbortController().signal);
    expect(results).toStrictEqual(['[[x2.pdf|Statement A.pdf]]']);
    finishFirst?.();
  });

  it('should read the link inside a canvas text node', async () => {
    const textNodeReference = castTo<Reference>({
      isCanvas: true,
      key: 'nodes.0.text.0',
      link: 'target',
      nodeIndex: 0,
      original: 'whole node',
      originalReference: createReference('[Statement A](<target>)'),
      type: 'text'
    });
    mockGetBacklinksForFileOrPath.mockReturnValue(strictProxy<CustomArrayDict<Reference>>({ get: () => [textNodeReference], keys: () => ['note.md'] }));
    templateRenameRegistry.register({ newPath: NEW_PATH, notePath: 'missing.md', oldPath: OLD_PATH });
    await rename();
    expect(operations).toHaveLength(1);
  });
});
