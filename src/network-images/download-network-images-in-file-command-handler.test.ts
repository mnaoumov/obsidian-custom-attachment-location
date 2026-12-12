import type { AbortSignalComponent } from '@mnaoumov/obsidian-lib/components/abort-signal-component';
import type {
  App,
  TAbstractFile,
  TFile
} from 'obsidian';

import { BulkOperationCommitComponent } from '@mnaoumov/obsidian-lib/components/bulk-operation-commit-component';
import { PluginNoticeComponent } from '@mnaoumov/obsidian-lib/components/plugin-notice-component';
import {
  isFile,
  isMarkdownFile
} from '@mnaoumov/obsidian-lib/file-system';
import { initI18N } from '@mnaoumov/obsidian-lib/i18n/i18n';
import { addToQueueAndWait } from '@mnaoumov/obsidian-lib/queue';
import { noop } from '@mnaoumov/typescript-lib/function';
import { castTo } from '@mnaoumov/typescript-lib/object-utils';
import { strictProxy } from '@mnaoumov/typescript-test-toolkit/strict-proxy';
import {
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi
} from 'vitest';

import type { HandedOverSettingsComponent } from '../advanced-rename-and-delete-handler/handed-over-settings-component.ts';
import type { PluginSettingsComponent } from '../settings/plugin-settings-component.ts';
import type { PluginSettings } from '../settings/plugin-settings.ts';
import type { NetworkImageDownloader } from './network-image-downloader.ts';

import { translationsMap } from '../i18n/locales/translations-map.ts';
import { DownloadNetworkImagesInFileCommandHandler } from './download-network-images-in-file-command-handler.ts';

interface QueueParamsLike {
  readonly operationFunction: (abortSignal: AbortSignal) => Promise<void>;
  readonly operationName: string;
  readonly timeoutInMilliseconds: number;
}

interface TestableHandler {
  readonly canExecuteAbstractFile: (abstractFile: TAbstractFile) => boolean;
  readonly executeAbstractFile: (abstractFile: TAbstractFile) => Promise<void>;
  readonly fileMenuItemName: string;
  readonly icon: string;
  readonly id: string;
  readonly name: string;
  readonly shouldAddToAbstractFileMenu: () => boolean;
}

vi.mock('@mnaoumov/obsidian-lib/file-system', async (importOriginal) => ({
  ...(await importOriginal<typeof import('@mnaoumov/obsidian-lib/file-system')>()),
  isFile: vi.fn(),
  isMarkdownFile: vi.fn()
}));

vi.mock('@mnaoumov/obsidian-lib/queue', () => ({
  addToQueueAndWait: vi.fn()
}));

const mockAddToQueueAndWait = vi.mocked(addToQueueAndWait);
const isFileMock = vi.mocked(isFile);
const isMarkdownFileMock = vi.mocked(isMarkdownFile);
const downloadNetworkImagesInNoteMock = vi.fn<NetworkImageDownloader['downloadNetworkImagesInNote']>();
const isPathIgnoredMock = vi.fn<HandedOverSettingsComponent['isPathIgnored']>();
const showNoticeMock = vi.fn();

function createFile(path: string): TFile {
  return strictProxy<TFile>({ path });
}

beforeAll(async () => {
  await initI18N(translationsMap);
});

describe('DownloadNetworkImagesInFileCommandHandler', () => {
  let handler: TestableHandler;
  let note: TFile;

  beforeEach(() => {
    vi.clearAllMocks();
    note = createFile('notes/movie.md');
    isFileMock.mockReturnValue(true);
    isMarkdownFileMock.mockReturnValue(true);
    isPathIgnoredMock.mockReturnValue(false);
    downloadNetworkImagesInNoteMock.mockResolvedValue({ downloadedCount: 3, failedCount: 0 });
    mockAddToQueueAndWait.mockImplementation(async (params) => {
      await castTo<QueueParamsLike>(params).operationFunction(new AbortController().signal);
    });

    const app = strictProxy<App>({});
    handler = castTo<TestableHandler>(
      new DownloadNetworkImagesInFileCommandHandler({
        abortSignalComponent: strictProxy<AbortSignalComponent>({ abortSignal: new AbortController().signal }),
        // The real component with its setting off, which runs the operation as it is.
        bulkOperationCommitComponent: new BulkOperationCommitComponent({
          app,
          isEnabled: (): boolean => false,
          pluginId: 'test-plugin',
          pluginNoticeComponent: new PluginNoticeComponent({ app, pluginName: 'My Plugin' })
        }),
        handedOverSettingsComponent: strictProxy<HandedOverSettingsComponent>({ isPathIgnored: isPathIgnoredMock }),
        networkImageDownloader: strictProxy<NetworkImageDownloader>({ downloadNetworkImagesInNote: downloadNetworkImagesInNoteMock }),
        pluginNoticeComponent: strictProxy<PluginNoticeComponent>({ showNotice: showNoticeMock }),
        pluginSettingsComponent: strictProxy<PluginSettingsComponent>({
          settings: strictProxy<PluginSettings>({ getTimeoutInMilliseconds: () => 5000 })
        })
      })
    );
  });

  it('should construct with the command metadata', () => {
    expect(handler.id).toBe('download-network-images-in-file');
    expect(handler.icon).toBe('image-down');
    expect(handler.name).toBe('Download network images in current note');
    expect(handler.fileMenuItemName).toBe('Download network images in file');
    expect(handler.shouldAddToAbstractFileMenu()).toBe(true);
  });

  describe('canExecuteAbstractFile', () => {
    it('should accept a Markdown note', () => {
      expect(handler.canExecuteAbstractFile(note)).toBe(true);
    });

    it('should reject a file that is not Markdown', () => {
      isMarkdownFileMock.mockReturnValue(false);
      expect(handler.canExecuteAbstractFile(createFile('board.canvas'))).toBe(false);
    });

    it('should reject a folder', () => {
      isFileMock.mockReturnValue(false);
      expect(handler.canExecuteAbstractFile(createFile('folder'))).toBe(false);
    });
  });

  describe('executeAbstractFile', () => {
    it('should do nothing for a folder', async () => {
      isFileMock.mockReturnValue(false);
      await handler.executeAbstractFile(createFile('folder'));
      expect(mockAddToQueueAndWait).not.toHaveBeenCalled();
    });

    it('should refuse an ignored note with a notice', async () => {
      const warnSpy = vi.spyOn(console, 'warn').mockImplementation(noop);
      isPathIgnoredMock.mockReturnValue(true);

      await handler.executeAbstractFile(note);

      expect(showNoticeMock).toHaveBeenCalledWith('Note path is ignored');
      expect(downloadNetworkImagesInNoteMock).not.toHaveBeenCalled();
      warnSpy.mockRestore();
    });

    it('should download through the queue and report the count', async () => {
      await handler.executeAbstractFile(note);

      expect(downloadNetworkImagesInNoteMock).toHaveBeenCalledWith(note);
      const queueParams = castTo<QueueParamsLike>(mockAddToQueueAndWait.mock.calls[0]?.[0]);
      expect(queueParams.operationName).toBe('Download network images in current note');
      expect(queueParams.timeoutInMilliseconds).toBe(5000);
      expect(showNoticeMock).toHaveBeenCalledWith('Downloaded 3 network image(s) of \'notes/movie.md\'.');
    });

    it('should say how many images failed', async () => {
      downloadNetworkImagesInNoteMock.mockResolvedValue({ downloadedCount: 1, failedCount: 2 });

      await handler.executeAbstractFile(note);

      expect(showNoticeMock).toHaveBeenCalledWith(expect.stringContaining('2 could not be downloaded'));
    });
  });
});
