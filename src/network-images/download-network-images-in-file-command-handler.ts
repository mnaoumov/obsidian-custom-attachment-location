import type { AbortSignalComponent } from '@mnaoumov/obsidian-lib/components/abort-signal-component';
import type { BulkOperationCommitComponent } from '@mnaoumov/obsidian-lib/components/bulk-operation-commit-component';
import type { PluginNoticeComponent } from '@mnaoumov/obsidian-lib/components/plugin-notice-component';
import type { TAbstractFile } from 'obsidian';

import { AbstractFileCommandHandler } from '@mnaoumov/obsidian-lib/command-handlers/abstract-file-command-handler';
import {
  isFile,
  isMarkdownFile
} from '@mnaoumov/obsidian-lib/file-system';
import { t } from '@mnaoumov/obsidian-lib/i18n/i18n';
import { addToQueueAndWait } from '@mnaoumov/obsidian-lib/queue';

import type { HandedOverSettingsComponent } from '../advanced-rename-and-delete-handler/handed-over-settings-component.ts';
import type { PluginSettingsComponent } from '../settings/plugin-settings-component.ts';
import type { NetworkImageDownloader } from './network-image-downloader.ts';

import { buildBulkOperationSummary } from '../bulk-operations/bulk-operation-summary.ts';

interface DownloadNetworkImagesInFileCommandHandlerConstructorParams {
  readonly abortSignalComponent: AbortSignalComponent;
  readonly bulkOperationCommitComponent: BulkOperationCommitComponent;
  readonly handedOverSettingsComponent: HandedOverSettingsComponent;
  readonly networkImageDownloader: NetworkImageDownloader;
  readonly pluginNoticeComponent: PluginNoticeComponent;
  readonly pluginSettingsComponent: PluginSettingsComponent;
}

/**
 * `Download network images in current note`: downloads the note's network images with no collect around it (issue
 * #112), so a clipped note gets its images without its other attachments being moved.
 *
 * Every `![](https://...)` image in the body is downloaded, whatever `Download network images` says, because running
 * the command is the request. Property images follow `Property image downloads`.
 */
export class DownloadNetworkImagesInFileCommandHandler extends AbstractFileCommandHandler {
  private readonly abortSignalComponent: AbortSignalComponent;
  private readonly bulkOperationCommitComponent: BulkOperationCommitComponent;
  private readonly handedOverSettingsComponent: HandedOverSettingsComponent;
  private readonly networkImageDownloader: NetworkImageDownloader;
  private readonly pluginNoticeComponent: PluginNoticeComponent;
  private readonly pluginSettingsComponent: PluginSettingsComponent;

  public constructor(params: DownloadNetworkImagesInFileCommandHandlerConstructorParams) {
    super({
      fileMenuItemName: t(($) => $.menuItems.downloadNetworkImagesInFile),
      icon: 'image-down',
      id: 'download-network-images-in-file',
      name: t(($) => $.commands.downloadNetworkImagesCurrentNote)
    });

    this.abortSignalComponent = params.abortSignalComponent;
    this.bulkOperationCommitComponent = params.bulkOperationCommitComponent;
    this.handedOverSettingsComponent = params.handedOverSettingsComponent;
    this.networkImageDownloader = params.networkImageDownloader;
    this.pluginNoticeComponent = params.pluginNoticeComponent;
    this.pluginSettingsComponent = params.pluginSettingsComponent;
  }

  /**
   * Whether the command may run for one file: a Markdown note only, the one kind with a body and properties to read.
   *
   * @param abstractFile - The file or folder.
   * @returns Whether the command may run for it.
   */
  protected override canExecuteAbstractFile(abstractFile: TAbstractFile): boolean {
    return isFile(abstractFile) && isMarkdownFile(abstractFile);
  }

  protected override async executeAbstractFile(abstractFile: TAbstractFile): Promise<void> {
    if (!isFile(abstractFile)) {
      return;
    }

    const note = abstractFile;
    if (this.handedOverSettingsComponent.isPathIgnored(note.path)) {
      this.pluginNoticeComponent.showNotice(t(($) => $.notice.notePathIsIgnored));
      console.warn(`Cannot download network images in the note as note path is ignored: ${note.path}.`);
      return;
    }

    // Wrapped from OUTSIDE the queue: the commit's settle step flushes the queue, so a wrap inside it would wait on itself.
    await this.bulkOperationCommitComponent.runBulkOperation({
      operation: () =>
        addToQueueAndWait({
          abortSignal: this.abortSignalComponent.abortSignal,
          operationFunction: async () => {
            const result = await this.networkImageDownloader.downloadNetworkImagesInNote(note);
            this.pluginNoticeComponent.showNotice(
              result.failedCount > 0
                ? t(($) => $.downloadNetworkImages.doneWithFailed, {
                  downloadedCount: result.downloadedCount,
                  failedCount: result.failedCount,
                  noteFilePath: note.path
                })
                : t(($) => $.downloadNetworkImages.done, { downloadedCount: result.downloadedCount, noteFilePath: note.path })
            );
          },
          operationName: t(($) => $.commands.downloadNetworkImagesCurrentNote),
          timeoutInMilliseconds: this.pluginSettingsComponent.settings.getTimeoutInMilliseconds()
        }),
      summary: buildBulkOperationSummary('Download network images', [note])
    });
  }

  protected override shouldAddToAbstractFileMenu(): boolean {
    return true;
  }
}
