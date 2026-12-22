/**
 * @file
 *
 * The dialog behind `Show original file name`.
 *
 * It shows the whole name an attachment arrived with, wrapped across the dialog's width and selectable, with a copy
 * button beside it, so the user sees the value before anything reaches the clipboard.
 */

import type { PluginNoticeComponent } from '@mnaoumov/obsidian-lib/components/plugin-notice-component';
import type { PromiseResolve } from '@mnaoumov/typescript-lib/async';
import type { App } from 'obsidian';

import { t } from '@mnaoumov/obsidian-lib/i18n/i18n';
import {
  ModalBase,
  showModal
} from '@mnaoumov/obsidian-lib/modals/modal';
import { addPluginCssClasses } from '@mnaoumov/obsidian-lib/plugin/plugin-context';
import { CopyableValueComponent } from '@mnaoumov/obsidian-lib/setting-components/copyable-value-component';
import { ButtonComponent } from 'obsidian';

/**
 * Parameters for {@link copyOriginalFileName}.
 */
export interface CopyOriginalFileNameParams {
  /**
   * Called after the failure notice when the clipboard refuses the name, so the caller can offer it by hand.
   */
  readonly onCopyFailed?: () => void;

  /**
   * The name to copy.
   */
  readonly originalFileName: string;

  /**
   * Shows the copy notices, naming the plugin.
   */
  readonly pluginNoticeComponent: PluginNoticeComponent;
}

/**
 * Parameters for {@link showOriginalFileNameModal}.
 */
export interface ShowOriginalFileNameModalParams {
  /**
   * An Obsidian app instance.
   */
  readonly app: App;

  /**
   * The current path of the attachment, named in the dialog.
   */
  readonly attachmentPath: string;

  /**
   * The name the attachment arrived with.
   */
  readonly originalFileName: string;

  /**
   * Shows the copy notices, naming the plugin.
   */
  readonly pluginNoticeComponent: PluginNoticeComponent;
}

interface OriginalFileNameModalConstructorParams extends ShowOriginalFileNameModalParams {
  readonly promiseResolve: PromiseResolve<void>;
}

class OriginalFileNameModal extends ModalBase<void> {
  private readonly attachmentPath: string;
  private readonly originalFileName: string;
  private readonly pluginNoticeComponent: PluginNoticeComponent;

  public constructor(params: OriginalFileNameModalConstructorParams) {
    super(params);
    this.attachmentPath = params.attachmentPath;
    this.originalFileName = params.originalFileName;
    this.pluginNoticeComponent = params.pluginNoticeComponent;
    addPluginCssClasses(this.containerEl, 'original-file-name-modal');
  }

  public override onClose(): void {
    this.promiseResolve();
  }

  public override onOpen(): void {
    this.titleEl.setText(t(($) => $.originalAttachmentNames.originalFileNameModal.title));
    this.contentEl.createEl('p', { text: t(($) => $.originalAttachmentNames.originalFileNameModal.description, { path: this.attachmentPath }) });

    const valueComponent = new CopyableValueComponent(this.contentEl.createDiv('original-file-name-value'))
      .setValue(this.originalFileName)
      .onCopy(() =>
        copyOriginalFileName({
          onCopyFailed: () => {
            valueComponent.selectValue();
          },
          originalFileName: this.originalFileName,
          pluginNoticeComponent: this.pluginNoticeComponent
        })
      );
    valueComponent.copyButton.setTooltip(t(($) => $.originalAttachmentNames.originalFileNameModal.copy));

    const buttonsEl = this.contentEl.createDiv('modal-button-container');
    new ButtonComponent(buttonsEl)
      .setButtonText(t(($) => $.originalAttachmentNames.originalFileNameModal.close))
      .setCta()
      .onClick(this.close.bind(this));
  }
}

/**
 * Copies an original file name to the clipboard and says so in a notice, or says the copy failed.
 *
 * Shared by the dialog's copy button and the `Copy original file name` command.
 *
 * @param params - The name and the notice component.
 */
export async function copyOriginalFileName(params: CopyOriginalFileNameParams): Promise<void> {
  try {
    await activeWindow.navigator.clipboard.writeText(params.originalFileName);
  } catch (error) {
    console.error('Failed to copy the original file name to the clipboard.', error);
    params.pluginNoticeComponent.showNotice(t(($) => $.originalAttachmentNames.originalFileNameModal.copyFailed));
    params.onCopyFailed?.();
    return;
  }
  params.pluginNoticeComponent.showNotice(t(($) => $.originalAttachmentNames.originalFileNameModal.copiedNotice, { name: params.originalFileName }));
}

/**
 * Shows the whole name an attachment arrived with, with a copy button.
 *
 * @param params - The attachment, its original name and the app.
 * @returns A {@link Promise} that resolves when the dialog closes.
 */
export async function showOriginalFileNameModal(params: ShowOriginalFileNameModalParams): Promise<void> {
  await showModal((promiseResolve: PromiseResolve<void>) =>
    new OriginalFileNameModal({
      ...params,
      promiseResolve
    })
  );
}
