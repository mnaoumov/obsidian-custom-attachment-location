import type { AbortSignalComponent } from '@mnaoumov/obsidian-lib/components/abort-signal-component';
import type {
  App,
  TFile
} from 'obsidian';

import {
  generateMarkdownLink,
  hasEmbedSyntax,
  LinkSyntax
} from '@mnaoumov/obsidian-lib/link';
import { runWithTimeout } from '@mnaoumov/typescript-lib/async';
import {
  basename,
  extname
} from '@mnaoumov/typescript-lib/path';
import { ensureNonNullable } from '@mnaoumov/typescript-lib/type-guards';
import {
  getFrontMatterInfo,
  parseYaml,
  requestUrl
} from 'obsidian';

import type { AttachmentPathManager } from '../attachment-location/attachment-path-manager.ts';
import type { PluginSettingsComponent } from '../settings/plugin-settings-component.ts';

import { selfWriteRegistry } from '../externally-created-attachments/self-write-registry.ts';
import { PropertyImageDownloadsMode } from '../settings/plugin-settings.ts';
import { ActionContext } from '../tokens/token-evaluator-context.ts';

/**
 * Matches standard Markdown image tags with network URLs: ![alt](https://...)
 */
const NETWORK_IMAGE_PATTERN = /!\[(?<alt>.*?)\]\((?<url>https?:\/\/[^)]+)\)/g;

/**
 * A property value that is a network URL and nothing else.
 */
const NETWORK_URL_PATTERN = /^https?:\/\/\S+$/i;

/**
 * Maps common Content-Type headers to file extensions.
 */
const CONTENT_TYPE_TO_EXTENSION: Record<string, string> = {
  'image/avif': 'avif',
  'image/bmp': 'bmp',
  'image/gif': 'gif',
  'image/jpeg': 'jpg',
  'image/jpg': 'jpg',
  'image/png': 'png',
  'image/svg+xml': 'svg',
  'image/tiff': 'tiff',
  'image/webp': 'webp'
};

interface MagicBytesEntry {
  readonly bytes: readonly number[];
  readonly extension: string;
}

const MAGIC_BYTES_LENGTH = 8;

/**
 * Maps magic bytes to file extensions for binary content detection.
 */
const MAGIC_BYTES_TO_EXTENSION: readonly MagicBytesEntry[] = [
  /* eslint-disable no-magic-numbers -- Magic bytes constants are clearer as hex literals. */
  { bytes: [0x89, 0x50, 0x4E, 0x47], extension: 'png' },
  { bytes: [0xFF, 0xD8, 0xFF], extension: 'jpg' },
  { bytes: [0x47, 0x49, 0x46, 0x38], extension: 'gif' },
  { bytes: [0x52, 0x49, 0x46, 0x46], extension: 'webp' },
  { bytes: [0x42, 0x4D], extension: 'bmp' }
  /* eslint-enable no-magic-numbers -- Magic bytes constants are clearer as hex literals. */
];

/**
 * How many network images one pass saved, and how many it tried and could not.
 */
export interface NetworkImageDownloadResult {
  readonly downloadedCount: number;
  readonly failedCount: number;
}

interface DownloadImageResult {
  readonly arrayBuffer: ArrayBuffer;
  readonly contentType: null | string;
}

interface MutableDownloadCounts {
  // eslint-disable-next-line typescript-dev-toolkit/readonly-interface-members -- Counted up while the pass walks the URLs.
  downloadedCount: number;
  // eslint-disable-next-line typescript-dev-toolkit/readonly-interface-members -- Counted up while the pass walks the URLs.
  failedCount: number;
}

interface NetworkImageDownloaderConstructorParams {
  readonly abortSignalComponent: AbortSignalComponent;
  readonly app: App;
  readonly attachmentPathManager: AttachmentPathManager;
  readonly pluginSettingsComponent: PluginSettingsComponent;
}

interface NetworkImageDownloaderDownloadAndSaveImageParams {
  readonly alt: string;

  /**
   * A property URL may be a page rather than an image, so its response must say `image/*`. A body `![](...)` link
   * already says it is an image, so it is saved whatever the server calls it.
   */
  readonly isImageContentTypeRequired: boolean;
  readonly noteFile: TFile;
  readonly propertyIndex?: number | undefined;
  readonly propertyName?: string | undefined;
  readonly url: string;
}

interface NetworkImageDownloaderDownloadNetworkImagesParams {
  readonly noteFile: TFile;
  readonly shouldDownloadBodyImages: boolean;
  readonly shouldDownloadPropertyImages: boolean;
}

interface NetworkImageDownloaderGenerateImageLinkParams {
  readonly attachmentFile: TFile;
  readonly link: NetworkImageLink;
  readonly noteFile: TFile;
}

interface NetworkImageLink {
  readonly alt: string;
  readonly endIndexExclusive: number;
  readonly startIndex: number;
  readonly url: string;
}

interface NetworkImageReplacement {
  readonly endIndexExclusive: number;
  readonly markdownLink: string;
  readonly startIndex: number;
}

interface PropertyImageReplacement {
  readonly link: string;
  readonly propertyIndex: null | number;
  readonly propertyName: string;
  readonly url: string;
}

interface PropertyImageUrl {
  readonly propertyIndex: null | number;
  readonly propertyName: string;
  readonly url: string;
}

export class NetworkImageDownloader {
  private readonly abortSignalComponent: AbortSignalComponent;
  private readonly app: App;
  private readonly attachmentPathManager: AttachmentPathManager;
  private readonly pluginSettingsComponent: PluginSettingsComponent;

  public constructor(params: NetworkImageDownloaderConstructorParams) {
    this.abortSignalComponent = params.abortSignalComponent;
    this.app = params.app;
    this.attachmentPathManager = params.attachmentPathManager;
    this.pluginSettingsComponent = params.pluginSettingsComponent;
  }

  /**
   * The download a collect runs: body images when `Download network images` is on, property images when
   * `Property image downloads` is not `Off`. Each setting decides its own half.
   *
   * @param noteFile - The note being collected.
   */
  public async downloadNetworkImagesForNote(noteFile: TFile): Promise<void> {
    const settings = this.pluginSettingsComponent.settings;
    await this.downloadNetworkImages({
      noteFile,
      shouldDownloadBodyImages: settings.downloadNetworkImages,
      shouldDownloadPropertyImages: settings.propertyImageDownloadsMode !== PropertyImageDownloadsMode.Off
    });
  }

  /**
   * The download the `Download network images in current note` command runs, with no collect around it: every body
   * image, and the property images `Property image downloads` admits.
   *
   * @param noteFile - The note.
   * @returns How many images were saved and how many failed.
   */
  public async downloadNetworkImagesInNote(noteFile: TFile): Promise<NetworkImageDownloadResult> {
    return await this.downloadNetworkImages({
      noteFile,
      shouldDownloadBodyImages: true,
      shouldDownloadPropertyImages: this.pluginSettingsComponent.settings.propertyImageDownloadsMode !== PropertyImageDownloadsMode.Off
    });
  }

  private detectExtension(content: ArrayBuffer, contentType: null | string): string {
    if (contentType) {
      const mimeExtension = CONTENT_TYPE_TO_EXTENSION[getMimeType(contentType)];
      if (mimeExtension) {
        return mimeExtension;
      }
    }

    const bytes = new Uint8Array(content.slice(0, MAGIC_BYTES_LENGTH));
    for (const { bytes: magic, extension } of MAGIC_BYTES_TO_EXTENSION) {
      if (magic.every((byte, index) => bytes[index] === byte)) {
        return extension;
      }
    }

    return 'png';
  }

  private async downloadAndSaveImage(params: NetworkImageDownloaderDownloadAndSaveImageParams): Promise<TFile> {
    const { arrayBuffer, contentType } = await this.downloadImage(params.url);
    if (params.isImageContentTypeRequired && !contentType?.toLowerCase().startsWith('image/')) {
      throw new Error(`The response is not an image: Content-Type ${contentType ?? '(none)'}`);
    }
    const extension = this.detectExtension(arrayBuffer, contentType);

    const urlPath = new URL(params.url).pathname;
    let baseName = params.alt.trim() || basename(urlPath, extname(urlPath)) || 'image';
    // An alt that is already a file name (`![photo.webp](...)`) would otherwise arrive as `photo.webp.webp`.
    const extensionSuffix = `.${extension}`;
    if (baseName.length > extensionSuffix.length && baseName.toLowerCase().endsWith(extensionSuffix)) {
      baseName = baseName.slice(0, -extensionSuffix.length);
    }
    baseName = this.sanitizeFileName(baseName);

    /*
     * `SaveAttachment`, not `CollectAttachments`, even though the download runs inside a collect: the file
     * being named is brand new, and its base name is scraped from the URL or the alt text. That is the
     * `Generated attachment file name` case. `CollectAttachments` now means "keep the name this attachment
     * already has in the vault", which a downloaded image does not have.
     */
    const savePath = await this.attachmentPathManager.getDownloadedImagePath({
      actionContext: ActionContext.SaveAttachment,
      downloadedContent: arrayBuffer,
      fileExtension: extension,
      fileName: baseName,
      noteFilePath: params.noteFile.path,
      propertyIndex: params.propertyIndex,
      propertyName: params.propertyName
    });

    selfWriteRegistry.register(savePath);
    return await this.app.vault.createBinary(savePath, arrayBuffer);
  }

  private async downloadBodyImages(noteFile: TFile, counts: MutableDownloadCounts): Promise<void> {
    const content = await this.app.vault.cachedRead(noteFile);
    const networkLinks = this.findNetworkImageLinks(content);
    if (networkLinks.length === 0) {
      return;
    }

    const replacements: NetworkImageReplacement[] = [];

    for (const link of networkLinks) {
      this.abortSignalComponent.abortSignal.throwIfAborted();

      try {
        const attachmentFile = await this.downloadAndSaveImage({ alt: link.alt, isImageContentTypeRequired: false, noteFile, url: link.url });
        replacements.push({
          endIndexExclusive: link.endIndexExclusive,
          markdownLink: this.generateImageLink({ attachmentFile, link, noteFile }),
          startIndex: link.startIndex
        });
        counts.downloadedCount++;
      } catch (error) {
        counts.failedCount++;
        console.warn(`Failed to download network image: ${link.url}`, error);
      }
    }

    if (replacements.length === 0) {
      return;
    }

    let newContent = content;
    // Splicing by position, and from the end backwards so the earlier offsets stay valid, keeps every occurrence separate: the same image
    // expression repeated twice is downloaded twice and each copy gets its own link, which a text-keyed replacement would collapse into one.
    for (const replacement of replacements.reverse()) {
      newContent = newContent.slice(0, replacement.startIndex) + replacement.markdownLink + newContent.slice(replacement.endIndexExclusive);
    }
    await this.app.vault.modify(noteFile, newContent);
  }

  private async downloadImage(url: string): Promise<DownloadImageResult> {
    const HTTP_ERROR_THRESHOLD = 400;
    const response = await runWithTimeout({
      operationFunction: () =>
        requestUrl({
          headers: {
            'User-Agent': 'Mozilla/5.0 (compatible; Obsidian/1.0)'
          },
          method: 'GET',
          throw: false,
          url
        }),
      operationName: `Download network image ${url}`,
      timeoutInMilliseconds: this.pluginSettingsComponent.settings.getNetworkImageDownloadTimeoutInMilliseconds()
    });

    if (response.status >= HTTP_ERROR_THRESHOLD) {
      throw new Error(`HTTP ${String(response.status)}`);
    }

    const contentTypeHeader = response.headers['content-type'];
    const contentType = typeof contentTypeHeader === 'string' ? contentTypeHeader : null;
    return { arrayBuffer: response.arrayBuffer, contentType };
  }

  private async downloadNetworkImages(params: NetworkImageDownloaderDownloadNetworkImagesParams): Promise<NetworkImageDownloadResult> {
    const counts: MutableDownloadCounts = { downloadedCount: 0, failedCount: 0 };
    if (params.shouldDownloadBodyImages) {
      await this.downloadBodyImages(params.noteFile, counts);
    }
    if (params.shouldDownloadPropertyImages) {
      await this.downloadPropertyImages(params.noteFile, counts);
    }
    return { ...counts };
  }

  /**
   * Downloads the image URLs held in the note's top-level properties (issue #112) and replaces each with a wikilink
   * to its file.
   *
   * Only a string value, or a string inside a list, is read; nested objects are left alone. A URL whose download
   * fails, or whose response is not `image/*`, stays as it was. The link is always a wikilink without `!`, even when
   * `Use [[Wikilinks]]` is off, because core reads only wikilinks in properties as links: a Markdown link there
   * would leave the downloaded file looking unused. Its path still follows `New link format`.
   *
   * @param noteFile - The note.
   * @param counts - The counts to add to.
   */
  private async downloadPropertyImages(noteFile: TFile, counts: MutableDownloadCounts): Promise<void> {
    const urls = this.findPropertyImageUrls(await this.app.vault.read(noteFile));
    const replacements: PropertyImageReplacement[] = [];

    for (const { propertyIndex, propertyName, url } of urls) {
      this.abortSignalComponent.abortSignal.throwIfAborted();

      try {
        const attachmentFile = await this.downloadAndSaveImage({
          alt: '',
          isImageContentTypeRequired: true,
          noteFile,
          propertyIndex: propertyIndex ?? undefined,
          propertyName,
          url
        });
        replacements.push({
          link: generateMarkdownLink({
            app: this.app,
            isEmbed: false,
            linkSyntax: LinkSyntax.Wikilink,
            sourcePathOrFile: noteFile,
            targetPathOrFile: attachmentFile
          }),
          propertyIndex,
          propertyName,
          url
        });
        counts.downloadedCount++;
      } catch (error) {
        counts.failedCount++;
        console.warn(`Failed to download the image of property '${propertyName}': ${url}`, error);
      }
    }

    if (replacements.length === 0) {
      return;
    }

    await this.app.fileManager.processFrontMatter(noteFile, (frontmatter: Record<string, unknown>) => {
      for (const replacement of replacements) {
        replacePropertyUrl(frontmatter, replacement);
      }
    });
  }

  private findNetworkImageLinks(content: string): NetworkImageLink[] {
    const links: NetworkImageLink[] = [];
    for (const match of content.matchAll(NETWORK_IMAGE_PATTERN)) {
      const groups = ensureNonNullable(match.groups);
      links.push({
        alt: ensureNonNullable(groups['alt']),
        endIndexExclusive: match.index + match[0].length,
        startIndex: match.index,
        url: ensureNonNullable(groups['url'])
      });
    }
    return links;
  }

  private findPropertyImageUrls(content: string): PropertyImageUrl[] {
    const frontMatterInfo = getFrontMatterInfo(content);
    if (!frontMatterInfo.exists) {
      return [];
    }

    let frontmatter: unknown;
    try {
      frontmatter = parseYaml(frontMatterInfo.frontmatter);
    } catch (error) {
      console.warn('Cannot download property images: the properties are not valid YAML.', error);
      return [];
    }

    if (typeof frontmatter !== 'object' || frontmatter === null || Array.isArray(frontmatter)) {
      return [];
    }

    const urls: PropertyImageUrl[] = [];
    for (const [propertyName, value] of Object.entries(frontmatter as Record<string, unknown>)) {
      if (!this.pluginSettingsComponent.settings.shouldDownloadImagesFromProperty(propertyName)) {
        continue;
      }

      if (typeof value === 'string') {
        if (NETWORK_URL_PATTERN.test(value)) {
          urls.push({ propertyIndex: null, propertyName, url: value });
        }
        continue;
      }

      if (!Array.isArray(value)) {
        continue;
      }

      for (const [index, item] of value.entries()) {
        if (typeof item === 'string' && NETWORK_URL_PATTERN.test(item)) {
          urls.push({ propertyIndex: index + 1, propertyName, url: item });
        }
      }
    }

    return urls;
  }

  private generateImageLink(params: NetworkImageDownloaderGenerateImageLinkParams): string {
    const {
      attachmentFile,
      link,
      noteFile
    } = params;

    // A blank alt is passed as `undefined` so the plugin's own display-text handling applies, exactly as it does for a pasted attachment.
    const alias = link.alt.trim() ? link.alt : undefined;

    // Issue #50: going through `app.fileManager.generateMarkdownLink` is what honors the vault's "New link format" and "Use Wikilinks"
    // settings, applies the plugin's own patch, and escapes the destination. Obsidian does not add the embed prefix itself, so the caller
    // has to - otherwise the image would turn into a plain link. Another plugin patching the same method may already return an embed,
    // which must not be prefixed twice.
    const markdownLink = this.app.fileManager.generateMarkdownLink(attachmentFile, noteFile.path, undefined, alias);
    return hasEmbedSyntax(markdownLink) ? markdownLink : `!${markdownLink}`;
  }

  private sanitizeFileName(name: string): string {
    const specialCharactersRegExp = this.pluginSettingsComponent.settings.specialCharactersRegExp;
    let sanitized = name.replace(specialCharactersRegExp, () => this.pluginSettingsComponent.settings.specialCharactersReplacement);
    sanitized = sanitized.replaceAll(/[/\\:*?"<>|]/gu, '_');
    sanitized = sanitized.replaceAll(/\s+/gu, ' ').trim();
    return sanitized || 'image';
  }
}

function getMimeType(contentType: string): string {
  return ensureNonNullable(contentType.split(';', 1)[0]).trim().toLowerCase();
}

/**
 * Puts the link in place of the URL, but only where the property still holds that URL: the user, or another plugin,
 * may have changed it while the download ran.
 *
 * @param frontmatter - The note's properties, as `processFrontMatter` hands them over.
 * @param replacement - The URL, where it was, and its link.
 */
function replacePropertyUrl(frontmatter: Record<string, unknown>, replacement: PropertyImageReplacement): void {
  const value = frontmatter[replacement.propertyName];
  if (replacement.propertyIndex === null) {
    if (value === replacement.url) {
      frontmatter[replacement.propertyName] = replacement.link;
    }
    return;
  }

  const index = replacement.propertyIndex - 1;
  if (Array.isArray(value) && value[index] === replacement.url) {
    value[index] = replacement.link;
  }
}
