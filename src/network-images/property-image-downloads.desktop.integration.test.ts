import type { Server } from 'node:http';

import { createServer } from 'node:http';
import { evalInObsidian } from 'obsidian-integration-testing';
import { getTemporaryVault } from 'obsidian-integration-testing/vitest-global-setup-plugin';
import {
  afterAll,
  beforeAll,
  describe,
  expect,
  it
} from 'vitest';

import { findPluginSettingsComponent } from '../../scripts/helpers/plugin-settings-component-finder.ts';

/*
 * End-to-end coverage for issue #112: `Download network images in current note` downloads the image URLs a note
 * holds in its properties, a single value and a list alike, names each file by the `Downloaded network image`
 * template with the property tokens, and writes a wikilink back in place of each URL.
 *
 * Two values must survive untouched: `source`, which the default exclusions leave alone, and `poster`, whose URL
 * answers with an HTML page, which the `image/*` check refuses. The final assertion reads core's own
 * `frontmatterLinks`, because a property link only counts when core resolves it.
 *
 * Everything is served from a local HTTP server so the test never depends on an external host.
 */

const PNG_BYTES = Buffer.from([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]);
const TEST_TIMEOUT_IN_MILLISECONDS = 120_000;

interface ProbeResult {
  readonly downloadedPaths: readonly string[];
  readonly frontmatter: Readonly<Record<string, unknown>>;
  readonly frontmatterLinkTargets: readonly string[];
  readonly settingsFound: boolean;
}

let baseUrl: string;
let server: Server;

beforeAll(async () => {
  server = createServer((request, response) => {
    if (request.url?.endsWith('.png')) {
      response.writeHead(200, { 'Content-Type': 'image/png' });
      response.end(PNG_BYTES);
      return;
    }

    response.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    response.end('<html><body>Not an image</body></html>');
  });

  await new Promise<void>((resolve) => {
    server.listen(0, '127.0.0.1', resolve);
  });

  const address = server.address();
  const port = typeof address === 'object' && address !== null ? address.port : 0;
  baseUrl = `http://127.0.0.1:${String(port)}`;
});

afterAll(async () => {
  await new Promise<void>((resolve) => {
    server.close(() => {
      resolve();
    });
  });
});

describe('Property image downloads (issue #112)', () => {
  it('should download property image URLs and replace each with a wikilink', async () => {
    const result = await evalInObsidian({
      async callback({
        app,
        baseUrl: url,
        findPluginSettingsComponent: findSettingsComponent,
        lib: { getVaultConfigOverride, useVaultConfig, waitUntil }
      }): Promise<ProbeResult> {
        interface PropertyImageSettings {
          // eslint-disable-next-line typescript-dev-toolkit/readonly-interface-members -- This member is reassigned by settings editors or mutable test fixtures.
          attachmentFolderPath: string;
          // eslint-disable-next-line typescript-dev-toolkit/readonly-interface-members -- This member is reassigned by settings editors or mutable test fixtures.
          downloadedNetworkImageAttachmentFileName: string;
          // eslint-disable-next-line typescript-dev-toolkit/readonly-interface-members -- This member is reassigned by settings editors or mutable test fixtures.
          propertyImageDownloadsMode: string;
        }

        function isPropertyImageSettings(value: unknown): value is PropertyImageSettings {
          if (typeof value !== 'object' || value === null) {
            return false;
          }
          const record = value as Record<string, unknown>;
          return typeof record['propertyImageDownloadsMode'] === 'string'
            && typeof record['downloadedNetworkImageAttachmentFileName'] === 'string'
            && typeof record['attachmentFolderPath'] === 'string';
        }

        const settingsComponent = findSettingsComponent(
          app.plugins.getPlugin('obsidian-custom-attachment-location'),
          isPropertyImageSettings
        );
        if (!settingsComponent) {
          return { downloadedPaths: [], frontmatter: {}, frontmatterLinkTargets: [], settingsFound: false };
        }

        // The temp vault is shared by every suite in this project, so each mutated setting is put back afterwards.
        const originalAttachmentFolderPath = settingsComponent.settings.attachmentFolderPath;
        const originalFileName = settingsComponent.settings.downloadedNetworkImageAttachmentFileName;
        const originalMode = settingsComponent.settings.propertyImageDownloadsMode;

        try {
          await settingsComponent.editAndSave((settings) => {
            settings.attachmentFolderPath = './assets';
            settings.downloadedNetworkImageAttachmentFileName = '{{propertyName}}{{propertyIndex}}';
            settings.propertyImageDownloadsMode = 'All properties';
          });

          // Absolute paths make the written links predictable whatever else the vault holds.
          await useVaultConfig({ values: { newLinkFormat: 'absolute', useMarkdownLinks: true } });

          const stamp = `${Date.now().toString()}-${Math.floor(performance.now()).toString()}`;
          const folderPath = `Clippings ${stamp}`;
          const notePath = `${folderPath}/movie.md`;

          await app.vault.createFolder(folderPath);
          const note = await app.vault.create(
            notePath,
            [
              '---',
              `cover: ${url}/images/cover-photo.png`,
              'gallery:',
              `  - ${url}/images/still-a.png`,
              `  - ${url}/images/still-b.png`,
              `source: ${url}/title/page.png`,
              `poster: ${url}/title/page.html`,
              '---',
              'Body'
            ].join('\n')
          );

          await app.workspace.getLeaf(false).openFile(note);
          await waitUntil({
            message: 'the staged note never became the active file',
            predicate: () => app.workspace.getActiveFile()?.path === note.path,
            timeoutInMilliseconds: 5000
          });

          app.commands.executeCommandById('obsidian-custom-attachment-location:download-network-images-in-file');

          // The download runs on the plugin's queue; the last write is the gallery's second item turning into a link.
          await waitUntil({
            message: 'the gallery URLs were never replaced with links',
            predicate: () => {
              const gallery: unknown = app.metadataCache.getFileCache(note)?.frontmatter?.['gallery'];
              return Array.isArray(gallery) && typeof gallery[1] === 'string' && gallery[1].startsWith('[[');
            },
            timeoutInMilliseconds: 15_000
          });

          const cache = app.metadataCache.getFileCache(note);
          const downloadedPaths = app.vault.getFiles()
            .map((file) => file.path)
            .filter((path) => path.startsWith(`${folderPath}/`) && path !== notePath)
            .sort();

          return {
            downloadedPaths,
            frontmatter: { ...cache?.frontmatter },
            frontmatterLinkTargets: (cache?.frontmatterLinks ?? []).map((link) => link.link).sort(),
            settingsFound: true
          };
        } finally {
          await settingsComponent.editAndSave((settings) => {
            settings.attachmentFolderPath = originalAttachmentFolderPath;
            settings.downloadedNetworkImageAttachmentFileName = originalFileName;
            settings.propertyImageDownloadsMode = originalMode;
          });
          await getVaultConfigOverride()?.restore();
        }
      },
      input: { baseUrl, findPluginSettingsComponent },
      vaultPath: getTemporaryVault().path
    });

    expect(result.settingsFound).toBe(true);

    // Three images, each named by its property and, in a list, its position.
    expect(result.downloadedPaths).toHaveLength(3);
    const [coverPath, galleryPath1, galleryPath2] = result.downloadedPaths;
    expect(coverPath).toMatch(/^Clippings .*\/assets\/cover\.png$/);
    expect(galleryPath1).toMatch(/^Clippings .*\/assets\/gallery1\.png$/);
    expect(galleryPath2).toMatch(/^Clippings .*\/assets\/gallery2\.png$/);

    // A plain wikilink, never an embed and never a Markdown link, even with `Use [[Wikilinks]]` off.
    expect(result.frontmatter['cover']).toBe(`[[${String(coverPath)}]]`);
    expect(result.frontmatter['gallery']).toStrictEqual([`[[${String(galleryPath1)}]]`, `[[${String(galleryPath2)}]]`]);

    // Excluded by default, and refused for not being an image.
    expect(result.frontmatter['source']).toBe(`${baseUrl}/title/page.png`);
    expect(result.frontmatter['poster']).toBe(`${baseUrl}/title/page.html`);

    // Core reads the written values as links to the downloaded files.
    expect(result.frontmatterLinkTargets).toStrictEqual([coverPath, galleryPath1, galleryPath2]);
  }, TEST_TIMEOUT_IN_MILLISECONDS);
});
