import { evalInObsidian } from 'obsidian-integration-testing';
import {
  describe,
  expect,
  it
} from 'vitest';

/*
 * End-to-end coverage for how the release notes reach a user: in the update notice, with no window over the workspace
 * until `What's new` is clicked. A `data.json` with an empty version is what a settings reset leaves behind (issue
 * #115), and its owner is told to check the settings.
 */

const PLUGIN_ID = 'obsidian-custom-attachment-location';
const PLUGIN_NAME = 'Custom Attachment Location';
// Under the transport's ~30s per-closure cap. The library waits two seconds before it shows the batched notice.
const WAIT_TIMEOUT_IN_MILLISECONDS = 8000;

interface ReleaseNotesResult {
  readonly headings: string[];
  readonly modalCountBeforeClick: number;
  readonly storedVersion: unknown;
  readonly text: string;
}

describe('Release notes', () => {
  it.each([
    { expectedHeadings: ['17.7.0'], title: 'after a settings reset, which leaves the version empty', version: '' },
    { expectedHeadings: ['17.7.0', '11.0.0', '10.0.0', '9.16.0'], title: 'after an update from an old version', version: '9.2.0' }
  ])('are announced in the update notice and open only on request, $title', async ({ expectedHeadings, version }) => {
    const result = await evalInObsidian({
      async callback({ app, lib: { waitUntil }, pluginId, pluginName, version: seededVersion, waitTimeoutInMilliseconds }): Promise<ReleaseNotesResult> {
        const adapter = app.vault.adapter;
        const dataPath = `${app.vault.configDir}/plugins/${pluginId}/data.json`;
        const originalData = await adapter.read(dataPath);

        function findWhatsNewButton(): HTMLButtonElement | null {
          // The notice the previous case clicked keeps its button while it fades out, and would open that case's notes.
          const noticeEl = [...activeDocument.querySelectorAll<HTMLElement>('.notice:not(.is-closing)')].find((element) => element.textContent.includes(`${pluginName} updated to`));
          return [...(noticeEl?.querySelectorAll('button') ?? [])].find((buttonEl) => buttonEl.textContent === 'What\'s new') ?? null;
        }

        function findModalEl(): HTMLElement | null {
          return [...activeDocument.querySelectorAll<HTMLElement>('.modal-container')]
            .find((element) => element.querySelector('.modal-title')?.textContent === `${pluginName} release notes`) ?? null;
        }

        try {
          await app.plugins.disablePlugin(pluginId);
          await adapter.write(dataPath, JSON.stringify({ version: seededVersion }));
          await app.plugins.enablePlugin(pluginId);
          await waitUntil({
            message: 'the update notice never offered the release notes',
            predicate: () => findWhatsNewButton() !== null,
            timeoutInMilliseconds: waitTimeoutInMilliseconds
          });
          const modalCountBeforeClick = activeDocument.querySelectorAll('.modal-container').length;

          findWhatsNewButton()?.click();
          await waitUntil({
            message: 'the release notes never opened',
            predicate: () => findModalEl() !== null,
            timeoutInMilliseconds: waitTimeoutInMilliseconds
          });
          const modalEl = findModalEl();
          const headings = Array.from(modalEl?.querySelectorAll('h3, summary') ?? [], (element) => element.textContent);
          const text = modalEl?.textContent ?? '';
          modalEl?.querySelector<HTMLElement>('button.mod-cta')?.click();
          await waitUntil({
            message: 'the release notes never closed',
            predicate: () => findModalEl() === null,
            timeoutInMilliseconds: waitTimeoutInMilliseconds
          });

          const { version: storedVersion } = JSON.parse(await adapter.read(dataPath)) as Record<string, unknown>;
          return { headings, modalCountBeforeClick, storedVersion, text };
        } finally {
          // Every later suite shares this instance, so its settings and a live plugin are restored.
          await app.plugins.disablePlugin(pluginId);
          await adapter.write(dataPath, originalData);
          await app.plugins.enablePlugin(pluginId);
        }
      },
      input: { pluginId: PLUGIN_ID, pluginName: PLUGIN_NAME, version, waitTimeoutInMilliseconds: WAIT_TIMEOUT_IN_MILLISECONDS }
    });

    expect(result.modalCountBeforeClick).toBe(0);
    expect(result.headings).toEqual(expectedHeadings);
    expect(result.text).toContain('Your settings may have been reset to their defaults. Please check them.');
    expect(result.storedVersion).toMatch(/^\d+\.\d+\.\d+$/);
  });
});
