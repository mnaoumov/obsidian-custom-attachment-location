import { evalInObsidian } from 'obsidian-integration-testing';
import { getTemporaryVault } from 'obsidian-integration-testing/vitest-global-setup-plugin';
import {
  describe,
  expect,
  it
} from 'vitest';

import { findPluginSettingsComponent } from '../../../scripts/helpers/plugin-settings-component-finder.ts';

interface ObsidianLibGlobal {
  readonly __obsidianLib?: Record<string, OperationQueueWrapper | undefined>;
}

/**
 * The `@mnaoumov/obsidian-lib` global operation queue, as seen from outside the library.
 *
 * Only the shape read here is modeled; the library does not export the type. Declared at module scope
 * because types are erased before the callback is serialized into Obsidian.
 */
interface OperationQueueState {
  readonly items?: readonly unknown[];
}

interface OperationQueueWrapper {
  readonly value?: OperationQueueState;
}

/*
 * End-to-end coverage for the first and third halves of issue #59: the `{{prompt}}` modal must
 * open with its input already focused and its default value pre-selected, so typing replaces the name
 * without a click first — and its heading must say what is actually being decided.
 *
 * The modal is driven through its real DOM (fill the input, click the OK button) rather than stubbed.
 * `document.activeElement` is asserted inside the live renderer, which is the only place the
 * focus is real — the unit test can only observe the `focus()` call, since the mock modal never
 * attaches its content to a document.
 *
 * Desktop-only: no Android emulator is available in this environment. The behavior is cross-platform,
 * so renaming this file to `*.cross-platform.integration.test.ts` lifts it to Android once one exists.
 */

interface PromptFocusResult {
  /**
   * What held the focus when the modal opened, for the assertion message.
   */
  readonly activeElementDescription: string;
  readonly heading: string;
  readonly isInputFocused: boolean;
  readonly savedPaths: readonly string[];
  readonly selectedText: string;
  readonly settingsFound: boolean;
  readonly value: string;
}

describe('The prompt token modal (issue #59)', () => {
  it('opens focused with the default value selected, names the rename, and saves what is typed', async () => {
    const result = await evalInObsidian({
      async callback({ app, findPluginSettingsComponent: findSettingsComponent, lib: { waitUntil } }): Promise<PromptFocusResult> {
        interface PromptSettings {
          // eslint-disable-next-line typescript-dev-toolkit/readonly-interface-members -- This member is reassigned by settings editors or mutable test fixtures.
          attachmentFolderPath: string;
          // eslint-disable-next-line typescript-dev-toolkit/readonly-interface-members -- This member is reassigned by settings editors or mutable test fixtures.
          attachmentRenameMode: string;
          // eslint-disable-next-line typescript-dev-toolkit/readonly-interface-members -- This member is reassigned by settings editors or mutable test fixtures.
          generatedAttachmentFileName: string;
        }

        /*
         * Together these declare ~25s — the modal and queue waits once, the abandon twice, plus two 500 ms
         * settles — under the transport's ~30s per-closure default. The project raises its command timeout
         * past that, but only as a backstop: a closure that spends it dies as a bare transport timeout
         * rather than as the unfocused modal this test exists to report.
         */
        // How long a cancelled `saveAttachment` is given to unwind before this gives up on it.
        const ABANDON_TIMEOUT_IN_MILLISECONDS = 3000;
        const MODAL_CLOSE_TIMEOUT_IN_MILLISECONDS = 1000;
        const PROMPT_MODAL_TIMEOUT_IN_MILLISECONDS = 8000;
        const QUEUE_DRAIN_POLL_IN_MILLISECONDS = 100;
        const QUEUE_DRAIN_TIMEOUT_IN_MILLISECONDS = 8000;

        const EMPTY_RESULT = {
          activeElementDescription: '',
          heading: '',
          isInputFocused: false,
          savedPaths: [],
          selectedText: '',
          value: ''
        };

        function isPromptSettings(value: unknown): value is PromptSettings {
          return typeof value === 'object' && value !== null
            && typeof (value as Record<string, unknown>)['attachmentRenameMode'] === 'string'
            && typeof (value as Record<string, unknown>)['generatedAttachmentFileName'] === 'string'
            && typeof (value as Record<string, unknown>)['attachmentFolderPath'] === 'string';
        }

        async function waitForPromptModal(): Promise<HTMLElement | null> {
          const deadline = Date.now() + PROMPT_MODAL_TIMEOUT_IN_MILLISECONDS;
          while (Date.now() < deadline) {
            // `addPluginCssClasses` marks the modal's `containerEl`, so the class is ON the
            // `.modal-container`, not on a descendant of it.
            const modalEl = document.querySelector<HTMLElement>('.modal-container.prompt-modal');
            /*
             * The OK button is built after the input, and the focus and selection are applied last of
             * all. Waiting for the focus ITSELF — rather than for the markup plus a fixed settle — is
             * what makes reading `activeElement` meaningful: a fixed sleep is a race that a loaded
             * machine loses, while this only ever returns early, never late. The assertion still holds
             * its meaning, because a modal that never focuses its input runs out the deadline below
             * and is reported exactly as the unfocused modal issue #59 is about.
             */
            const inputEl = modalEl?.querySelector('input');
            if (inputEl && modalEl?.querySelector('.ok-button')) {
              const isFocusedAndSelected = document.activeElement === inputEl
                && (inputEl.selectionEnd ?? 0) > (inputEl.selectionStart ?? 0);
              if (isFocusedAndSelected || Date.now() >= deadline - 100) {
                return modalEl;
              }
            }
            await sleep(100);
          }
          return null;
        }

        const foundSettingsComponent = findSettingsComponent(app.plugins.getPlugin('obsidian-custom-attachment-location'), isPromptSettings);
        if (!foundSettingsComponent) {
          return { ...EMPTY_RESULT, settingsFound: false };
        }

        // A narrowed `const` does not stay narrowed inside a function declaration below it.
        const settingsComponent: NonNullable<typeof foundSettingsComponent> = foundSettingsComponent;

        /*
         * These tests share one Obsidian instance with every other integration file. Snapshot the settings
         * and put them back — a leaked `{{prompt}}` template would block the next test behind a modal nobody
         * answers.
         */
        const originalSettings = {
          attachmentFolderPath: settingsComponent.settings.attachmentFolderPath,
          attachmentRenameMode: settingsComponent.settings.attachmentRenameMode,
          generatedAttachmentFileName: settingsComponent.settings.generatedAttachmentFileName
        };
        async function restoreSettings(): Promise<void> {
          await settingsComponent.editAndSave((settings) => {
            settings.attachmentFolderPath = originalSettings.attachmentFolderPath;
            settings.attachmentRenameMode = originalSettings.attachmentRenameMode;
            settings.generatedAttachmentFileName = originalSettings.generatedAttachmentFileName;
          });
        }

        const stamp = `${String(Date.now())}-${String(Math.floor(performance.now()))}`;
        await settingsComponent.editAndSave((settings) => {
          settings.attachmentRenameMode = 'All';
          settings.attachmentFolderPath = './';
          settings.generatedAttachmentFileName = '{{prompt}}';
        });

        const note = await app.vault.create(`prompt-note-${stamp}.md`, '');
        const leaf = app.workspace.getLeaf(false);
        await leaf.openFile(note);
        await app.workspace.revealLeaf(leaf);
        await sleep(500);

        /*
         * Creating and opening the note above queues the plugin's own create/open handling on
         * `@mnaoumov/obsidian-lib`'s GLOBAL operation queue, which runs one entry at a time. `saveAttachment`
         * below lands BEHIND those entries, and the prompt modal only opens once its entry starts —
         * so triggering while the queue is busy is what made the modal miss the wait below entirely,
         * reported (misleadingly) as the input not being focused.
         */
        async function waitForQueueToDrain(): Promise<void> {
          const queueState = (window as ObsidianLibGlobal).__obsidianLib?.['queue']?.value;
          const queueDeadline = Date.now() + QUEUE_DRAIN_TIMEOUT_IN_MILLISECONDS;
          while ((queueState?.items?.length ?? 0) > 0 && Date.now() < queueDeadline) {
            await sleep(QUEUE_DRAIN_POLL_IN_MILLISECONDS);
          }
        }
        await waitForQueueToDrain();

        const originalBaseName = `original-${stamp}`;
        /*
         * `saveAttachment` is the sink the plugin patches; it reaches the same `{{prompt}}` evaluation
         * a real paste does, without needing a synthetic clipboard event.
         */
        const savePromise = app.saveAttachment(originalBaseName, 'png', new ArrayBuffer(8));

        /*
         * Whatever happens from here on, the modal has to be ANSWERED and `savePromise` awaited before
         * this returns. `saveAttachment` is queued inside the plugin, and a modal left standing keeps
         * that queue entry pending forever — every later attachment operation, in this file and in
         * every file sharing this Obsidian instance, then waits behind it and times out. A whole run's
         * worth of unrelated suites failing in a row traces back to exactly this kind of early return.
         */
        async function abandon(): Promise<void> {
          // Its own close affordance, not its content buttons: cancelling is what resolves the queued
          // save, while clicking blindly would activate whatever the dialog happens to offer.
          for (const closeEl of document.querySelectorAll<HTMLElement>('.modal-container :is(.modal-close-button, .modal-header-button)')) {
            closeEl.click();
          }
          await Promise.race([savePromise.catch(() => undefined), sleep(ABANDON_TIMEOUT_IN_MILLISECONDS)]);
          await restoreSettings();
          await waitUntil({
            message: 'the abandoned prompt is gone',
            predicate: () => document.querySelector('.modal-container.prompt-modal') === null,
            timeoutInMilliseconds: MODAL_CLOSE_TIMEOUT_IN_MILLISECONDS
          });
        }

        const modalEl = await waitForPromptModal();
        if (!modalEl) {
          await abandon();
          return { ...EMPTY_RESULT, settingsFound: true };
        }

        const inputEl = modalEl.querySelector('input');
        if (!inputEl) {
          await abandon();
          return { ...EMPTY_RESULT, settingsFound: true };
        }

        // Issue #59 part 1: the caret must already be in the box, with the existing name selected.
        const isInputFocused = document.activeElement === inputEl;
        // What holds the focus instead, for the assertion message. A bare `false` cannot distinguish
        // "focus never applied" from "something else took it back".
        const activeElementDescription = `${document.activeElement?.tagName ?? 'none'}.${document.activeElement?.className ?? ''}`;

        const selectedText = inputEl.value.slice(inputEl.selectionStart ?? 0, inputEl.selectionEnd ?? 0);
        const value = inputEl.value;
        /*
         * Issue #59 part 3: the heading names the decision. The title is a fragment — the heading text
         * node, a `<br>`, then the template preview — and the first node is read because `textContent`
         * would run the two lines together, a `<br>` being no newline.
         */
        const heading = modalEl.querySelector('.modal-title')?.firstChild?.textContent ?? '';

        const typedBaseName = `typed-${stamp}`;
        inputEl.value = typedBaseName;
        inputEl.dispatchEvent(new Event('input', { bubbles: true }));
        modalEl.querySelector<HTMLElement>('.ok-button')?.click();

        await savePromise;
        await sleep(500);

        const savedPaths = app.vault.getFiles()
          .map((file) => file.path)
          .filter((path) => path.includes(stamp) && path.endsWith('.png'));

        leaf.detach();
        await restoreSettings();

        return {
          activeElementDescription,
          heading,
          isInputFocused,
          savedPaths,
          selectedText,
          settingsFound: true,
          value
        };
      },
      input: { findPluginSettingsComponent },
      vaultPath: getTemporaryVault().path
    });

    expect(result.settingsFound).toBe(true);
    expect(result.isInputFocused, `focus was on ${result.activeElementDescription}`).toBe(true);
    // The whole default value is selected, so the first keystroke replaces it.
    expect(result.selectedText).toBe(result.value);
    expect(result.value).toMatch(/^original-/);
    expect(result.heading).toBe('Rename attachment file');
    expect(result.savedPaths).toHaveLength(1);
    expect(result.savedPaths[0]).toMatch(/^typed-[\d-]+\.png$/);
  }, 120_000);
});
