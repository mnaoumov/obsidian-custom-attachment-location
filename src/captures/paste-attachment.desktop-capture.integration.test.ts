/**
 * @file
 *
 * Records the README's hero film: a screenshot pasted into a note lands in a folder of its own beside the note,
 * named after the note, and follows the note when it is renamed.
 *
 * It writes PNG frames and a manifest into `demo-films/paste-attachment/` through `startFilm()`, and
 * `npm run capture:films` then encodes them into `images/films/` with `encode-demo-films`. The frames are ignored by
 * git; the GIF, the MP4 and the poster are committed.
 *
 * **The paste is a real one**: a `paste` event carrying image data with no file path, dispatched on the editor, so
 * Obsidian's own paste handler saves the image and writes the embed at the caret, and the plugin decides where and
 * under what name. Nothing is written to a path this suite chose.
 *
 * **The film ends on the frame it began with**, so the GIF does not jump when it repeats: the last step deletes the
 * attachment folder, renames the note back, puts its text back, and opens it in a fresh tab, since a tab's history
 * would light its back arrow. `encode-demo-films --loop=fail` refuses the film otherwise.
 *
 * Excluded from `npm run test:integration` by its file name, and routed by file to the `capture-films:desktop`
 * project in `scripts/vitest-config.ts`.
 */

import { startFilm } from '@mnaoumov/obsidian-dev-toolkit/demo-films/film-recorder';
import { join } from 'node:path';
import process from 'node:process';
import {
  applyObsidianTheme,
  captureObsidianScreenshot,
  evalInObsidian,
  readPngDimensions
} from 'obsidian-integration-testing';
import { getTemporaryVault } from 'obsidian-integration-testing/vitest-global-setup-plugin';
import sharp from 'sharp';
import {
  beforeAll,
  describe,
  expect,
  it
} from 'vitest';

import {
  ADVANCED_RENAME_AND_DELETE_HANDLER_PLUGIN_ID,
  ADVANCED_RENAME_AND_DELETE_HANDLER_SEEDED_SETTINGS
} from '../../scripts/helpers/advanced-rename-and-delete-handler-seed.ts';

/**
 * A CodeMirror view, reduced to its content element.
 */
interface CodeMirrorViewWithContentDom {
  readonly contentDOM?: HTMLElement;
}

/**
 * A file-explorer row, reduced to the collapse toggle.
 */
interface CollapsibleFileItem {
  readonly collapsed?: boolean;
  readonly setCollapsed?: (this: void, isCollapsed: boolean) => Promise<void>;
}

/**
 * An editor, reduced to its CodeMirror view.
 */
interface EditorWithCodeMirror {
  readonly cm?: CodeMirrorViewWithContentDom;
}

/**
 * The file-explorer view, reduced to its rows.
 */
interface FileExplorerView {
  readonly fileItems: Record<string, CollapsibleFileItem>;
}

/**
 * A markdown view, reduced to the editor's content element.
 */
interface MarkdownViewWithContentDom {
  readonly editor?: EditorWithCodeMirror;
}

/**
 * The `moment` Obsidian exposes, reduced to its clock hook. Every `moment()` with no argument reads the time through
 * `moment.now`, so replacing it moves the clock the `{{date}}` token sees and nothing else.
 */
interface MomentClock {
  // eslint-disable-next-line typescript-dev-toolkit/readonly-interface-members -- This member is reassigned by settings editors or mutable test fixtures.
  now: (this: void) => number;
}

/**
 * `window`, reduced to the `moment` global Obsidian puts on it.
 */
interface MomentClockWindow {
  readonly moment: MomentClock;
}

const PLUGIN_ID = 'obsidian-custom-attachment-location';

/**
 * The README film shape: 1200x720 CSS pixels, shown at width 600.
 */
const WIDTH_IN_PIXELS = 1200;
const HEIGHT_IN_PIXELS = 720;

const FILMS_DIRECTORY = join(process.cwd(), 'demo-films');
const FILM_NAME = 'paste-attachment';

const NOTE_FOLDER = 'Meetings';
const NOTE_NAME = 'Kickoff meeting';
const NOTE_PATH = `${NOTE_FOLDER}/${NOTE_NAME}.md`;
const RENAMED_NOTE_NAME = 'Kickoff meeting 2026';
const RENAMED_NOTE_PATH = `${NOTE_FOLDER}/${RENAMED_NOTE_NAME}.md`;
const NOTE_CONTENT = 'Notes from the kickoff.\n\nThe agreed timeline:\n\n';
const ATTACHMENTS_FOLDER = `${NOTE_FOLDER}/assets`;

/**
 * The moment the capture pretends it is, in the device's local time, so the `{{date}}` part of the name is the same
 * on every capture.
 */
const CAPTURE_NOW_LOCAL_ISO = '2026-08-15T12:00:00';
const CAPTURE_DAY = '20260815';

/**
 * A render settle: a wait can say the state behind a frame has arrived, never that its pixels have.
 */
const SETTLE_DELAY_IN_MILLISECONDS = 1200;

beforeAll(async () => {
  const vault = getTemporaryVault();

  vault.populate({
    // Renames are the handler's to carry out, and its seed leaves them off. This vault belongs to the capture alone,
    // so its record is written outright, with the note's attachment folder and files following a rename.
    [`.obsidian/plugins/${ADVANCED_RENAME_AND_DELETE_HANDLER_PLUGIN_ID}/data.json`]: JSON.stringify({
      ...ADVANCED_RENAME_AND_DELETE_HANDLER_SEEDED_SETTINGS,
      shouldHandleRenames: true,
      shouldRenameAttachmentFiles: true,
      shouldRenameAttachmentFolder: true
    }),
    [`.obsidian/plugins/${PLUGIN_ID}/data.json`]: JSON.stringify({
      attachmentFolderPath: './assets/{{noteFileName}}',
      attachmentRenameMode: 'All',
      generatedAttachmentFileName: '{{noteFileName}}-{{date:{momentJsFormat:\'YYYYMMDD\'}}}',
      shouldFollowObsidianAttachmentLocation: false
    }),
    [`${NOTE_FOLDER}/Retrospective.md`]: 'What went well, what did not.\n',
    [NOTE_PATH]: NOTE_CONTENT
  });
  await vault.syncToDevice();

  await applyObsidianTheme({ theme: 'dark', vaultPath: vaultPath() });

  await evalInObsidian({
    async callback({ app, captureNowLocalIso, lib: { waitUntil }, notePath }) {
      const capturedNowInMilliseconds = new Date(captureNowLocalIso).getTime();
      const momentClockWindow: unknown = window;
      (momentClockWindow as MomentClockWindow).moment.now = (): number => capturedNowInMilliseconds;

      await waitUntil({
        message: 'the staged note to appear in the vault',
        predicate: () => Boolean(app.vault.getFileByPath(notePath)),
        timeoutInMilliseconds: 20_000
      });

      // Where the file landed is the story, so the file explorer stays open in every frame.
      app.workspace.leftSplit.expand();
      app.workspace.rightSplit.collapse();
      const fileExplorerLeaf = app.workspace.getLeavesOfType('file-explorer')[0];
      if (fileExplorerLeaf) {
        await app.workspace.revealLeaf(fileExplorerLeaf);
      }
    },
    input: { captureNowLocalIso: CAPTURE_NOW_LOCAL_ISO, notePath: NOTE_PATH },
    vaultPath: vaultPath()
  });
});

describe('desktop demo film', () => {
  it('paste-attachment - a pasted screenshot goes beside its note, and follows a rename', async () => {
    await resetNote();

    const film = await startFilm({ filmsFolder: FILMS_DIRECTORY, name: FILM_NAME, theme: 'dark' });

    await film.shot(await shoot(), { caption: 'Paste a screenshot into a note', hold: 1.5 });

    const savedPath = await pasteImage();
    expect(savedPath).toBe(`${ATTACHMENTS_FOLDER}/${NOTE_NAME}/${NOTE_NAME}-${CAPTURE_DAY}.png`);
    await film.shot(await shoot(), { caption: 'It lands in a folder beside the note, named after it', hold: 2.5 });

    const renamedAttachmentFolder = `${ATTACHMENTS_FOLDER}/${RENAMED_NOTE_NAME}`;
    const renamedPaths = await renameNote(NOTE_PATH, RENAMED_NOTE_PATH, renamedAttachmentFolder);
    expect(renamedPaths.filter((path) => path.startsWith(`${renamedAttachmentFolder}/`))).toHaveLength(1);
    await openNote(RENAMED_NOTE_PATH, false);
    await film.shot(await shoot(), { caption: 'Rename the note, and its attachment folder follows', hold: 2.5 });

    await resetNote();
    await film.shot(await shoot(), { caption: 'Paste a screenshot into a note', hold: 0.5 });

    const manifest = await film.finish();
    expect(manifest.frames).toHaveLength(4);
  });
});

/**
 * Builds the image the paste carries: a flat placeholder screenshot, big enough to read in the frame.
 *
 * @returns The PNG's bytes.
 */
async function buildScreenshotImage(): Promise<Uint8Array> {
  // Drawn as shapes rather than text: sharp renders SVG text through whatever fonts the host has.
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="480" height="270">
    <rect width="480" height="270" rx="10" fill="#f4f5f8"/>
    <rect width="480" height="34" rx="10" fill="#5a76b4"/>
    <rect y="24" width="480" height="10" fill="#5a76b4"/>
    <circle cx="20" cy="17" r="5" fill="#f4f5f8" opacity="0.85"/>
    <circle cx="38" cy="17" r="5" fill="#f4f5f8" opacity="0.55"/>
    <circle cx="56" cy="17" r="5" fill="#f4f5f8" opacity="0.35"/>
    <rect x="24" y="64" width="300" height="14" rx="7" fill="#c3c9d6"/>
    <rect x="24" y="96" width="432" height="10" rx="5" fill="#d8dce5"/>
    <rect x="24" y="120" width="400" height="10" rx="5" fill="#d8dce5"/>
    <rect x="24" y="144" width="360" height="10" rx="5" fill="#d8dce5"/>
    <rect x="24" y="180" width="200" height="60" rx="8" fill="#e3e7ef"/>
    <rect x="244" y="180" width="212" height="60" rx="8" fill="#e3e7ef"/>
  </svg>`;

  return await sharp(Buffer.from(svg)).png().toBuffer();
}

/**
 * Opens a note, expands every folder of the file explorer, and parks the caret at the end of the note.
 *
 * @param notePath - The note to open.
 * @param isFreshTab - Whether to open it in a new tab and close every other one, so no tab history shows.
 */
async function openNote(notePath: string, isFreshTab: boolean): Promise<void> {
  await evalInObsidian({
    async callback({ app, isFreshTab: shouldOpenFreshTab, lib: { waitUntil }, notePath: path, settleDelayInMilliseconds }) {
      const file = app.vault.getFileByPath(path);
      if (!file) {
        throw new Error(`Note is missing from the vault: ${path}`);
      }

      const oldLeaves = shouldOpenFreshTab ? app.workspace.getLeavesOfType('markdown') : [];
      const leaf = app.workspace.getLeaf(shouldOpenFreshTab ? 'tab' : false);
      await leaf.openFile(file, { active: true, state: { mode: 'source', source: false } });
      for (const oldLeaf of oldLeaves) {
        if (oldLeaf !== leaf) {
          oldLeaf.detach();
        }
      }

      await waitUntil({
        message: 'the note to render',
        predicate: () => app.workspace.activeEditor?.file?.path === path,
        timeoutInMilliseconds: 20_000
      });

      // A folder the tree has not expanded is a folder the reader cannot see. Expanded on every shot, because each
      // paste and rename creates folders that arrive collapsed.
      const fileExplorerLeaf = app.workspace.getLeavesOfType('file-explorer')[0];
      if (fileExplorerLeaf) {
        const view: unknown = fileExplorerLeaf.view;
        for (const item of Object.values((view as FileExplorerView).fileItems)) {
          if (item.collapsed === true) {
            await item.setCollapsed?.(false);
          }
        }
      }

      // A notice is about the step before, such as the startup one or the handler's link count, never about the
      // frame, and a frame that still shows it differs from the next run's first frame.
      for (const notice of document.querySelectorAll('.notice')) {
        notice.remove();
      }

      const editor = app.workspace.activeEditor?.editor;
      if (editor) {
        const lastLine = editor.lastLine();
        editor.setCursor({ ch: editor.getLine(lastLine).length, line: lastLine });
        editor.focus();
      }

      await sleep(settleDelayInMilliseconds);
    },
    input: { isFreshTab, notePath, settleDelayInMilliseconds: SETTLE_DELAY_IN_MILLISECONDS },
    vaultPath: vaultPath()
  });
}

/**
 * Pastes the placeholder screenshot at the caret, the way a clipboard image arrives: image data with no file path.
 *
 * @returns The path the attachment was saved to.
 */
async function pasteImage(): Promise<string> {
  const savedPath = await evalInObsidian({
    async callback({ app, attachmentsFolder, lib: { waitUntil }, pngBytes, settleDelayInMilliseconds }) {
      const viewUnknown: unknown = app.workspace.activeEditor;
      const contentDom = (viewUnknown as MarkdownViewWithContentDom | null)?.editor?.cm?.contentDOM;
      if (!contentDom) {
        throw new Error('The note has no editor to paste into.');
      }

      contentDom.focus();
      const file = new File([Uint8Array.from(pngBytes)], 'image.png', { type: 'image/png' });
      const dataTransfer = new DataTransfer();
      dataTransfer.items.add(file);
      contentDom.dispatchEvent(new ClipboardEvent('paste', { bubbles: true, cancelable: true, clipboardData: dataTransfer }));

      let path = '';
      await waitUntil({
        message: 'the pasted image to be saved and embedded',
        predicate: () => {
          path = app.vault.getFiles().find((vaultFile) => vaultFile.path.startsWith(`${attachmentsFolder}/`))?.path ?? '';
          return path !== '' && (app.workspace.activeEditor?.editor?.getValue().includes('![') ?? false);
        },
        timeoutInMilliseconds: 20_000
      });

      await sleep(settleDelayInMilliseconds);
      return path;
    },
    input: { attachmentsFolder: ATTACHMENTS_FOLDER, pngBytes: [...(await buildScreenshotImage())], settleDelayInMilliseconds: SETTLE_DELAY_IN_MILLISECONDS },
    vaultPath: vaultPath()
  });

  await openNote(NOTE_PATH, false);
  return savedPath;
}

/**
 * Renames a note through the Obsidian API, the way the file explorer does.
 *
 * @param fromPath - The note's path.
 * @param toPath - Its new path.
 * @param expectedAttachmentFolder - The folder the attachment is expected in once it has followed the note.
 * @returns Every file path in the vault afterwards.
 */
async function renameNote(fromPath: string, toPath: string, expectedAttachmentFolder: string): Promise<string[]> {
  return await evalInObsidian({
    async callback({ app, expectedAttachmentFolder: attachmentFolder, fromPath: from, settleDelayInMilliseconds, toPath: to }) {
      const RENAME_TIMEOUT_IN_MILLISECONDS = 20_000;
      const POLL_DELAY_IN_MILLISECONDS = 200;

      const file = app.vault.getFileByPath(from);
      if (!file) {
        throw new Error(`Note is missing from the vault: ${from}`);
      }

      await app.fileManager.renameFile(file, to);

      // The handler moves the attachments after the note's own rename, so the wait is for the attachment. On a
      // timeout the paths go back to the assertion, which names what is there instead.
      const deadline = Date.now() + RENAME_TIMEOUT_IN_MILLISECONDS;
      while (Date.now() < deadline && !(app.vault.getFileByPath(to) && app.vault.getFiles().some((vaultFile) => vaultFile.path.startsWith(`${attachmentFolder}/`)))) {
        await sleep(POLL_DELAY_IN_MILLISECONDS);
      }

      await sleep(settleDelayInMilliseconds);
      return app.vault.getFiles().map((vaultFile) => vaultFile.path);
    },
    input: { expectedAttachmentFolder, fromPath, settleDelayInMilliseconds: SETTLE_DELAY_IN_MILLISECONDS, toPath },
    vaultPath: vaultPath()
  });
}

/**
 * Puts the vault back as the film begins: no attachment folder, the note under its first name with its first text,
 * open alone in a fresh tab.
 */
async function resetNote(): Promise<void> {
  await evalInObsidian({
    async callback({ app, attachmentsFolder, lib: { waitUntil }, noteContent, notePath, renamedNotePath }) {
      const attachments = app.vault.getFolderByPath(attachmentsFolder);
      if (attachments) {
        await app.vault.delete(attachments, true);
      }

      const renamed = app.vault.getFileByPath(renamedNotePath);
      if (renamed) {
        // Through the vault, not the file manager: nothing is left for the handler to move.
        await app.vault.rename(renamed, notePath);
      }

      const note = app.vault.getFileByPath(notePath);
      if (!note) {
        throw new Error(`Note is missing from the vault: ${notePath}`);
      }

      await app.vault.modify(note, noteContent);
      await waitUntil({
        message: 'the vault to be back at its first state',
        predicate: () => app.vault.getFolderByPath(attachmentsFolder) === null,
        timeoutInMilliseconds: 20_000
      });
    },
    input: { attachmentsFolder: ATTACHMENTS_FOLDER, noteContent: NOTE_CONTENT, notePath: NOTE_PATH, renamedNotePath: RENAMED_NOTE_PATH },
    vaultPath: vaultPath()
  });

  await openNote(NOTE_PATH, true);
}

async function shoot(): Promise<Uint8Array> {
  const bytes = await captureObsidianScreenshot({
    heightInPixels: HEIGHT_IN_PIXELS,
    vaultPath: vaultPath(),
    widthInPixels: WIDTH_IN_PIXELS
  });

  expect(readPngDimensions(bytes)).toStrictEqual({
    heightInPixels: HEIGHT_IN_PIXELS,
    widthInPixels: WIDTH_IN_PIXELS
  });

  return bytes;
}

function vaultPath(): string {
  return getTemporaryVault().path;
}
