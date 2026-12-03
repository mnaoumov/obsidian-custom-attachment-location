import { BULK_OPERATION_LOCK_FILE_NAME } from '@mnaoumov/obsidian-lib/bulk-operation';
import { execFileSync } from 'node:child_process';
import {
  existsSync,
  mkdirSync
} from 'node:fs';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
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
 * `Commit bulk operations to git` end to end, against a vault that is a git repository: one run of `Move attachment
 * to proper folder` lands as `chore: before OP<n>` (everything that was pending) plus `OP<n>: <summary>` (the move
 * alone), and reverting that one commit puts the vault back.
 *
 * The suite makes the shared temporary vault a repository for its own lifetime and removes `.git` again afterwards.
 * The configuration folder is ignored, as it is in most real vault repositories, so the workspace file Obsidian
 * rewrites on its own schedule cannot land in the operation's commit and conflict with the revert.
 *
 * The revert is run with the system `git` here rather than through `Undo a bulk operation...`, whose picker would
 * need a pointer-driven suggester; the command is checked to be offered, and it runs the same `git revert --no-edit`
 * after committing whatever is pending, which this suite does too.
 *
 * The suite's own git calls run in the test process, never inside Obsidian. A blocking call there stalls the
 * renderer while git rewrites `.git`, and on Windows Obsidian's file watcher then drops the events for the files a
 * revert puts back, so the vault never sees them; an asynchronous one can outlast the transport's cap per closure.
 */

const PLUGIN_ID = 'obsidian-custom-attachment-location';
const MOVE_COMMAND_ID = `${PLUGIN_ID}:move-attachment-to-proper-folder`;
const UNDO_COMMAND_ID = `${PLUGIN_ID}:undo-bulk-operation`;
// The setup closure waits twice, and every closure stays under the transport's 30s cap.
const SETUP_WAIT_TIMEOUT_IN_MILLISECONDS = 10_000;
const REVERT_WAIT_TIMEOUT_IN_MILLISECONDS = 20_000;
// Only a guard against a run that never ends: the wait follows the run's own lock, because the run calls git several
// times, and on a loaded machine each call can take seconds.
const RUN_TIMEOUT_IN_MILLISECONDS = 180_000;
const RUN_POLL_INTERVAL_IN_MILLISECONDS = 200;
// The guard above has to expire before the test does, so a run that never ends is reported by name.
const TEST_TIMEOUT_IN_MILLISECONDS = 240_000;

interface RevertResult {
  readonly isAttachmentBack: boolean;
  readonly isMovedCopyGone: boolean;
  readonly noteContent: string;
}

interface RunResult {
  readonly attachmentPath: string;
  readonly isUndoCommandOffered: boolean;
  readonly noteContentBefore: string;
  readonly notePath: string;
  readonly settingsFound: boolean;
}

const vaultPath = getTemporaryVault().path;

function git(...gitArguments: string[]): string {
  return execFileSync('git', gitArguments, { cwd: vaultPath, encoding: 'utf-8' }).trim();
}

/**
 * Waits for the run to end and returns its commit.
 *
 * The run holds its lock file in the git directory from before its first commit until after its last one, so the
 * wait ends when the lock has gone and the commit is there, however long the machine takes.
 *
 * @returns The commit's sha.
 */
async function waitForOperationCommit(): Promise<string> {
  const lockPath = join(vaultPath, '.git', BULK_OPERATION_LOCK_FILE_NAME);
  const start = performance.now();
  let hasRunStarted = false;
  while (performance.now() - start < RUN_TIMEOUT_IN_MILLISECONDS) {
    if (existsSync(lockPath)) {
      hasRunStarted = true;
    } else {
      // A quick run may have come and gone before the first look, so the commit counts on its own.
      // `--all` keeps `git log` from failing before the repository's first commit.
      const sha = git('log', '--all', '--format=%H', '-1', '--grep=^OP[0-9]+: ', '--extended-regexp');
      if (sha) {
        return sha;
      }

      if (hasRunStarted) {
        throw new Error('The run ended without an OP commit');
      }
    }

    await delay(RUN_POLL_INTERVAL_IN_MILLISECONDS);
  }

  throw new Error(`The run ${hasRunStarted ? 'did not end' : 'never took its lock'} within ${String(RUN_TIMEOUT_IN_MILLISECONDS)} ms`);
}

describe('Commit bulk operations to git', () => {
  beforeAll(async () => {
    git('init', '--quiet');
    git('config', 'user.name', 'Integration Test');
    git('config', 'user.email', 'integration-test@example.com');
    // A machine-wide signing setting would make every commit wait for a key nobody can unlock here.
    // cspell:ignore gpgsign
    git('config', 'commit.gpgsign', 'false');
    // A machine-wide `core.autocrlf` would rewrite line endings when the revert checks the note out again.
    git('config', 'core.autocrlf', 'false');
    // Hooks from the machine's global config must not decide whether the suite's commits land.
    const hooksPath = join(vaultPath, '.git', 'test-hooks');
    mkdirSync(hooksPath);
    git('config', 'core.hooksPath', hooksPath);
    await evalInObsidian({
      async callback({ app }): Promise<void> {
        await app.vault.adapter.write('.gitignore', `${app.vault.configDir}/\n`);
      },
      vaultPath
    });
  }, 60_000);

  afterAll(async () => {
    await evalInObsidian({
      async callback({ app, findPluginSettingsComponent: findSettingsComponent, pluginId }): Promise<void> {
        interface Settings {
          // eslint-disable-next-line typescript-dev-toolkit/readonly-interface-members -- This member is reassigned by settings editors or mutable test fixtures.
          shouldCommitBulkOperations: boolean;
        }

        function isSettings(value: unknown): value is Settings {
          return typeof value === 'object' && value !== null && typeof (value as Partial<Settings>).shouldCommitBulkOperations === 'boolean';
        }

        await findSettingsComponent(app.plugins.getPlugin(pluginId), isSettings)?.editAndSave((settings) => {
          settings.shouldCommitBulkOperations = false;
        });
        await app.vault.adapter.rmdir('.git', true);
        await app.vault.adapter.remove('.gitignore');
      },
      input: { findPluginSettingsComponent, pluginId: PLUGIN_ID },
      vaultPath
    });
  }, 60_000);

  it('records one run as its own commit, and reverting that commit puts the vault back', async () => {
    const run = await evalInObsidian({
      async callback({
        app,
        findPluginSettingsComponent: findSettingsComponent,
        lib: { waitUntil },
        moveCommandId,
        pluginId,
        undoCommandId,
        waitTimeoutInMilliseconds
      }): Promise<RunResult> {
        interface AvailabilityCheckableCommand {
          // eslint-disable-next-line typescript-dev-toolkit/no-undefined-return-type -- Mirrors Obsidian Command.checkCallback.
          readonly checkCallback?: (isChecking: boolean) => boolean | undefined;
        }

        interface Settings {
          // eslint-disable-next-line typescript-dev-toolkit/readonly-interface-members -- This member is reassigned by settings editors or mutable test fixtures.
          shouldCommitBulkOperations: boolean;
        }

        function isSettings(value: unknown): value is Settings {
          return typeof value === 'object' && value !== null && typeof (value as Partial<Settings>).shouldCommitBulkOperations === 'boolean';
        }

        const settingsComponent = findSettingsComponent(app.plugins.getPlugin(pluginId), isSettings);
        if (!settingsComponent) {
          return { attachmentPath: '', isUndoCommandOffered: false, noteContentBefore: '', notePath: '', settingsFound: false };
        }

        const stamp = `${Date.now().toString()}-${Math.floor(performance.now()).toString()}`;
        const attachmentPath = `stray-${stamp}/pic-${stamp}.png`;
        const notePath = `bulk-op-note-${stamp}.md`;
        const noteContentBefore = `![[${attachmentPath}]]\n`;

        await app.vault.createFolder(`stray-${stamp}`);
        const attachmentFile = await app.vault.createBinary(attachmentPath, new ArrayBuffer(4));
        await app.vault.create(notePath, noteContentBefore);
        await waitUntil({
          message: 'the staged embed was not indexed',
          predicate: () => app.metadataCache.getBacklinksForFile(attachmentFile).keys().length > 0,
          timeoutInMilliseconds: waitTimeoutInMilliseconds
        });

        await settingsComponent.editAndSave((settings) => {
          settings.shouldCommitBulkOperations = true;
        });

        const undoCommandUnknown: unknown = app.commands.commands[undoCommandId];
        const isUndoCommandOffered = (undoCommandUnknown as AvailabilityCheckableCommand | undefined)?.checkCallback?.(true) === true;

        // The palette command acts on the ACTIVE file, and `openFile` resolves before the switch lands.
        await app.workspace.getLeaf(false).openFile(attachmentFile);
        await waitUntil({
          message: 'the attachment did not become the active file',
          predicate: () => app.workspace.getActiveFile()?.path === attachmentPath,
          timeoutInMilliseconds: waitTimeoutInMilliseconds
        });
        app.commands.executeCommandById(moveCommandId);

        return { attachmentPath, isUndoCommandOffered, noteContentBefore, notePath, settingsFound: true };
      },
      input: {
        findPluginSettingsComponent,
        moveCommandId: MOVE_COMMAND_ID,
        pluginId: PLUGIN_ID,
        undoCommandId: UNDO_COMMAND_ID,
        waitTimeoutInMilliseconds: SETUP_WAIT_TIMEOUT_IN_MILLISECONDS
      },
      vaultPath
    });

    expect(run.settingsFound).toBe(true);
    expect(run.isUndoCommandOffered).toBe(true);

    const operationSha = await waitForOperationCommit();
    const subjects = git('log', '--format=%s').split('\n');
    const movedFolderPrefix = `assets/${run.notePath.replace(/\.md$/, '')}/`;
    const movedPaths = await evalInObsidian({
      callback({ app, prefix }): string[] {
        return app.vault.getFiles().map((file) => file.path).filter((path) => path.startsWith(prefix));
      },
      input: { prefix: movedFolderPrefix },
      vaultPath
    });
    // Without `--no-renames`, git reports the move's copy and delete as one rename and lists only the new path.
    const operationChangedPaths = git('show', '--name-only', '--no-renames', '--format=', operationSha)
      .split('\n')
      .filter((path) => path === run.notePath || path === run.attachmentPath || path.startsWith(movedFolderPrefix));

    // Two commits: what was pending, then the move alone, named after the command and its scope.
    const operationSubject = subjects[0] ?? '';
    const operationId = /^(?<operationId>OP\d+): /.exec(operationSubject)?.groups?.['operationId'] ?? '';
    expect(operationSubject).toBe(`${operationId}: Move attachments to proper folder in ${run.attachmentPath}`);
    expect(operationId).not.toBe('');
    expect(subjects[1]).toBe(`chore: before ${operationId}`);
    expect(movedPaths).toHaveLength(1);
    // The operation's commit holds the original's removal, the note's edit and the moved copy.
    expect([...operationChangedPaths].sort()).toEqual([run.attachmentPath, ...movedPaths, run.notePath].sort());

    // What `Undo a bulk operation...` does: commit what is pending, so the revert never meets local changes.
    if (git('status', '--porcelain') !== '') {
      git('add', '-A');
      git('commit', '--quiet', '-m', 'chore: before revert');
    }
    git('revert', '--no-edit', operationSha);

    const movedPath = movedPaths[0] ?? '';
    const reverted = await evalInObsidian({
      async callback({ app, attachmentPath, lib: { waitUntil }, movedPath: movedCopyPath, notePath, waitTimeoutInMilliseconds }): Promise<RevertResult> {
        await waitUntil({
          message: 'Obsidian did not pick up the reverted files',
          predicate: () => app.vault.getFileByPath(attachmentPath) !== null && app.vault.getFileByPath(movedCopyPath) === null,
          timeoutInMilliseconds: waitTimeoutInMilliseconds
        });

        return {
          isAttachmentBack: app.vault.getFileByPath(attachmentPath) !== null,
          isMovedCopyGone: app.vault.getFileByPath(movedCopyPath) === null,
          noteContent: await app.vault.adapter.read(notePath)
        };
      },
      input: { attachmentPath: run.attachmentPath, movedPath, notePath: run.notePath, waitTimeoutInMilliseconds: REVERT_WAIT_TIMEOUT_IN_MILLISECONDS },
      vaultPath
    });

    expect(git('log', '--format=%s', '-n', '1')).toBe(`Revert "${operationSubject}"`);
    expect(reverted.isAttachmentBack).toBe(true);
    expect(reverted.isMovedCopyGone).toBe(true);
    expect(reverted.noteContent).toBe(run.noteContentBefore);
    expect(git('status', '--porcelain', '--', run.attachmentPath, run.notePath, movedPath)).toBe('');
  }, TEST_TIMEOUT_IN_MILLISECONDS);
});
