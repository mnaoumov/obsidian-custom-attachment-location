import type { ReleaseNotes } from '@mnaoumov/obsidian-lib/components/release-notes-component';
import type {
  App,
  PluginManifest
} from 'obsidian';

import { ReleaseNotesComponent } from '@mnaoumov/obsidian-lib/components/release-notes-component';
import { t } from '@mnaoumov/obsidian-lib/i18n/i18n';
import { alert } from '@mnaoumov/obsidian-lib/modals/alert';
import { noop } from '@mnaoumov/typescript-lib/function';
import { compare } from 'semver';

import type { PluginSettingsComponent } from './settings/plugin-settings-component.ts';

import {
  CUSTOM_TOKENS_DOCUMENTATION_URL,
  MARKDOWN_URL_FORMAT_DOCUMENTATION_URL,
  TOKEN_REFERENCE_DOCUMENTATION_URL
} from './documentation-links.ts';
import {
  codeNode,
  linkNode,
  translateFragment
} from './i18n/translate-fragment.ts';

/**
 * The release that stopped the defaults from being saved over settings that could not be read (issue #115), whose note
 * asks the user to check them.
 */
const SETTINGS_RESET_FIX_VERSION = '17.7.0';

interface CreateReleaseNotesComponentParams {
  readonly app: App;
  readonly gitHubRepo: string;
  readonly manifest: PluginManifest;
  readonly pluginSettingsComponent: PluginSettingsComponent;
}

interface ShowVersionMismatchWarningParams {
  readonly app: App;
  readonly manifest: PluginManifest;
  readonly storedVersion: string;
}

/*
 * The announcement is `@mnaoumov/obsidian-lib`'s `ReleaseNotesComponent`: it waits for `data.json` to be read before
 * deciding what was already shown, then puts the unseen notes behind `What's new` in the shared update notice. What stays here is this plugin's storage, the
 * version-mismatch warning, and the notes themselves.
 *
 * The shown list is not stored. It is derived from `settings.version`, the plugin version last started: every
 * note up to it counts as shown. A fresh install has no stored version, and the library announces nothing there,
 * because a note about a change is news only to someone who used the plugin before it.
 *
 * An empty version in an EXISTING `data.json` is what a settings reset left behind (issue #115), so the note about that
 * reset is the one note it does not count as shown.
 */
export function createReleaseNotesComponent(params: CreateReleaseNotesComponentParams): ReleaseNotesComponent {
  const { app, gitHubRepo, manifest, pluginSettingsComponent } = params;

  // The version stored before this start, captured before it is overwritten below.
  let previousVersion = '';

  return new ReleaseNotesComponent({
    app,
    getShownReleaseNoteVersions: (): readonly string[] => Object.keys(buildReleaseNotes()).filter((version) => previousVersion ? compare(version, previousVersion) <= 0 : version !== SETTINGS_RESET_FIX_VERSION),
    gitHubRepo,
    manifest,
    pluginSettingsComponent,
    releaseNotesProvider: buildReleaseNotes,
    // `shouldShowReleaseNotes` has already written the plugin version, which is what records every note up to it.
    setShownReleaseNoteVersions: noop,
    /*
     * The library calls this before it reads the shown list, so the version work lives here: written anywhere
     * else, the write-back races that read and the notes are never shown.
     *
     * The write-back runs on every start, not only when there are notes, so the stored version stays the one
     * last started. A stored version NEWER than the plugin is a downgrade or a copied `data.json`: that is
     * warned about, and the stored version is left alone rather than being silently rolled back.
     */
    shouldShowReleaseNotes: async (): Promise<boolean> => {
      const storedVersion = pluginSettingsComponent.settings.version;

      if (storedVersion && compare(manifest.version, storedVersion) < 0) {
        await showVersionMismatchWarning({ app, manifest, storedVersion });
        return false;
      }

      previousVersion = storedVersion;
      await pluginSettingsComponent.editAndSave((settings) => {
        settings.version = manifest.version;
      });
      return true;
    }
  });
}

function buildReleaseNotes(): ReleaseNotes {
  return {
    /* eslint-disable perfectionist/sort-objects -- Need to keep versions in order. */
    '9.0.0': createFragment((f) => {
      f.append(translateFragment(($) => $.pluginSettingsManager.customToken.deprecated, {
        documentation: linkNode(CUSTOM_TOKENS_DOCUMENTATION_URL, t(($) => $.links.documentation))
      }));
      f.createEl('br');
      f.append(translateFragment(($) => $.pluginSettingsManager.legacyRenameAttachmentsToLowerCase, {
        documentation: linkNode(TOKEN_REFERENCE_DOCUMENTATION_URL, t(($) => $.links.documentation)),
        format: codeNode('lower'),
        setting: codeNode(t(($) => $.pluginSettingsTab.renameAttachmentsToLowerCase))
      }));
    }),
    '9.2.0': translateFragment(($) => $.pluginSettingsManager.markdownUrlFormat.deprecated, {
      documentation: linkNode(MARKDOWN_URL_FORMAT_DOCUMENTATION_URL, t(($) => $.links.documentation)),
      setting: codeNode(t(($) => $.pluginSettingsTab.markdownUrlFormat.name))
    }),
    '9.16.0': translateFragment(($) => $.pluginSettingsManager.specialCharacters, {
      setting: codeNode(t(($) => $.pluginSettingsTab.specialCharacters.name))
    }),
    '10.0.0': translateFragment(($) => $.releaseNotes.versions['10.0.0'], {
      documentation: linkNode(TOKEN_REFERENCE_DOCUMENTATION_URL, t(($) => $.links.documentation))
    }),
    '11.0.0': translateFragment(($) => $.releaseNotes.versions['11.0.0'], {
      documentation: linkNode(CUSTOM_TOKENS_DOCUMENTATION_URL, t(($) => $.links.documentation)),
      newMethod: codeNode('await context.getAttachmentFileContent()'),
      oldProperty: codeNode('context.attachmentFileContent')
    }),
    [SETTINGS_RESET_FIX_VERSION]: translateFragment(($) => $.releaseNotes.versions['17.7.0'], {
      followSetting: codeNode(t(($) => $.pluginSettingsTab.shouldFollowObsidianAttachmentLocation.name)),
      recoveryCopies: codeNode('Recovery copies'),
      settingsFile: codeNode('data.json')
    })
    /* eslint-enable perfectionist/sort-objects -- Need to keep versions in order. */
  };
}

async function showVersionMismatchWarning(params: ShowVersionMismatchWarningParams): Promise<void> {
  const { app, manifest, storedVersion } = params;

  await alert({
    app,
    message: translateFragment(($) => $.releaseNotes.versionMismatch.message, {
      pluginVersion: codeNode(manifest.version),
      settingsFile: codeNode(`${manifest.dir ?? ''}/data.json`),
      storedVersion: codeNode(storedVersion)
    }),
    title: t(($) => $.releaseNotes.versionMismatch.title, { pluginName: manifest.name })
  });
}
