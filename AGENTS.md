# AGENTS.md

## Filing an issue (for AI agents and humans)

Open issues through the [issue forms](https://github.com/mnaoumov/obsidian-custom-attachment-location/issues/new/choose), not as blank issues.

Filing from the CLI or the API (`gh issue create --body`, or an AI agent filing for you) skips the form, and `gh issue create --template` cannot load an issue form. In that case, open the matching form in [`.github/ISSUE_TEMPLATE/`](https://github.com/mnaoumov/obsidian-custom-attachment-location/tree/HEAD/.github/ISSUE_TEMPLATE), copy every field as a `### <label>` heading in the form's order, and fill in each one. Always state the plugin version, the Obsidian version and your operating system.

## The documentation site is the demo vault

`https://mnaoumov.dev/obsidian-custom-attachment-location/` is built from `demo-vault/` by `npm run docs:build` (`buildPluginDocsSite` from `@mnaoumov/obsidian-dev-toolkit/docs-site/plugin-docs-site`, configured in `scripts/docs-site-config.ts`), and deployed by `.github/workflows/build-pages.yml` on each release or a dispatch on `main`. A numbered vault-root note becomes `guides/<slug>/` with its number dropped (`09 Token reference.md` is `guides/token-reference/`), `00 Start.md` is the home page, and other notes, such as `Tokens/*.md`, are pages under `vault/`. Renaming a numbered note therefore moves its URL, which the README, `src/documentation-links.ts` and release notes may link to. The generated pages under `docs/src/content/docs/` are gitignored. `docs/plugin-api.md` and `docs/original-name-storage.md` sit outside `docs/src` and are not on the site. Since `obsidian-dev-toolkit` 16 the build REFUSES text that only makes sense inside the demo vault (`00 Start.md`'s welcome to "the demo vault" failed the 17.6.1 docs deploy). Wrap such text in `%% docs-site: vault-only %%` and `%% docs-site: end %%`, each in a paragraph of its own with blank lines around it, because a marker on the line next to the text joins its paragraph and fails `markdownlint`'s `no-soft-break-in-paragraph`. `npm run docs:build` runs the same check locally.

**`.github/workflows/ci.yml` runs the gate, then `npm run docs:build`, on every push to `main` and every pull request**, so a documentation page that does not build fails there and not after a release. It calls the toolkit's `obsidian-plugin-ci.yml`.

## Topic Files: Read One Before the Work It Names

This file holds only what every edit here needs. The rest is in `docs/agents/`, which the documentation site does not include. When a line below matches your work, read its file before you start:

1. **A command, its menus, a bulk run and its `git` commits, or `Rename attachments in current note`**: [commands.md](docs/agents/commands.md)
2. **`Collect attachments`, or its plan**: [collect.md](docs/agents/collect.md)
3. **A paste or a drop into a note or a canvas, `Only pasted images`, or the speed of saving many files**: [paste-and-drop.md](docs/agents/paste-and-drop.md)
4. **A folder or file name template, `src/attachment-location/`, a token's place in a path, or a name that is too long**: [attachment-names.md](docs/agents/attachment-names.md)
5. **`{{originalAttachmentFileName}}`, `src/original-attachment-names/`, the synced history folder and its `README.md`**: [original-names.md](docs/agents/original-names.md)
6. **The text or format of a link this plugin inserts**: [inserted-links.md](docs/agents/inserted-links.md)
7. **`src/sidecars/`, or the mobile share sheet**: [sidecars.md](docs/agents/sidecars.md)
8. **A download of an image from the network, or an image in a property**: [network-images.md](docs/agents/network-images.md)
9. **The API other plugins call: `api.d.ts`, `api-contract.ts`, `src/plugin-api/`, or a token that asks the user**: [published-api.md](docs/agents/published-api.md)
10. **`Advanced Rename and Delete Handler`: its version, its API copy, its dialogs in a test**: [advanced-rename-and-delete-handler.md](docs/agents/advanced-rename-and-delete-handler.md)
11. **The settings tab: a `Preview` row, a sub-page, or a style in it**: [settings-tab.md](docs/agents/settings-tab.md)
12. **A default value, a preset, the first-run notice, a failed read of `data.json`, or a release note**: [settings-file.md](docs/agents/settings-file.md)
13. **An integration test, or a new project that opens a vault (read the dependency's file above too)**: [integration-tests.md](docs/agents/integration-tests.md)
14. **The README, a documentation link, or a demo vault button**: [readme-and-demo-vault.md](docs/agents/readme-and-demo-vault.md)

**New text goes into a topic file, never here.** A new topic gets a line above in the same commit. AI coding tools load this whole file into every session, so it stays under 40000 characters.

## Rules that hold in every edit

The reasons are in the topic file each rule links.

1. This plugin's `onloadImpl` does not run until `Advanced Rename and Delete Handler` publishes its API, so every test vault carries that plugin, and no suite disables or removes it ([advanced-rename-and-delete-handler.md](docs/agents/advanced-rename-and-delete-handler.md)).
2. Every test vault seeds `shouldFollowObsidianAttachmentLocation: false`. Without it a pattern suite tests Obsidian's own setting ([settings-file.md](docs/agents/settings-file.md)).
3. An integration suite edits settings through `editAndSave` and restores them in a `finally`, never by an assignment onto the settings object ([integration-tests.md](docs/agents/integration-tests.md)).
4. A command's availability goes on `canExecuteAbstractFile`, never on `canExecuteAbstractFiles` alone ([commands.md](docs/agents/commands.md)).
5. A token that would open anything asks `isNonInteractiveActionContext` first ([published-api.md](docs/agents/published-api.md)).
6. A folder check on a per-file path uses `doesFolderExist`, not `vault.exists` ([paste-and-drop.md](docs/agents/paste-and-drop.md)).
7. Nothing is added onto an Obsidian method this plugin patches. What another plugin needs goes into `api.d.ts` and `api-contract.ts` ([published-api.md](docs/agents/published-api.md)).
8. A new documentation link goes into `src/documentation-links.ts`, never to a README anchor ([readme-and-demo-vault.md](docs/agents/readme-and-demo-vault.md)).

## A sentence with a code span, a link or a list in it is ONE translation key

Never split a sentence into `part1`, `part2`... keys that the code glues back together around an inline element: a translator then sees fragments in English order and cannot move the element where the language needs it. Write the whole text as one string, name each inline element as a `{{placeholder}}`, write each line break as `\n`, and render it with `translateFragment` (`src/i18n/translate-fragment.ts`), which places a DOM `node` at each placeholder (`codeNode`, `linkNode`, or a builder such as `appendPathEntrySyntax`) and turns each `\n` into a `<br>`. Plain values stay ordinary `i18next` interpolation through its `options`. Link texts are the shared `links.documentation` and `links.tokens` keys, so each locale picks one grammatical form that fits all its sentences. `src/i18n/locales/translations-map.test.ts` fails on any `part<N>` key, on a locale key `default.ts` lacks, and on a translation whose placeholder set differs from the English.
