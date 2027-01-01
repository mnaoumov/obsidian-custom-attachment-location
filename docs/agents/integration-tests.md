# Integration tests

## An integration suite edits settings through `editAndSave`, never onto the settings object

The ordinary desktop suites run in both `integration-tests:desktop` and `integration-tests:desktop:after-layout-ready`. Their setup modules share `scripts/helpers/vitest-global-setup-options.ts`, preserving the dependency and pattern-mode seeds; only the companion adds `pluginEnableTiming: 'after-layout-ready'`. Keep `context.desktopAfterLayoutReadyGlobalSetup` explicit in `scripts/vitest-config.ts`: the toolkit cannot infer a companion for a custom setup. The TypeScript toolkit's runner includes `integration-tests:desktop:*` when asked for `integration-tests:desktop`, so the aggregate and desktop commands already run both timings; do not add a second call for the companion. Android retains startup timing, and performance retains its pre-populated setup.

A `data.json` reload replaces the settings object, so an assignment onto it reverts to the file's values mid-suite, silently. Every desktop suite therefore gets the settings component from `scripts/helpers/plugin-settings-component-finder.ts`, passed into the closure through `evalInObsidian`'s `input` (functions there are serialized by source text, so the finder stays self-contained), and both edits and the final restore go through `editAndSave`. Read values through `settingsComponent.settings` each time rather than holding the object. A saved edit outlives the suite in `data.json`, so a suite that changes settings restores them in a `finally`.

## A test that calls `shareReceiver.importFiles` passes `url` beside `uri`

Since Obsidian 1.16 the share handler puts a `url` on every shared file, and `importFiles` fetches that `url` instead of converting the `uri` itself. A test that hands over only `{ name, uri }` makes core fetch `undefined`, which the app's own web server answers with its `index.html`, so the import succeeds and saves that page's text. Pass the blob URI as both, and compare the saved content, since a check of the names alone stays green. This plugin reads the `uri`, which a real share still carries. `importFiles` skips the filter that the share handler applies to the `uri` on Android (only a `content://` one from another app gets through).

## The desktop suites run the public Obsidian version, whatever is installed here

Set `OBSIDIAN_VERSION=1.16.3` (an exact version) to run them on a Catalyst build, and read the `Provisioned obsidian-<version>` line of the log to see which one ran. A core change that is only in Catalyst passes the gate and CI, so check it this way before a release. `npx vitest run --project=integration-tests:desktop <path>` with the same variable runs one suite. Run `npm run build` first after any edit under `src/`.

## The release on CI runs the Android suite too

`.github/workflows/release.yml` runs the desktop and the Android suites before it cuts a release. To try a change on that emulator first, start a probe from a branch: `dry-run: true` and `probe: true` in the workflow's `with:`, then `gh workflow run release.yml --ref <branch> -f bump=patch -f dry-run=true`. The run ends green whatever the suites say; the outcomes are in its `probe-result` artifact.
