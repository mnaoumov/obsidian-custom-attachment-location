# The README anchors and the demo vault's `Try it` buttons

## The README's `#tokens`, `#custom-tokens` and `#markdown-url-format` anchors are link targets, and the API detail lives in `docs/plugin-api.md`

Versions up to 17.4.0 link `?tab=readme-ov-file#tokens`, `#custom-tokens` and `#markdown-url-format` from the settings tab, the release notes and every locale's custom-token comment, and they stay installed. The four-audience README allows no `## Tokens` section, so `#tokens` is the `### Tokens` feature of the `## Feature tour`, and the other two are bare `<a id>` anchors at the top of that feature, inside an `MD033` fence. Keep all three when the README changes. Current code links the documentation-site pages directly, through `src/documentation-links.ts` (issue #105); a new documentation link goes there too, never to a README anchor. The README is a landing page, so the full plugin-API guide is `docs/plugin-api.md`, and the README's `## Documentation` list only links it.

## A demo-vault `Try it` promise is asserted by calling the button's helper, not by clicking the button

Every `Try it` button is a one-line call into `demo-vault/_assets/CodeScriptToolkit/demoSetup.ts`, and the helper returns what it did: the files its demo folder holds, the link it wrote, the note it opened. `registerDemoVaultButtonSuite` only proves a button reported success, so `src/demo-vault/demo-vault-try-it.demo-vault.integration.test.ts` calls the SAME helpers through `CodeScript Toolkit`'s `window.requireAsync('/demoSetup.ts')` and asserts the sentence the note wrote about each step. A new `Try it` adds its step there.

- **Each demo owns a folder under `Materials/<NN> <note>/` and resets it.** Its set-up helper deletes and recreates the folder and sets every setting the outcome depends on, because the button suite clicks note `01`'s buttons first and they leave `shouldFollowObsidianAttachmentLocation` on, and the two test files share one vault in either order.
- **A dialog a demo leaves open blocks the collect queue for every later collect.** The shared-attachment dialog has no close button, so the button suite runs with `shouldDismissModals` (it presses `Escape`) and the outcome test dismisses it the same way before it moves on.
