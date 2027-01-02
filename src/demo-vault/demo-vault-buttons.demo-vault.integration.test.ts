import { registerDemoVaultButtonSuite } from '@mnaoumov/obsidian-dev-toolkit/demo-vault-buttons';

// Clicks every `codescript-toolkit-button` in `demo-vault/` against a real Obsidian.
// A button's failure happens at click time — a wrong `require('/demoSetup.ts')` path, or an API that
// changed shape under it — so no other gate in this repo can catch it.
// `lint:md` reads the markdown and the coverage suite checks the authoring conventions, and neither
// executes anything.
//
// Isolation: `npx vitest run --project integration-tests:demo-vault`.
registerDemoVaultButtonSuite({
  // `05 Collect attachments` ends its note-priorities demo on the shared-attachment dialog, left open for the
  // reader to answer. Closing it answers `Cancel`, which ends that collect and nothing else.
  shouldDismissModals: true
});
