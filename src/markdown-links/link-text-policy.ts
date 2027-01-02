import { scanTokens } from '../tokens/token-parser.ts';

const ATTACHMENT_FILE_NAME_TOKEN = 'attachmentFileName'.toLowerCase();

interface LinkTextPolicySettings {
  readonly insertedLinkText: string;
}

/**
 * Tells whether a link text equal to an attachment's file name follows a name that a file name template gives it.
 *
 * It does only when `Inserted link text` shows the current name, through `{{attachmentFileName}}`. Otherwise the text
 * stays: a generated name can say nothing about the file, and the old name in the text may be the only thing that does.
 *
 * @param settings - The settings that hold `Inserted link text`.
 * @returns Whether the text is replaced with the new name.
 */
export function shouldLinkTextFollowGeneratedName(settings: LinkTextPolicySettings): boolean {
  return scanTokens(settings.insertedLinkText).some((token) => token.token.toLowerCase() === ATTACHMENT_FILE_NAME_TOKEN);
}
