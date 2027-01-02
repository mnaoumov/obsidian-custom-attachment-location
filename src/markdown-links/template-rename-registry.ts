import {
  basename,
  dirname,
  extname
} from '@mnaoumov/typescript-lib/path';

/**
 * How many announced renames are remembered. An announced rename that never happens (a canceled collect, a resolution
 * nobody acts on) would otherwise stay for the whole session.
 */
const MAX_EXPECTED_RENAMES = 1000;

/**
 * What a rename adds to the announced name when another file took that name first. The separator before the number is a
 * setting (`duplicateNameSeparator`), a space by default.
 */
const DUPLICATE_SUFFIX_REG_EXP = /^(?:[^\p{L}\d]*\d+)?$/u;

/**
 * A rename whose new name came from one of this plugin's file name templates.
 */
export interface TemplateRename {
  /**
   * The path the template gave the attachment.
   */
  readonly newPath: string;

  /**
   * The note the name was generated for, at its current path. Its links may not resolve from there yet, because a note
   * rename moves the note first and its attachments after it.
   */
  readonly notePath: string;

  /**
   * The attachment's path before the rename.
   */
  readonly oldPath: string;
}

interface TemplateRenameRegistryFindParams {
  readonly newPath: string;
  readonly oldPath: string;
}

/**
 * The renames this plugin's file name templates decided, told apart from the ones a person typed.
 *
 * The vault's `rename` event does not say who chose the name, and a link text that follows a name a person typed must
 * not follow a generated one. `Advanced Rename and Delete Handler` performs some of these renames itself, so the
 * resolver that hands out the path is the only place that sees all of them.
 */
class TemplateRenameRegistry {
  private readonly renameByOldPath = new Map<string, TemplateRename>();

  /**
   * Forgets every rename from the path, whether or not it was the announced one.
   *
   * @param oldPath - The attachment's path before the rename.
   */
  public delete(oldPath: string): void {
    this.renameByOldPath.delete(oldPath);
  }

  /**
   * Finds the announced rename that a real one carries out. The real one may have added a duplicate-name suffix.
   *
   * @param params - The real rename.
   * @returns The announced rename, or `null` when a template did not decide this one.
   */
  public find(params: TemplateRenameRegistryFindParams): null | TemplateRename {
    const expected = this.renameByOldPath.get(params.oldPath);
    if (!expected || dirname(expected.newPath) !== dirname(params.newPath)) {
      return null;
    }

    // Nothing more than that suffix is allowed: an announcement nobody carried out stays, and a name typed later may begin with the announced one.
    const extension = extname(expected.newPath);
    const expectedBaseName = basename(expected.newPath, extension);
    const baseName = basename(params.newPath, extension);
    return extname(params.newPath) === extension && baseName.startsWith(expectedBaseName) && DUPLICATE_SUFFIX_REG_EXP.test(baseName.slice(expectedBaseName.length))
      ? expected
      : null;
  }

  /**
   * Announces a rename. A later announcement for the same attachment replaces an earlier one.
   *
   * @param rename - The rename.
   */
  public register(rename: TemplateRename): void {
    this.renameByOldPath.delete(rename.oldPath);
    if (basename(rename.oldPath) === basename(rename.newPath)) {
      return;
    }

    this.renameByOldPath.set(rename.oldPath, rename);
    for (const oldestPath of this.renameByOldPath.keys()) {
      if (this.renameByOldPath.size <= MAX_EXPECTED_RENAMES) {
        break;
      }
      this.renameByOldPath.delete(oldestPath);
    }
  }
}

/**
 * The single registry for this plugin instance, module-level for the reason `selfWriteRegistry` gives.
 */
export const templateRenameRegistry = new TemplateRenameRegistry();
