/**
 * @file
 *
 * Everything this plugin knows about `Consistent Attachments and Links`, whose attachment-collecting commands
 * overlap with this plugin's.
 *
 * Both plugins register `collect-attachments-entire-vault`, `collect-attachments-in-current-folder`,
 * `collect-attachments-in-file` and `move-attachment-to-proper-folder`, under the same English names.
 * Obsidian namespaces command ids per plugin, so nothing fails to register — the user simply sees each
 * command twice, with nothing but the plugin name to tell the copies apart.
 *
 * Both also have a setting that collects a note's attachments each time the note changes. That plugin asks
 * Obsidian for the attachment folder, which this plugin answers, so the two agree on it. It does not know
 * `collectedAttachmentFolderPath`: with that set, it takes an attachment back out of the folder this plugin
 * has just collected it into.
 *
 * That is annoying rather than destructive, since links stay valid, so this is declared as a WARNING and both
 * plugins keep running. Refusing to load would cost the user far more than the overlap does.
 */

/**
 * The versions of that plugin whose collecting commands overlap with this plugin's.
 *
 * Versions `5.0.0` to 6.x do not collect: they hand their collect settings over through this plugin's
 * `migrateSettings`. `7.0.0` collects again. That range has no upper end, because collecting is a feature of
 * that plugin.
 */
export const CONSISTENT_ATTACHMENTS_AND_LINKS_COLLECTING_VERSION_RANGE = '<5.0.0 || >=7.0.0';

/**
 * The plugin id, as listed in Obsidian's community plugin registry.
 *
 * Note that it carries no `obsidian-` prefix, unlike this plugin's own id.
 */
export const CONSISTENT_ATTACHMENTS_AND_LINKS_PLUGIN_ID = 'consistent-attachments-and-links';

/**
 * The display name, used when telling the user which plugin the commands are duplicated with.
 */
export const CONSISTENT_ATTACHMENTS_AND_LINKS_PLUGIN_NAME = 'Consistent Attachments and Links';
