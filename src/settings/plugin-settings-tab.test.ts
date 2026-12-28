import type { PluginGateComponent } from '@mnaoumov/obsidian-lib/components/plugin-gate-component';
import type { DataHandler } from '@mnaoumov/obsidian-lib/data-handler';
import type { PluginEventSource } from '@mnaoumov/obsidian-lib/plugin/plugin-event-source';
import type { CodeHighlighterComponent } from '@mnaoumov/obsidian-lib/setting-components/code-highlighter-component';
import type { MultipleDropdownComponent } from '@mnaoumov/obsidian-lib/setting-components/multiple-dropdown-component';
import type { MultipleTextComponent } from '@mnaoumov/obsidian-lib/setting-components/multiple-text-component';
import type { NumberComponent } from '@mnaoumov/obsidian-lib/setting-components/number-component';
import type { AsyncEventRef } from '@mnaoumov/typescript-lib/async-events';
import type { PrismModule } from '@obsidian-typings/obsidian-public-latest/implementations';
import type {
  ButtonComponent,
  DropdownComponent,
  ExtraButtonComponent,
  PluginManifest,
  SettingDefinition,
  SettingDefinitionGroup,
  SettingDefinitionItem,
  SettingDefinitionPage,
  SettingDefinitionRender,
  SettingGroup,
  TFile,
  ToggleComponent
} from 'obsidian';
import type { Mock } from 'vitest';

import { initI18N } from '@mnaoumov/obsidian-lib/i18n/i18n';
import { alert } from '@mnaoumov/obsidian-lib/modals/alert';
import { confirm } from '@mnaoumov/obsidian-lib/modals/confirm';
import { SettingEx } from '@mnaoumov/obsidian-lib/setting-ex';
import { noopAsync } from '@mnaoumov/typescript-lib/function';
import {
  castTo,
  normalizeOptionalProperties
} from '@mnaoumov/typescript-lib/object-utils';
import { ensureNonNullable } from '@mnaoumov/typescript-lib/type-guards';
import { ValueWrapper } from '@mnaoumov/typescript-lib/value-wrapper';
import { waitForAllAsyncOperations } from '@mnaoumov/typescript-test-toolkit/async-operation-tracking';
import { strictProxy } from '@mnaoumov/typescript-test-toolkit/strict-proxy';
import {
  App,
  ButtonComponent as ButtonComponentClass,
  ExtraButtonComponent as ExtraButtonComponentClass,
  Platform
} from 'obsidian-test-mocks/obsidian';
import {
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi
} from 'vitest';

import type { HandedOverSettingsComponent } from '../advanced-rename-and-delete-handler/handed-over-settings-component.ts';
import type { AttachmentPathManager } from '../attachment-location/attachment-path-manager.ts';
import type { OriginalAttachmentNamesComponent } from '../original-attachment-names/original-attachment-names-component.ts';
import type { Plugin } from '../plugin.ts';

import { NewAttachmentOperation } from '../attachment-saving/new-attachment-operation.ts';
import { translationsMap } from '../i18n/locales/translations-map.ts';
import { TokenValidator } from '../tokens/token-validator.ts';
import { PluginSettingsComponent } from './plugin-settings-component.ts';
import { PluginSettingsTab } from './plugin-settings-tab.ts';
import {
  AttachmentRenameMode,
  ConvertImagesToJpegMode,
  OrphanAttachmentScanMode,
  PluginSettings,
  PropertyImageDownloadsMode,
  RenameAttachmentsCreatedByOtherPluginsMode,
  SAMPLE_CUSTOM_TOKENS
} from './plugin-settings.ts';

vi.mock('@mnaoumov/obsidian-lib/modals/confirm', () => ({
  confirm: vi.fn((): Promise<boolean> => Promise.resolve(true))
}));

vi.mock('@mnaoumov/obsidian-lib/modals/alert', () => ({
  alert: vi.fn(async () => {
    await noopAsync();
  })
}));

// The obsidian-test-mocks package does not model Obsidian's loadPrism, so return a stub prism; otherwise the real CodeHighlighterComponent's highlight-on-setValue rejects.
vi.mock('@obsidian-typings/obsidian-public-latest/implementations', async (importOriginal) => {
  const original = await importOriginal<typeof import('@obsidian-typings/obsidian-public-latest/implementations')>();
  return {
    ...original,
    loadPrism: vi.fn((): Promise<PrismModule> => Promise.resolve(strictProxy<PrismModule>({ highlightElement: vi.fn() })))
  };
});

// This test renders the whole settings tab and drains the debounced revalidation under fake timers.
// Under coverage instrumentation that work exceeds the default 5-second test timeout.
const DEBOUNCE_REVALIDATION_TEST_TIMEOUT_IN_MILLISECONDS = 30_000;

// Every declared row across the inline Core group and the nine sub-pages, guarding against a whole section being dropped when rows are moved between pages.
// 59 = 57 setting rows + the overlap banner row and the `Quick setup` row that ride at the top.
const EXPECTED_ROW_COUNT = 59;

const STRICT_PROXY_TARGET_SYMBOL = Symbol.for('strictProxyTarget');

// The overlap banner's two inputs: what the library writes into the row, and whether a warning conflict
// holds at all, which is what decides whether the row exists.
const renderConflictWarningBannerMock = vi.fn<(containerEl: HTMLElement) => void>();
const hasActiveWarningConflictsMock = vi.fn<() => boolean>();

interface CapturedExtraButton {
  readonly button: ExtraButtonComponentClass;
  readonly name: string;
}

interface CapturedMultipleValueComponent {
  readonly getValue: () => readonly string[];
  readonly name: string;
  readonly setValue: (value: readonly string[]) => unknown;
}

interface CapturedToggle {
  readonly name: string;
  readonly toggle: ToggleComponent;
}

interface CapturedValueComponent {
  readonly inputEl?: HTMLInputElement | HTMLTextAreaElement;
  readonly name: string;
  readonly setValue: (value: string) => unknown;
}

interface CreatedTab {
  readonly buttons: ButtonComponentClass[];
  readonly extraButtons: CapturedExtraButton[];
  readonly multipleDropdownComponents: CapturedMultipleValueComponent[];
  readonly multipleTextComponents: CapturedMultipleValueComponent[];
  readonly names: string[];
  readonly pluginSettingsComponent: PluginSettingsComponent;
  readonly tab: PluginSettingsTab;
  readonly textLikeComponents: CapturedValueComponent[];
  readonly toggles: CapturedToggle[];
}

interface DeclaredRow {
  readonly disabled?: (() => boolean) | boolean;
  readonly visible?: (() => boolean) | boolean;
}

interface StorageAccessorOptions {
  readonly getAttachmentPathManager?: () => AttachmentPathManager;
  readonly getOriginalAttachmentNamesComponent?: () => OriginalAttachmentNamesComponent;
}

class MockDataHandler implements DataHandler {
  public async loadData(): Promise<unknown> {
    await noopAsync();
    return {};
  }

  public async saveData(): Promise<void> {
    await noopAsync();
  }
}

const originalAddButton = SettingEx.prototype.addButton;
const originalAddExtraButton = SettingEx.prototype.addExtraButton;
const originalAddToggle = SettingEx.prototype.addToggle;
const originalAddText = SettingEx.prototype.addText;
const originalAddCodeHighlighter = SettingEx.prototype.addCodeHighlighter;
const originalAddDropdown = SettingEx.prototype.addDropdown;
const originalAddNumber = SettingEx.prototype.addNumber;
const originalAddMultipleText = SettingEx.prototype.addMultipleText;
const originalAddMultipleDropdown = SettingEx.prototype.addMultipleDropdown;
const originalSetName = SettingEx.prototype.setName;

interface CreateSyncInstanceOptions {
  readonly isCarried?: ((path: string) => boolean) | boolean;
  readonly remoteVaultId?: string;
}

interface SyncFilterStub {
  readonly allowSyncFile: Mock<(path: string, isFolder: boolean) => boolean>;
}

interface SyncInstanceStub {
  readonly filter: SyncFilterStub;
  readonly getRemoteVaultId: () => string;
}

/**
 * Resolves a declarative predicate that may be a boolean, a function, or absent.
 *
 * @param predicate - The predicate.
 * @param shouldDefaultTo - The value to use when the predicate is absent.
 * @returns The resolved value.
 */
function checkPredicate(predicate: (() => boolean) | boolean | undefined, shouldDefaultTo: boolean): boolean {
  return typeof predicate === 'function' ? predicate() : predicate ?? shouldDefaultTo;
}

/**
 * A stand-in for the core Sync plugin instance, with the two members the storage row reads.
 *
 * @param options - The remote vault and what its filter carries.
 * @returns The stand-in.
 */
function createSyncInstance(options: CreateSyncInstanceOptions): SyncInstanceStub {
  const isCarried = options.isCarried ?? true;
  return {
    filter: { allowSyncFile: vi.fn((path: string) => typeof isCarried === 'function' ? isCarried(path) : isCarried) },
    getRemoteVaultId: (): string => options.remoteVaultId ?? 'remote-vault'
  };
}

async function createTab(
  configure?: (settings: PluginSettings) => void,
  storage?: OriginalAttachmentNamesComponent,
  syncInstance: unknown = null,
  attachmentPathManager?: AttachmentPathManager
): Promise<CreatedTab> {
  const app = App.createConfigured__();
  const originalApp = app.asOriginalType__();

  // The plugin picker builds its options from the installed manifests; the strict proxy throws on an
  // unassigned property, so seed them on the raw target the way the plugin suite does.
  seedOnRawTarget(originalApp, 'plugins', {
    manifests: {
      // This plugin must never offer ITSELF as something that creates attachments for it to rename.
      'custom-attachment-location': { id: 'custom-attachment-location', name: 'Custom Attachment Location' },
      'excalidraw': { id: 'excalidraw', name: 'Excalidraw' }
    }
  });
  // The storage row asks the core Sync plugin how it stands on this device; `null` is Sync turned off.
  seedOnRawTarget(originalApp, 'internalPlugins', {
    getEnabledPluginById: (id: string): unknown => id === 'sync' ? syncInstance : null
  });
  const validatorWrapper = ValueWrapper.unset<TokenValidator>();
  const pluginSettingsComponent = new PluginSettingsComponent({
    app: originalApp,
    dataHandler: new MockDataHandler(),
    handedOverSettingsComponent: strictProxy<HandedOverSettingsComponent>({
      isTreatedAsAttachment: (path) => path.endsWith('.excalidraw.md')
    }),
    pluginEventSource: strictProxy<PluginEventSource>({
      on: (): AsyncEventRef => strictProxy<AsyncEventRef>({})
    }),
    validatorWrapper
  });
  validatorWrapper.value = new TokenValidator({
    app: originalApp,
    pluginSettingsComponent
  });
  await pluginSettingsComponent.loadWithPromises();

  const obsidianPlugin = strictProxy<Plugin>({
    app: originalApp,
    // The tab reads its own id from here, so it can leave itself out of the plugin picker.
    manifest: castTo<PluginManifest>({ id: 'custom-attachment-location' })
  });

  const buttons: ButtonComponentClass[] = [];
  const extraButtons: CapturedExtraButton[] = [];
  const toggles: CapturedToggle[] = [];
  const names: string[] = [];
  const textLikeComponents: CapturedValueComponent[] = [];
  const multipleTextComponents: CapturedMultipleValueComponent[] = [];
  const multipleDropdownComponents: CapturedMultipleValueComponent[] = [];

  const addTextSpy = vi.spyOn(SettingEx.prototype, 'addText');
  addTextSpy.mockImplementation(function capturingAddText(this: SettingEx, callback): SettingEx {
    const name = this.nameEl.textContent;
    return originalAddText.call(this, (component) => {
      textLikeComponents.push({
        inputEl: component.inputEl,
        name,
        setValue: (value) => {
          typeInto(component.setValue(value).inputEl);
        }
      });
      callback(component);
    });
  });

  const addCodeHighlighterSpy = vi.spyOn(SettingEx.prototype, 'addCodeHighlighter');
  addCodeHighlighterSpy.mockImplementation(function capturingAddCodeHighlighter(this: SettingEx, callback): SettingEx {
    const name = this.nameEl.textContent;
    return originalAddCodeHighlighter.call(this, (component: CodeHighlighterComponent) => {
      textLikeComponents.push({
        name,
        setValue: (value) => {
          typeInto(component.setValue(value).inputEl);
        }
      });
      callback(component);
    });
  });

  const addDropdownSpy = vi.spyOn(SettingEx.prototype, 'addDropdown');
  addDropdownSpy.mockImplementation(function capturingAddDropdown(this: SettingEx, callback): SettingEx {
    const name = this.nameEl.textContent;
    return originalAddDropdown.call(this, (component: DropdownComponent) => {
      textLikeComponents.push({
        name,
        setValue: (value) => {
          pickIn(component.setValue(value).selectEl);
        }
      });
      callback(component);
    });
  });

  const addNumberSpy = vi.spyOn(SettingEx.prototype, 'addNumber');
  addNumberSpy.mockImplementation(function capturingAddNumber(this: SettingEx, callback): SettingEx {
    const name = this.nameEl.textContent;
    return originalAddNumber.call(this, (component: NumberComponent) => {
      textLikeComponents.push({
        inputEl: component.inputEl,
        name,
        setValue: (value) => {
          typeInto(component.setValue(Number(value)).inputEl);
        }
      });
      callback(component);
    });
  });

  const addMultipleTextSpy = vi.spyOn(SettingEx.prototype, 'addMultipleText');
  addMultipleTextSpy.mockImplementation(function capturingAddMultipleText(this: SettingEx, callback): SettingEx {
    const name = this.nameEl.textContent;
    return originalAddMultipleText.call(this, (component: MultipleTextComponent) => {
      multipleTextComponents.push({
        getValue: () => component.getValue(),
        name,
        setValue: (value) => {
          typeInto(component.setValue(value).inputEl);
        }
      });
      callback(component);
    });
  });

  const addMultipleDropdownSpy = vi.spyOn(SettingEx.prototype, 'addMultipleDropdown');
  addMultipleDropdownSpy.mockImplementation(function capturingAddMultipleDropdown(this: SettingEx, callback): SettingEx {
    const name = this.nameEl.textContent;
    return originalAddMultipleDropdown.call(this, (component: MultipleDropdownComponent) => {
      multipleDropdownComponents.push({
        getValue: () => component.getValue(),
        name,
        setValue: (value) => {
          pickIn(component.setValue(value).selectEl);
        }
      });
      callback(component);
    });
  });

  const addButtonSpy = vi.spyOn(SettingEx.prototype, 'addButton');
  addButtonSpy.mockImplementation(function capturingAddButton(this: SettingEx, callback): SettingEx {
    return originalAddButton.call(this, (button: ButtonComponent) => {
      buttons.push(ButtonComponentClass.fromOriginalType2__(button));
      callback(button);
    });
  });

  const addExtraButtonSpy = vi.spyOn(SettingEx.prototype, 'addExtraButton');
  addExtraButtonSpy.mockImplementation(function capturingAddExtraButton(this: SettingEx, callback): SettingEx {
    const name = this.nameEl.textContent;
    return originalAddExtraButton.call(this, (button: ExtraButtonComponent) => {
      extraButtons.push({ button: ExtraButtonComponentClass.fromOriginalType2__(button), name });
      callback(button);
    });
  });

  const addToggleSpy = vi.spyOn(SettingEx.prototype, 'addToggle');
  addToggleSpy.mockImplementation(function capturingAddToggle(this: SettingEx, callback): SettingEx {
    const name = this.nameEl.textContent;
    return originalAddToggle.call(this, (toggle: ToggleComponent) => {
      toggles.push({ name, toggle });
      callback(toggle);
    });
  });

  const setNameSpy = vi.spyOn(SettingEx.prototype, 'setName');
  setNameSpy.mockImplementation(function capturingSetName(this: SettingEx, name: DocumentFragment | string): SettingEx {
    if (typeof name === 'string') {
      names.push(name);
    }
    return originalSetName.call(this, name);
  });

  const tab = new PluginSettingsTab({
    ...normalizeOptionalProperties<StorageAccessorOptions>({
      getAttachmentPathManager: attachmentPathManager ? (): AttachmentPathManager => attachmentPathManager : undefined,
      getOriginalAttachmentNamesComponent: storage ? (): OriginalAttachmentNamesComponent => storage : undefined
    }),
    getPluginGateComponent: (): PluginGateComponent =>
      strictProxy<PluginGateComponent>({
        hasActiveWarningConflicts: hasActiveWarningConflictsMock,
        renderConflictWarningBanner: renderConflictWarningBannerMock
      }),
    plugin: obsidianPlugin,
    pluginSettingsComponent
  });

  if (configure) {
    await pluginSettingsComponent.editAndSave(configure);
  }

  renderRows(tab);
  addButtonSpy.mockRestore();
  addExtraButtonSpy.mockRestore();
  addToggleSpy.mockRestore();
  addTextSpy.mockRestore();
  addCodeHighlighterSpy.mockRestore();
  addDropdownSpy.mockRestore();
  addNumberSpy.mockRestore();
  addMultipleTextSpy.mockRestore();
  addMultipleDropdownSpy.mockRestore();
  setNameSpy.mockRestore();
  return {
    buttons,
    extraButtons,
    multipleDropdownComponents,
    multipleTextComponents,
    names,
    pluginSettingsComponent,
    tab,
    textLikeComponents,
    toggles
  };
}

/**
 * Finds the overlap banner row — the tab's one nameless row.
 *
 * @param tab - The settings tab.
 * @returns The row.
 */
function findConflictRow(tab: PluginSettingsTab): SettingDefinitionRender {
  return findRow(tab, '');
}

/**
 * Finds a declared row by name.
 *
 * @param tab - The settings tab.
 * @param name - The row name.
 * @returns The row.
 */
function findRow(tab: PluginSettingsTab, name: string): SettingDefinitionRender {
  const row = findRows(tab, name)[0];
  if (row) {
    return row;
  }

  throw new Error(`Row not found: ${name}`);
}

/**
 * Finds every declared row carrying one name, in declaration order.
 *
 * The overlap banner is the one nameless row: a name is what a row shows beside its control, and a banner is
 * a bare host with no control, so it cannot carry one.
 *
 * @param tab - The settings tab.
 * @param name - The name to match.
 * @returns The matching rows.
 */
function findRows(tab: PluginSettingsTab, name: string): SettingDefinitionRender[] {
  return flattenRows(tab.getSettingDefinitions())
    .filter((candidate) => 'name' in candidate && candidate.name === name)
    .map((row) => castTo<SettingDefinitionRender>(row));
}

/**
 * Flattens declared items into leaf rows, descending into groups and sub-pages alike.
 *
 * Both a group and a page carry their children in `items`, so the walk has to recurse: a page's rows sit one
 * level deeper than a top-level group's.
 *
 * @param items - The declared items.
 * @returns The leaf rows.
 */
function flattenRows(items: SettingDefinitionItem[]): SettingDefinition[] {
  const rows: SettingDefinition[] = [];
  for (const item of items) {
    if ('items' in item) {
      rows.push(...flattenRows(castTo<SettingDefinitionItem[]>(item.items ?? [])));
      continue;
    }

    rows.push(castTo<SettingDefinition>(item));
  }

  return rows;
}

/**
 * Evaluates a declared row's `disabled` predicate.
 *
 * @param tab - The settings tab.
 * @returns Whether the row is disabled.
 */
function isRowDisabled(tab: PluginSettingsTab): boolean {
  const name = 'Should preserve image metadata';
  const row = flattenRows(tab.getSettingDefinitions()).find((candidate) => 'name' in candidate && candidate.name === name);
  if (row) {
    return checkPredicate(castTo<DeclaredRow>(row).disabled, false);
  }

  throw new Error(`Row not found: ${name}`);
}

/**
 * Resolves a declared row's `visible` predicate.
 *
 * @param tab - The settings tab.
 * @param name - The row name.
 * @returns Whether the row is visible.
 */
function isRowVisible(tab: PluginSettingsTab, name: string): boolean {
  const row = flattenRows(tab.getSettingDefinitions()).find((candidate) => 'name' in candidate && candidate.name === name);
  if (row) {
    return checkPredicate(castTo<DeclaredRow>(row).visible, true);
  }

  throw new Error(`Row not found: ${name}`);
}

/**
 * Renders the declared rows the way Obsidian does when the tab is opened: it skips the rows whose `visible`
 * predicate is false, applies the name and description, runs the row's `render` callback, and finally applies
 * the `disabled` predicate (which `Setting.setDisabled` propagates to every component on the row).
 *
 * @param tab - The settings tab.
 */
function renderRows(tab: PluginSettingsTab): void {
  for (const row of flattenRows(tab.getSettingDefinitions())) {
    if (!('render' in row)) {
      continue;
    }

    const rowExtension = castTo<DeclaredRow>(row);
    if (!checkPredicate(rowExtension.visible, true)) {
      continue;
    }

    const setting = new SettingEx(tab.containerEl);
    setting.setName(row.name);
    if (row.desc) {
      setting.setDesc(row.desc);
    }

    row.render(setting, castTo<SettingGroup>(null));
    setting.setDisabled(checkPredicate(rowExtension.disabled, false));
  }
}

/**
 * Assigns a property on the raw object behind a strict proxy, which throws on an unassigned property.
 *
 * @param strictProxiedObject - The strict-proxied object.
 * @param key - The property to seed.
 * @param value - The value to seed it with.
 */
function seedOnRawTarget(strictProxiedObject: object, key: string, value: unknown): void {
  const proxyWithTarget = castTo<Partial<Record<symbol, object>>>(strictProxiedObject);
  const rawTarget = proxyWithTarget[STRICT_PROXY_TARGET_SYMBOL] ?? strictProxiedObject;
  castTo<Record<string, unknown>>(rawTarget)[key] = value;
}

// The first tab a file builds pays the cold cost: setting components imported on demand, first-run JIT and,
// under coverage, instrumenting them. It costs about 2.5 times a warm build alone, and on a loaded machine
// that pushed the file's first case past the 5-second test timeout. Building one tab here moves that cost
// into a hook with its own bound, so no case's timeout depends on where it sits in the file.
const WARM_UP_HOOK_TIMEOUT_IN_MILLISECONDS = 30_000;

beforeAll(async () => {
  await initI18N(translationsMap);
  await createTab();
}, WARM_UP_HOOK_TIMEOUT_IN_MILLISECONDS);

describe('PluginSettingsTab', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    // `clearAllMocks` drops the recorded calls but keeps any implementation set by an earlier test, and
    // whether this one writes into the container is exactly what the overlap row's tests differ on.
    renderConflictWarningBannerMock.mockReset();
    hasActiveWarningConflictsMock.mockReset();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  describe('Consistent Attachments and Links overlap banner', () => {
    it('should hand the row element to the plugin gate, emptied first', async () => {
      renderConflictWarningBannerMock.mockImplementation((containerEl) => {
        containerEl.createDiv({ text: 'Overlap' });
      });
      const { tab } = await createTab();
      const setting = new SettingEx(tab.containerEl);
      setting.setName('Leftover');

      findConflictRow(tab).render(setting, castTo<SettingGroup>(null));

      expect(renderConflictWarningBannerMock).toHaveBeenCalledWith(setting.settingEl);
      expect(setting.settingEl.textContent).toBe('Overlap');
    });

    // The library renders nothing when no overlap holds, and an empty row is still a row — a divider and a
    // block of padding with nothing in it.
    it('should hide itself when no warning conflict holds', async () => {
      hasActiveWarningConflictsMock.mockReturnValue(false);
      const { tab } = await createTab();

      expect(isRowVisible(tab, '')).toBe(false);
    });

    it('should show itself while a warning conflict holds', async () => {
      hasActiveWarningConflictsMock.mockReturnValue(true);
      const { tab } = await createTab();

      expect(isRowVisible(tab, '')).toBe(true);
    });

    // A function, not a value: the gate re-evaluates as plugins are enabled and disabled while the tab is open,
    // and the tab re-reads a function form on every render.
    it('should re-read the gate on every evaluation', async () => {
      const { tab } = await createTab();
      hasActiveWarningConflictsMock.mockReturnValue(false);
      expect(isRowVisible(tab, '')).toBe(false);

      hasActiveWarningConflictsMock.mockReturnValue(true);

      expect(isRowVisible(tab, '')).toBe(true);
    });

    it('should stay out of the settings search', async () => {
      const { tab } = await createTab();
      expect(findConflictRow(tab).searchable).toBe(false);
    });
  });

  it('should be constructable', async () => {
    const { tab } = await createTab();
    expect(tab).toBeInstanceOf(PluginSettingsTab);
  });

  it('should render the expected settings', async () => {
    const { names } = await createTab((settings) => {
      settings.shouldFollowObsidianAttachmentLocation = false;
    });
    expect(names).toContain('Location for new attachments');
    expect(names).toContain('Generated attachment file name');
    expect(names).toContain('Duplicate name separator');
    expect(names).toContain('Attachment rename mode');
    expect(names).toContain('Keep the names of pasted image files that are not screenshots');
    expect(names).toContain('Screenshot file paths');
    expect(names).toContain('Rename attachments created by other plugins');
    expect(names).toContain('Renamed attachment file name');
    expect(names).toContain('Manually renamed attachment file name');
    expect(names).toContain('Move attachment to proper folder used by multiple notes mode');
    expect(names).toContain('Special characters');
    expect(names).toContain('Special characters replacement');
    expect(names).toContain('Should rename collected attachments');
    expect(names).toContain('Collected attachment file name');
    expect(names).toContain('Collect attachment used by multiple notes mode');
    expect(names).toContain('Skip collecting attachments referenced by a raw path');
    expect(names).toContain('Default image size');
    expect(names).toContain('Convert images to JPEG mode');
    expect(names).toContain('JPEG Quality');
    expect(names).toContain('Attachment unit folders');
    expect(names).toContain('Exclude paths from attachment collecting');
    expect(names).toContain('Custom tokens');
    expect(names).toContain('Markdown URL format');
    expect(names).toContain('Timeout in seconds');
  });

  it('should keep Core inline and expose every other group as a navigable sub-page', async () => {
    const { tab } = await createTab();
    // The overlap banner rides at the top as a bare ROW: Obsidian never calls `display()` once the declarative
    // definitions are non-empty, so there is nowhere else to put it.
    const [conflictBanner, quickSetup, coreGroup, ...pages] = tab.getSettingDefinitions();
    expect(castTo<SettingDefinitionRender>(conflictBanner).name).toBe('');
    expect(castTo<SettingDefinitionRender>(quickSetup).name).toBe('Quick setup');

    const core = castTo<SettingDefinitionGroup>(coreGroup);
    expect(core.type).toBe('group');
    expect(core.heading).toBe('Core');

    expect(pages.map((page) => castTo<SettingDefinitionPage>(page).name)).toEqual([
      'Original name storage',
      'Move/renames',
      'Templates by operation',
      'Special characters',
      'Collected attachments',
      'Images',
      'Path',
      'Custom tokens',
      'Advanced'
    ]);

    for (const page of pages) {
      const settingPage = castTo<SettingDefinitionPage>(page);
      expect(settingPage.type).toBe('page');
      // A page entry with no description reads as a bare label on the parent tab, which is the scrolling problem again.
      const desc = settingPage.desc;
      const descText = typeof desc === 'string' ? desc : desc?.textContent;
      expect(descText).toBeTypeOf('string');
      expect(descText).not.toBe('');
    }
  });

  describe('Templates by operation', () => {
    function getOperationPages(tab: PluginSettingsTab): SettingDefinitionPage[] {
      const page = tab.getSettingDefinitions()
        .map((item) => castTo<SettingDefinitionPage>(item))
        .find((item) => item.name === 'Templates by operation');
      return castTo<SettingDefinitionPage[]>(page?.items ?? []);
    }

    function getDisplayValue(page: SettingDefinitionPage): string {
      return typeof page.displayValue === 'function' ? page.displayValue() : page.displayValue ?? '';
    }

    function getRowNames(page: SettingDefinitionPage): string[] {
      return flattenRows(castTo<SettingDefinitionItem[]>(page.items ?? [])).map((row) => 'name' in row ? row.name : '');
    }

    it('should give every operation a page of its own, holding exactly its template rows', async () => {
      const { tab } = await createTab();
      const pages = getOperationPages(tab);
      expect(pages.map((page) => [page.type, page.name])).toEqual([
        ['page', 'Pasted screenshot'],
        ['page', 'Pasted file'],
        ['page', 'Dropped file'],
        ['page', 'Other new attachment'],
        ['page', 'Downloaded network image'],
        ['page', 'Collect attachments'],
        ['page', 'Note renamed or moved'],
        ['page', 'Rename attachments command']
      ]);
      expect(pages.map((page) => getRowNames(page))).toEqual([
        ['Pasted screenshot: folder path', 'Pasted screenshot: file name'],
        ['Pasted file: folder path', 'Pasted file: file name'],
        ['Dropped file: folder path', 'Dropped file: file name'],
        ['Other new attachment: folder path', 'Other new attachment: file name'],
        ['Downloaded network image: folder path', 'Downloaded network image: file name'],
        ['Should rename collected attachments', 'Collected attachment file name', 'Collected attachment folder path'],
        ['Renamed attachment file name'],
        ['Manually renamed attachment file name']
      ]);
    });

    it('should read Default on every operation of a fresh install', async () => {
      const { tab } = await createTab();
      expect(getOperationPages(tab).map((page) => getDisplayValue(page))).toEqual(Array.from({ length: 8 }, () => 'Default'));
    });

    it('should read Custom on an operation whose folder, file name or rename switch departs from the default', async () => {
      const { tab } = await createTab((settings) => {
        settings.droppedFileAttachmentFolderPath = 'drops';
        settings.renamedAttachmentFileName = '{{noteFileName}}';
        settings.shouldRenameCollectedAttachments = true;
      });
      expect(getOperationPages(tab).map((page) => [page.name, getDisplayValue(page)])).toEqual([
        ['Pasted screenshot', 'Default'],
        ['Pasted file', 'Default'],
        ['Dropped file', 'Custom'],
        ['Other new attachment', 'Default'],
        ['Downloaded network image', 'Default'],
        ['Collect attachments', 'Custom'],
        ['Note renamed or moved', 'Custom'],
        ['Rename attachments command', 'Default']
      ]);
    });

    it('should no longer list the operation rows on the pages they used to live on', async () => {
      const { tab } = await createTab();
      const topLevelPages = tab.getSettingDefinitions().map((item) => castTo<SettingDefinitionPage>(item));
      const collectedPage = ensureNonNullable(topLevelPages.find((page) => page.name === 'Collected attachments'));
      const moveRenamesPage = ensureNonNullable(topLevelPages.find((page) => page.name === 'Move/renames'));
      expect(getRowNames(collectedPage)).not.toContain('Collected attachment file name');
      expect(getRowNames(moveRenamesPage)).not.toContain('Renamed attachment file name');
      expect(getRowNames(moveRenamesPage)).not.toContain('Manually renamed attachment file name');
    });
  });

  describe('Template preview', () => {
    type PreviewParams = Parameters<AttachmentPathManager['previewNewAttachmentPath']>[0];

    interface PreviewManager {
      readonly manager: AttachmentPathManager;
      readonly previewNewAttachmentPath: Mock<(params: PreviewParams) => Promise<string>>;
    }

    interface RenderedPreview {
      readonly cleanup: unknown;
      readonly setting: SettingEx;
    }

    function createPreviewManager(answer: (params: PreviewParams) => Promise<string>): PreviewManager {
      const previewNewAttachmentPath = vi.fn(answer);
      return {
        manager: strictProxy<AttachmentPathManager>({ previewNewAttachmentPath }),
        previewNewAttachmentPath
      };
    }

    async function renderPreview(row: SettingDefinitionRender, tab: PluginSettingsTab): Promise<RenderedPreview> {
      const setting = new SettingEx(tab.containerEl);
      setting.setName(row.name);
      const cleanup = row.render(setting, castTo<SettingGroup>(null));
      await waitForAllAsyncOperations();
      return { cleanup, setting };
    }

    function getCodes(setting: SettingEx): (null | string)[] {
      return [...setting.descEl.querySelectorAll('code')].map((code) => code.textContent);
    }

    it('should declare no preview row when the tab has no resolver', async () => {
      const { tab } = await createTab();
      expect(findRows(tab, 'Preview')).toHaveLength(0);
    });

    it('should preview the core templates and each new-attachment operation, with its own sample file', async () => {
      const { manager, previewNewAttachmentPath } = createPreviewManager(async (params) => {
        await noopAsync();
        return `assets/${params.attachmentFileName}`;
      });
      const { tab } = await createTab(undefined, undefined, null, manager);
      const rows = findRows(tab, 'Preview');
      expect(rows).toHaveLength(6);

      const { setting } = await renderPreview(ensureNonNullable(rows[0]), tab);
      expect(getCodes(setting)).toEqual(['Pasted image.png', 'Example folder/Example note.md', 'assets/Pasted image.png']);

      previewNewAttachmentPath.mockClear();
      for (const row of rows.slice(1)) {
        await renderPreview(row, tab);
      }
      expect(previewNewAttachmentPath.mock.calls.map(([params]) => [params.newAttachmentOperation, params.attachmentFileName])).toEqual([
        [NewAttachmentOperation.PastedImage, 'Pasted image.png'],
        [NewAttachmentOperation.PastedFile, 'Document.pdf'],
        [NewAttachmentOperation.DroppedFile, 'Document.pdf'],
        [NewAttachmentOperation.Other, 'Document.pdf'],
        [NewAttachmentOperation.DownloadedNetworkImage, 'Pasted image.png']
      ]);
    });

    it('should preview for the open note when there is one', async () => {
      const { manager, previewNewAttachmentPath } = createPreviewManager(async () => {
        await noopAsync();
        return 'x.png';
      });
      const { tab } = await createTab(undefined, undefined, null, manager);
      vi.spyOn(tab.app.workspace, 'getActiveFile').mockReturnValue(castTo<TFile>({ extension: 'md', path: 'Projects/Plan.md' }));

      await renderPreview(ensureNonNullable(findRows(tab, 'Preview')[0]), tab);

      expect(previewNewAttachmentPath).toHaveBeenLastCalledWith(expect.objectContaining({ noteFilePath: 'Projects/Plan.md' }));
    });

    it('should show why the templates cannot be resolved', async () => {
      const { manager } = createPreviewManager(async () => {
        await noopAsync();
        throw new Error('Unknown token \'oops\'.');
      });
      const { tab } = await createTab(undefined, undefined, null, manager);

      const { setting } = await renderPreview(ensureNonNullable(findRows(tab, 'Preview')[0]), tab);

      expect(setting.descEl.textContent).toContain('Unknown token \'oops\'.');
      expect(getCodes(setting)).toEqual(['Example folder/Example note.md']);
    });

    it('should show a thrown value that is not an Error as text', async () => {
      const { manager } = createPreviewManager(async () => {
        await noopAsync();
        // eslint-disable-next-line @typescript-eslint/only-throw-error -- A custom token script can throw anything.
        throw 'plain text';
      });
      const { tab } = await createTab(undefined, undefined, null, manager);

      const { setting } = await renderPreview(ensureNonNullable(findRows(tab, 'Preview')[0]), tab);

      expect(setting.descEl.textContent).toContain('plain text');
    });

    it('should keep the newest answer when an older one arrives after it', async () => {
      // Answered at once while `createTab` renders its own rows, then held until the test releases each answer.
      let shouldDefer = false;
      const deferred: ((value: string) => void)[] = [];
      const { manager } = createPreviewManager(async () => {
        if (!shouldDefer) {
          await noopAsync();
          return 'initial.png';
        }
        return await new Promise<string>((resolve) => {
          deferred.push(resolve);
        });
      });
      const { tab, textLikeComponents } = await createTab(undefined, undefined, null, manager);
      await waitForAllAsyncOperations();
      shouldDefer = true;

      // The first deferred request is this row's render; typing then asks every rendered row again, this one included.
      const row = ensureNonNullable(findRows(tab, 'Preview')[0]);
      const setting = new SettingEx(tab.containerEl);
      row.render(setting, castTo<SettingGroup>(null));
      const firstRequestCount = deferred.length;
      findComponent(textLikeComponents, 'Generated attachment file name').setValue('typed');
      await vi.waitFor(() => {
        expect(deferred.length).toBeGreaterThan(firstRequestCount);
      });

      for (const resolve of deferred.slice(firstRequestCount)) {
        resolve('newer.png');
      }
      await vi.waitFor(() => {
        expect(getCodes(setting).at(-1)).toBe('newer.png');
      });
      for (const resolve of deferred.slice(0, firstRequestCount)) {
        resolve('older.png');
      }
      await waitForAllAsyncOperations();

      expect(getCodes(setting).at(-1)).toBe('newer.png');
    });

    it('should recompute as the user types a template, until the row is torn down', async () => {
      let pluginSettingsComponent: null | PluginSettingsComponent = null;
      const { manager, previewNewAttachmentPath } = createPreviewManager(async () => {
        await noopAsync();
        return `assets/${ensureNonNullable(pluginSettingsComponent).settings.generatedAttachmentFileName}.png`;
      });
      const created = await createTab(undefined, undefined, null, manager);
      pluginSettingsComponent = created.pluginSettingsComponent;
      const { cleanup, setting } = await renderPreview(ensureNonNullable(findRows(created.tab, 'Preview')[0]), created.tab);

      findComponent(created.textLikeComponents, 'Generated attachment file name').setValue('typed');
      await waitForAllAsyncOperations();
      expect(getCodes(setting).at(-1)).toBe('assets/typed.png');

      castTo<() => void>(cleanup)();
      previewNewAttachmentPath.mockClear();
      findComponent(created.textLikeComponents, 'Generated attachment file name').setValue('again');
      await waitForAllAsyncOperations();
      // `createTab` rendered every preview row once, and those are still up; only the one torn down is not asked again.
      expect(previewNewAttachmentPath).toHaveBeenCalledTimes(findRows(created.tab, 'Preview').length);
    });
  });

  it('should keep every declared row reachable after the split into sub-pages', async () => {
    const { tab } = await createTab();
    expect(flattenRows(tab.getSettingDefinitions())).toHaveLength(EXPECTED_ROW_COUNT);
  });

  it('saves the manual rename template from its field', async () => {
    const { pluginSettingsComponent, textLikeComponents } = await createTab();
    findComponent(textLikeComponents, 'Manually renamed attachment file name').setValue('{{noteFileName}}-{{sequenceNumber}}');
    await waitForAllAsyncOperations();
    expect(pluginSettingsComponent.settings.manuallyRenamedAttachmentFileName).toBe('{{noteFileName}}-{{sequenceNumber}}');
  });

  it.each(
    [
      ['Pasted screenshot: folder path', 'pastedImageAttachmentFolderPath'],
      ['Pasted screenshot: file name', 'pastedImageAttachmentFileName'],
      ['Pasted file: folder path', 'pastedFileAttachmentFolderPath'],
      ['Pasted file: file name', 'pastedFileAttachmentFileName'],
      ['Dropped file: folder path', 'droppedFileAttachmentFolderPath'],
      ['Dropped file: file name', 'droppedFileAttachmentFileName'],
      ['Other new attachment: folder path', 'otherNewAttachmentFolderPath'],
      ['Other new attachment: file name', 'otherNewAttachmentFileName']
    ] as const
  )('saves the new-attachment operation template %s', async (name, propertyName) => {
    const { pluginSettingsComponent, textLikeComponents } = await createTab();
    findComponent(textLikeComponents, name).setValue('{{noteFileName}}');
    await waitForAllAsyncOperations();
    expect(pluginSettingsComponent.settings[propertyName]).toBe('{{noteFileName}}');
  });

  it('saves the inserted-link-text token template from its Advanced field', async () => {
    const { pluginSettingsComponent, textLikeComponents } = await createTab();
    findComponent(textLikeComponents, 'Inserted link text').setValue('{{originalAttachmentFileName}}');
    await waitForAllAsyncOperations();
    expect(pluginSettingsComponent.settings.insertedLinkText).toBe('{{originalAttachmentFileName}}');
  });

  it('renders both tokens in the Inserted link text description as code', async () => {
    const { tab } = await createTab();
    const row = flattenRows(tab.getSettingDefinitions()).find((candidate) => candidate.name === 'Inserted link text');
    const desc = row?.desc;
    expect(desc).toBeInstanceOf(DocumentFragment);
    const container = createDiv();
    container.append(castTo<DocumentFragment>(desc));
    expect([...container.querySelectorAll('code')].map((code) => code.textContent)).toEqual([
      '{{attachmentFileName}}',
      '{{originalAttachmentFileName}}'
    ]);
    expect(container.textContent).toContain('Use {{attachmentFileName}} to show the attachment name');
  });

  it('renders the original-name token in the storage page description and advice as code, and each history root', async () => {
    const storage = strictProxy<OriginalAttachmentNamesComponent>({
      isObsidianSyncProvider: false,
      isSyncEnabled: false,
      transportRoots: ['Plugin data/a', 'Plugin data/b']
    });
    const { tab } = await createTab(undefined, storage);
    const storagePage = castTo<SettingDefinitionPage>(
      tab.getSettingDefinitions().find(
        (definition) => castTo<SettingDefinitionPage>(definition).name === 'Original name storage'
      )
    );
    const pageDesc = createDiv();
    pageDesc.append(castTo<DocumentFragment>(storagePage.desc));
    expect([...pageDesc.querySelectorAll('code')].map((code) => code.textContent)).toEqual(['{{originalAttachmentFileName}}']);

    const advice = tab.containerEl.querySelector('.original-name-storage-advice');
    expect([...(advice?.querySelectorAll('code') ?? [])].map((code) => code.textContent)).toEqual(['{{originalAttachmentFileName}}']);
    const roots = tab.containerEl.querySelector('.original-name-storage-roots');
    expect([...(roots?.querySelectorAll('code') ?? [])].map((code) => code.textContent)).toEqual(['Plugin data/a', 'Plugin data/b']);
  });

  it.each(['Set up Obsidian Sync', 'Set up external sync'])('asks for device setup before enabling transport: %s', async (label) => {
    let isEnabled = false;
    const setSyncEnabled = vi.fn(async (shouldEnable: boolean) => {
      await noopAsync();
      isEnabled = shouldEnable;
    });
    const storage = strictProxy<OriginalAttachmentNamesComponent>({
      isObsidianSyncProvider: false,
      get isSyncEnabled(): boolean {
        return isEnabled;
      },
      relocate: vi.fn(async () => {
        await noopAsync();
      }),
      setSyncEnabled,
      transportRoots: ['Plugin data/obsidian-custom-attachment-location/original-attachment-names-v1']
    });
    const { buttons } = await createTab(undefined, storage, createSyncInstance({ isCarried: true }));
    const button = buttons.find((candidate) => candidate.buttonEl.textContent === label);
    expect(button).toBeDefined();
    button?.simulateClick__();
    await waitForAllAsyncOperations();
    expect(confirm).toHaveBeenCalledWith(expect.objectContaining({ title: 'Enable original name synchronization?' }));
    expect(setSyncEnabled).toHaveBeenCalledWith(true, { shouldUseObsidianSync: label === 'Set up Obsidian Sync' });
    expect(isEnabled).toBe(true);
  });

  it.each([
    ['Sync off', null, false, 'Obsidian Sync is not connected to a remote vault on this device'],
    ['Sync on without a remote vault', createSyncInstance({ remoteVaultId: '' }), true, 'Obsidian Sync is not connected to a remote vault on this device'],
    ['Sync connected, a template reads the name', createSyncInstance({ isCarried: true }), true, 'Recommended: this vault uses Obsidian Sync and a template reads {{originalAttachmentFileName}}'],
    ['Sync connected, no template reads the name', createSyncInstance({ isCarried: true }), false, 'no template reads {{originalAttachmentFileName}}']
  ])('advises a local-only device: %s', async (_label, syncInstance, doesTemplateReadOriginalName, expected) => {
    const storage = strictProxy<OriginalAttachmentNamesComponent>({ isObsidianSyncProvider: false, isSyncEnabled: false, transportRoots: [] });
    const { tab } = await createTab(
      (settings) => {
        settings.generatedAttachmentFileName = doesTemplateReadOriginalName ? '{{originalAttachmentFileName}}' : 'file';
      },
      storage,
      syncInstance
    );
    expect(tab.containerEl.querySelector('.original-name-storage-advice')?.textContent).toContain(expected);
  });

  it('warns a device set up for Obsidian Sync that Sync is no longer connected, and says nothing otherwise', async () => {
    const obsidianStorage = strictProxy<OriginalAttachmentNamesComponent>({ isObsidianSyncProvider: true, isSyncEnabled: true, transportRoots: [] });
    const { tab } = await createTab(undefined, obsidianStorage);
    expect(tab.containerEl.querySelector('.original-name-storage-advice')?.textContent).toContain('Obsidian Sync is not connected to a remote vault here');

    const externalStorage = strictProxy<OriginalAttachmentNamesComponent>({ isObsidianSyncProvider: false, isSyncEnabled: true, transportRoots: [] });
    const { tab: externalTab } = await createTab(undefined, externalStorage);
    expect(externalTab.containerEl.querySelector('.original-name-storage-advice')).toBeNull();
  });

  it('refuses Obsidian Sync setup without a remote vault, and offers no checklist', async () => {
    const setSyncEnabled = vi.fn(async () => {
      await noopAsync();
    });
    const storage = strictProxy<OriginalAttachmentNamesComponent>({ isObsidianSyncProvider: false, isSyncEnabled: false, setSyncEnabled, transportRoots: [] });
    const { buttons } = await createTab(undefined, storage, createSyncInstance({ remoteVaultId: '' }));
    buttons.find((button) => button.buttonEl.textContent === 'Set up Obsidian Sync')?.simulateClick__();
    await waitForAllAsyncOperations();
    expect(vi.mocked(alert).mock.calls[0]?.[0].message).toContain('Connect it in Settings → Sync first');
    expect(confirm).not.toHaveBeenCalled();
    expect(setSyncEnabled).not.toHaveBeenCalled();
  });

  it('refuses Obsidian Sync setup when Sync would not carry a history location', async () => {
    const setSyncEnabled = vi.fn(async () => {
      await noopAsync();
    });
    const storage = strictProxy<OriginalAttachmentNamesComponent>({ isObsidianSyncProvider: false, isSyncEnabled: false, setSyncEnabled, transportRoots: ['Plugin data/obsidian-custom-attachment-location/original-attachment-names-v1'] });
    const syncInstance = createSyncInstance({ isCarried: (path) => path.startsWith('Plugin data/') });
    const { buttons } = await createTab(
      (settings) => {
        settings.pluginDataFolder = 'Meta/Sync data';
      },
      storage,
      syncInstance
    );
    buttons.find((button) => button.buttonEl.textContent === 'Set up Obsidian Sync')?.simulateClick__();
    await waitForAllAsyncOperations();
    expect(syncInstance.filter.allowSyncFile).toHaveBeenCalledWith('Plugin data/obsidian-custom-attachment-location/original-attachment-names-v1/history.json', false);
    expect(vi.mocked(alert).mock.calls[0]?.[0].message).toContain('would not carry Meta/Sync data/obsidian-custom-attachment-location/original-attachment-names-v1');
    expect(confirm).not.toHaveBeenCalled();
    expect(setSyncEnabled).not.toHaveBeenCalled();
  });

  it('leaves local-only history alone when setup is cancelled', async () => {
    vi.mocked(confirm).mockResolvedValue(false);
    const setSyncEnabled = vi.fn(async () => {
      await noopAsync();
    });
    const storage = strictProxy<OriginalAttachmentNamesComponent>({ isObsidianSyncProvider: false, isSyncEnabled: false, setSyncEnabled, transportRoots: [] });
    const { buttons } = await createTab(undefined, storage);
    buttons.find((button) => button.buttonEl.textContent === 'Set up external sync')?.simulateClick__();
    await waitForAllAsyncOperations();
    expect(confirm).toHaveBeenCalled();
    expect(setSyncEnabled).not.toHaveBeenCalled();
  });

  it.each([true, false])('rejects hidden history for Obsidian Sync (retained root: %s)', async (hasHiddenRoot) => {
    const setSyncEnabled = vi.fn(async () => {
      await noopAsync();
    });
    const storage = strictProxy<OriginalAttachmentNamesComponent>({ isObsidianSyncProvider: false, isSyncEnabled: false, setSyncEnabled, transportRoots: hasHiddenRoot ? ['Meta/.names/plugin/store'] : [] });
    const { buttons } = await createTab((settings) => {
      settings.shouldAllowHiddenPluginDataFolder = true;
      settings.pluginDataFolder = hasHiddenRoot ? 'Plugin data' : 'Meta/.names';
    }, storage);
    buttons.find((button) => button.buttonEl.textContent === 'Set up Obsidian Sync')?.simulateClick__();
    await waitForAllAsyncOperations();
    expect(vi.mocked(alert).mock.calls[0]?.[0].message).toContain('hidden history');
    expect(setSyncEnabled).not.toHaveBeenCalled();
  });

  it('applies the saved folder explicitly and can disable this device without deleting history', async () => {
    let isSyncEnabled = true;
    const setSyncEnabled = vi.fn(async (isEnabled: boolean) => {
      await noopAsync();
      isSyncEnabled = isEnabled;
    });
    const relocate = vi.fn(async () => {
      await noopAsync();
    });
    const storage = strictProxy<OriginalAttachmentNamesComponent>({
      isObsidianSyncProvider: false,
      get isSyncEnabled(): boolean {
        return isSyncEnabled;
      },
      relocate,
      setSyncEnabled,
      transportRoots: []
    });
    const { buttons } = await createTab((settings) => {
      settings.pluginDataFolder = '99-Meta/Names';
    }, storage);
    buttons.find((button) => button.buttonEl.textContent === 'Apply folder')?.simulateClick__();
    await waitForAllAsyncOperations();
    expect(relocate).toHaveBeenCalledWith('99-Meta/Names');
    const disableButton = buttons.find((button) => button.buttonEl.textContent === 'Disable sync on this device');
    expect(disableButton?.disabled).toBe(false);
    disableButton?.simulateClick__();
    await waitForAllAsyncOperations();
    expect(setSyncEnabled).toHaveBeenCalledWith(false);
    // A device already keeping its history locally has nothing to disable, so the button says so.
    expect(disableButton?.disabled).toBe(true);
  });

  it.each([true, false])('asks before applying a folder that holds other files (confirmed: %s)', async (isConfirmed) => {
    vi.mocked(confirm).mockResolvedValue(isConfirmed);
    const relocate = vi.fn(async () => {
      await noopAsync();
    });
    const storage = strictProxy<OriginalAttachmentNamesComponent>({ isObsidianSyncProvider: false, isSyncEnabled: true, relocate, transportRoots: [] });
    const { buttons, tab } = await createTab((settings) => {
      settings.pluginDataFolder = 'Work notes';
    }, storage);
    await tab.app.vault.adapter.mkdir('Work notes');
    await tab.app.vault.adapter.write('Work notes/Note.md', 'my note');
    buttons.find((button) => button.buttonEl.textContent === 'Apply folder')?.simulateClick__();
    await waitForAllAsyncOperations();
    expect(vi.mocked(confirm).mock.calls[0]?.[0].message).toContain('Work notes already holds other files');
    if (isConfirmed) {
      expect(relocate).toHaveBeenCalledWith('Work notes');
    } else {
      expect(relocate).not.toHaveBeenCalled();
    }
  });

  it('shows the relocation error so conflicting history cannot be silently replaced', async () => {
    const storage = strictProxy<OriginalAttachmentNamesComponent>({
      isObsidianSyncProvider: false,
      isSyncEnabled: true,
      relocate: vi.fn(async () => {
        await noopAsync();
        throw new Error('conflicting history');
      }),
      transportRoots: []
    });
    const { buttons } = await createTab(undefined, storage);
    buttons.find((button) => button.buttonEl.textContent === 'Apply folder')?.simulateClick__();
    await waitForAllAsyncOperations();
    expect(alert).toHaveBeenCalledWith(expect.objectContaining({ message: 'Error: conflicting history' }));
  });

  it('should enable debouncing of custom token validation while displayed', async () => {
    const { pluginSettingsComponent } = await createTab();
    expect(pluginSettingsComponent.shouldDebounceCustomTokensValidation).toBe(true);
  });

  it('should disable debouncing of custom token validation when hidden', async () => {
    const { pluginSettingsComponent, tab } = await createTab();
    tab.hide();
    expect(pluginSettingsComponent.shouldDebounceCustomTokensValidation).toBe(false);
  });

  it('should revalidate when hidden, so tokens whose debounced registration was cancelled are registered', async () => {
    const { pluginSettingsComponent, tab } = await createTab();
    const revalidateSpy = vi.spyOn(pluginSettingsComponent, 'revalidate');
    tab.hide();
    await vi.waitFor(() => {
      expect(revalidateSpy).toHaveBeenCalled();
    });
  });

  it('should cancel the debounced custom-token registration when the row is torn down', async () => {
    const { tab } = await createTab();

    // Obsidian calls the cleanup a row's `render` returns before the row is re-rendered or removed.
    const row = findRow(tab, 'Custom tokens');
    const setting = new SettingEx(tab.containerEl);
    setting.setName(row.name);
    const cleanup = row.render(setting, castTo<SettingGroup>(null));

    expect(cleanup).toBeTypeOf('function');
    expect(() => {
      castTo<() => void>(cleanup)();
    }).not.toThrow();
  });

  it('should re-evaluate the predicates when the download-network-images toggle changes', async () => {
    const { tab, toggles } = await createTab();

    const refreshDomStateSpy = vi.fn();
    tab.refreshDomState = refreshDomStateSpy;
    const captured = toggles.find((entry) => entry.name === 'Download network images');
    expect(captured).toBeDefined();
    captured?.toggle.setValue(true);
    await waitForAllAsyncOperations();
    expect(refreshDomStateSpy).toHaveBeenCalled();
  });

  it('should re-evaluate the predicates when the follow-Obsidian toggle changes', async () => {
    const { tab, toggles } = await createTab();

    const refreshDomStateSpy = vi.fn();
    tab.refreshDomState = refreshDomStateSpy;
    const captured = toggles.find((entry) => entry.name === 'Follow Obsidian attachment location');
    expect(captured).toBeDefined();
    // On by default, so switching it OFF is the change a user makes.
    captured?.toggle.setValue(false);
    await waitForAllAsyncOperations();
    expect(refreshDomStateSpy).toHaveBeenCalled();
  });

  it('should hide the location template by default, because a fresh install follows Obsidian', async () => {
    const { names } = await createTab();
    expect(names).toContain('Follow Obsidian attachment location');
    expect(names).not.toContain('Location for new attachments');
  });

  it('should hide the location template while the plugin follows Obsidian\'s own location', async () => {
    const { names } = await createTab((settings) => {
      settings.shouldFollowObsidianAttachmentLocation = true;
    });
    expect(names).toContain('Follow Obsidian attachment location');
    expect(names).not.toContain('Location for new attachments');
  });

  it('should show the location template while the plugin uses its own template', async () => {
    const { names } = await createTab((settings) => {
      settings.shouldFollowObsidianAttachmentLocation = false;
    });
    expect(names).toContain('Location for new attachments');
  });

  it('should render the network image download timeout setting when downloading is enabled', async () => {
    const { names } = await createTab((settings) => {
      settings.downloadNetworkImages = true;
    });
    expect(names).toContain('Network image download timeout in seconds');
  });

  it('should not render the network image download timeout setting when downloading is disabled', async () => {
    const { names } = await createTab();
    expect(names).not.toContain('Network image download timeout in seconds');
  });

  it('should re-evaluate the predicates when the convert-images-to-JPEG dropdown changes', async () => {
    const { tab, textLikeComponents } = await createTab();

    const refreshDomStateSpy = vi.fn();
    tab.refreshDomState = refreshDomStateSpy;
    const captured = textLikeComponents.find((entry) => entry.name === 'Convert images to JPEG mode');
    expect(captured).toBeDefined();
    captured?.setValue(ConvertImagesToJpegMode.AllImages);
    await waitForAllAsyncOperations();
    expect(refreshDomStateSpy).toHaveBeenCalled();
  });

  it('should disable the preserve-metadata row while nothing is being converted', async () => {
    // Nothing is re-encoded in `None` mode, so there is no metadata loss for the row to prevent.
    const { tab } = await createTab();
    expect(isRowDisabled(tab)).toBe(true);
  });

  it('should enable the preserve-metadata row once images are converted', async () => {
    const { tab } = await createTab((settings) => {
      settings.convertImagesToJpegMode = ConvertImagesToJpegMode.AllImages;
    });
    expect(isRowDisabled(tab)).toBe(false);
  });

  it('should do nothing when resetting custom tokens that already match the sample', async () => {
    const { buttons, pluginSettingsComponent } = await createTab();
    await pluginSettingsComponent.editAndSave((settings) => {
      // eslint-disable-next-line unicorn/name-replacements -- `customTokensStr` is a persisted `data.json` settings key; renaming it would silently drop the user's custom tokens.
      settings.customTokensStr = SAMPLE_CUSTOM_TOKENS;
    });
    const button = getResetButton(buttons);
    button.simulateClick__();
    await waitForAllAsyncOperations();
    expect(confirm).not.toHaveBeenCalled();
    expect(pluginSettingsComponent.settings.customTokensStr).toBe(SAMPLE_CUSTOM_TOKENS);
  });

  it('should reset custom tokens directly when there is no existing code', async () => {
    const { buttons, pluginSettingsComponent } = await createTab();
    expect(pluginSettingsComponent.settings.customTokensStr).toBe('');
    const button = getResetButton(buttons);
    button.simulateClick__();
    await waitForAllAsyncOperations();
    expect(confirm).not.toHaveBeenCalled();
    expect(pluginSettingsComponent.settings.customTokensStr).toBe(SAMPLE_CUSTOM_TOKENS);
  });

  it('should reset custom tokens after confirmation when existing code is present', async () => {
    vi.mocked(confirm).mockResolvedValue(true);
    const { buttons, pluginSettingsComponent } = await createTab();
    await pluginSettingsComponent.editAndSave((settings) => {
      // eslint-disable-next-line unicorn/name-replacements -- `customTokensStr` is a persisted `data.json` settings key; renaming it would silently drop the user's custom tokens.
      settings.customTokensStr = 'registerCustomToken(\'foo\', () => \'bar\');';
    });
    const button = getResetButton(buttons);
    button.simulateClick__();
    await waitForAllAsyncOperations();
    expect(confirm).toHaveBeenCalled();
    expect(pluginSettingsComponent.settings.customTokensStr).toBe(SAMPLE_CUSTOM_TOKENS);
  });

  it('should keep custom tokens when the reset confirmation is cancelled', async () => {
    vi.mocked(confirm).mockResolvedValue(false);
    const { buttons, pluginSettingsComponent } = await createTab();
    const existingCode = 'registerCustomToken(\'foo\', () => \'bar\');';
    await pluginSettingsComponent.editAndSave((settings) => {
      // eslint-disable-next-line unicorn/name-replacements -- `customTokensStr` is a persisted `data.json` settings key; renaming it would silently drop the user's custom tokens.
      settings.customTokensStr = existingCode;
    });
    const button = getResetButton(buttons);
    button.simulateClick__();
    await waitForAllAsyncOperations();
    expect(confirm).toHaveBeenCalled();
    expect(pluginSettingsComponent.settings.customTokensStr).toBe(existingCode);
  });

  it('should normalize and trim the attachment folder path when its value changes', async () => {
    const { pluginSettingsComponent, textLikeComponents } = await createTab((settings) => {
      settings.shouldFollowObsidianAttachmentLocation = false;
    });
    const component = findComponent(textLikeComponents, 'Location for new attachments');
    component.setValue('assets/folder   ');
    await waitForAllAsyncOperations();
    expect(pluginSettingsComponent.settings.attachmentFolderPath).toBe('assets/folder');
  });

  it('should normalize and trim the collected attachment folder path when its value changes', async () => {
    const { pluginSettingsComponent, textLikeComponents } = await createTab();
    const component = findComponent(textLikeComponents, 'Collected attachment folder path');
    const attachmentFolderPathBefore = pluginSettingsComponent.settings.attachmentFolderPath;
    component.setValue('exported/folder   ');
    await waitForAllAsyncOperations();
    expect(pluginSettingsComponent.settings.collectedAttachmentFolderPath).toBe('exported/folder');
    // The destination for NEW attachments is untouched: decoupling the two is the whole point of the row.
    expect(pluginSettingsComponent.settings.attachmentFolderPath).toBe(attachmentFolderPathBefore);
  });

  it('should store the duplicate name separator with restored space characters', async () => {
    const { pluginSettingsComponent, textLikeComponents } = await createTab();
    const component = findComponent(textLikeComponents, 'Duplicate name separator');
    component.setValue('␣');
    await waitForAllAsyncOperations();
    expect(pluginSettingsComponent.settings.duplicateNameSeparator).toBe(' ');
  });

  it('should store the special characters with restored space characters', async () => {
    const { pluginSettingsComponent, textLikeComponents } = await createTab();
    const component = findComponent(textLikeComponents, 'Special characters');
    component.setValue('a␣b');
    await waitForAllAsyncOperations();
    expect(pluginSettingsComponent.settings.specialCharacters).toBe('a b');
  });

  it('should store the special characters replacement with restored space characters', async () => {
    const { pluginSettingsComponent, textLikeComponents } = await createTab();
    const component = findComponent(textLikeComponents, 'Special characters replacement');
    component.setValue('x␣y');
    await waitForAllAsyncOperations();
    expect(pluginSettingsComponent.settings.specialCharactersReplacement).toBe('x y');
  });

  it('should visualize whitespace as the value is typed into the duplicate name separator', async () => {
    const { textLikeComponents } = await createTab();
    const component = findComponent(textLikeComponents, 'Duplicate name separator');
    const inputEl = component.inputEl;
    expect(inputEl).toBeDefined();
    if (!inputEl) {
      return;
    }
    inputEl.value = 'a b';
    inputEl.dispatchEvent(new Event('input'));
    expect(inputEl.value).toBe('a␣b');
  });

  it('should convert the selected JPEG quality back to a number', async () => {
    const { pluginSettingsComponent, textLikeComponents } = await createTab();
    const component = findComponent(textLikeComponents, 'JPEG Quality');
    component.setValue('0.50');
    await waitForAllAsyncOperations();
    expect(pluginSettingsComponent.settings.jpegQuality).toBe(0.5);
  });

  it('should bind the attachment rename mode dropdown', async () => {
    const { pluginSettingsComponent, textLikeComponents } = await createTab();
    const component = findComponent(textLikeComponents, 'Attachment rename mode');
    component.setValue(AttachmentRenameMode.All);
    await waitForAllAsyncOperations();
    expect(pluginSettingsComponent.settings.attachmentRenameMode).toBe(AttachmentRenameMode.All);
  });

  it('should bind the default image size text field', async () => {
    const { pluginSettingsComponent, textLikeComponents } = await createTab();
    const component = findComponent(textLikeComponents, 'Default image size');
    component.setValue('300px');
    await waitForAllAsyncOperations();
    expect(pluginSettingsComponent.settings.defaultImageSize).toBe('300px');
  });

  it('should bind the timeout number field', async () => {
    const { pluginSettingsComponent, textLikeComponents } = await createTab();
    const component = findComponent(textLikeComponents, 'Timeout in seconds');
    component.setValue('42');
    await waitForAllAsyncOperations();
    expect(pluginSettingsComponent.settings.timeoutInSeconds).toBe(42);
  });

  it('should offer the bulk-operation commit setting on desktop only', async () => {
    // The commits are made by the system git, which a mobile app cannot run.
    const { tab } = await createTab();
    const wasDesktopApp = Platform.isDesktopApp;
    try {
      Platform.isDesktopApp = true;
      expect(isRowVisible(tab, 'Commit bulk operations to git')).toBe(true);
      Platform.isDesktopApp = false;
      expect(isRowVisible(tab, 'Commit bulk operations to git')).toBe(false);
    } finally {
      Platform.isDesktopApp = wasDesktopApp;
    }
  });

  it('should hide the plugin picker while no list mode is selected', async () => {
    // `None` and `All` never consult a plugin id, so a list of plugins would be a control that does nothing.
    const { names, tab } = await createTab();
    expect(isRowVisible(tab, 'Plugins')).toBe(false);
    expect(names).not.toContain('Plugins');
  });

  it('should show the plugin picker for the include mode', async () => {
    const { names, tab } = await createTab((settings) => {
      settings.renameAttachmentsCreatedByOtherPluginsMode = RenameAttachmentsCreatedByOtherPluginsMode.OnlyListedPlugins;
    });
    expect(isRowVisible(tab, 'Plugins')).toBe(true);
    expect(names).toContain('Plugins');
  });

  it('should show the plugin picker for the exclude mode', async () => {
    const { tab } = await createTab((settings) => {
      settings.renameAttachmentsCreatedByOtherPluginsMode = RenameAttachmentsCreatedByOtherPluginsMode.AllExceptListedPlugins;
    });
    expect(isRowVisible(tab, 'Plugins')).toBe(true);
  });

  it('should re-evaluate the predicates when the rename-by-other-plugins dropdown changes', async () => {
    const { tab, textLikeComponents } = await createTab();

    const refreshDomStateSpy = vi.fn();
    tab.refreshDomState = refreshDomStateSpy;
    const captured = textLikeComponents.find((entry) => entry.name === 'Rename attachments created by other plugins');
    expect(captured).toBeDefined();
    captured?.setValue(RenameAttachmentsCreatedByOtherPluginsMode.OnlyListedPlugins);
    await waitForAllAsyncOperations();
    expect(refreshDomStateSpy).toHaveBeenCalled();
  });

  it('should bind the plugin picker', async () => {
    const { multipleDropdownComponents, pluginSettingsComponent } = await createTab((settings) => {
      settings.renameAttachmentsCreatedByOtherPluginsMode = RenameAttachmentsCreatedByOtherPluginsMode.OnlyListedPlugins;
      // Offered as an option because it is already stored, even though no manifest names it.
      settings.otherPluginIdsForAttachmentRename = ['media-extended'];
    });
    const component = findMultipleValueComponent(multipleDropdownComponents, 'Plugins');
    component.setValue(['media-extended']);
    await waitForAllAsyncOperations();
    expect(pluginSettingsComponent.settings.otherPluginIdsForAttachmentRename).toStrictEqual(['media-extended']);
  });

  it('should hide the ownerless-scan paths while the mode does not consult them', async () => {
    // Off and entire-vault both ignore the list, so showing it would be a control that decides nothing.
    const { names, tab } = await createTab();
    expect(isRowVisible(tab, 'Paths to look in')).toBe(false);
    expect(names).not.toContain('Paths to look in');

    const { tab: entireVaultTab } = await createTab((settings) => {
      settings.orphanAttachmentScanMode = OrphanAttachmentScanMode.EntireVault;
    });
    expect(isRowVisible(entireVaultTab, 'Paths to look in')).toBe(false);
  });

  it('should show the ownerless-scan paths for the listed-paths mode', async () => {
    const { names, tab } = await createTab((settings) => {
      settings.orphanAttachmentScanMode = OrphanAttachmentScanMode.ListedPaths;
    });
    expect(isRowVisible(tab, 'Paths to look in')).toBe(true);
    expect(names).toContain('Paths to look in');
  });

  it('should re-evaluate the predicates when the ownerless-scan dropdown changes', async () => {
    const { tab, textLikeComponents } = await createTab();

    const refreshDomStateSpy = vi.fn();
    tab.refreshDomState = refreshDomStateSpy;
    const captured = textLikeComponents.find((entry) => entry.name === 'Find attachments no note owns');
    expect(captured).toBeDefined();
    captured?.setValue(OrphanAttachmentScanMode.ListedPaths);
    await waitForAllAsyncOperations();
    expect(refreshDomStateSpy).toHaveBeenCalled();
  });

  it('should bind the ownerless-scan paths', async () => {
    const { multipleTextComponents, pluginSettingsComponent } = await createTab((settings) => {
      settings.orphanAttachmentScanMode = OrphanAttachmentScanMode.ListedPaths;
    });
    const component = findMultipleValueComponent(multipleTextComponents, 'Paths to look in');
    component.setValue(['Books/!!files']);
    await waitForAllAsyncOperations();
    expect(pluginSettingsComponent.settings.orphanAttachmentScanPaths).toStrictEqual(['Books/!!files']);
  });

  it('should hide both property lists while property image downloads are off', async () => {
    const { names, tab } = await createTab();
    expect(isRowVisible(tab, 'Excluded properties')).toBe(false);
    expect(isRowVisible(tab, 'Properties to download from')).toBe(false);
    expect(names).not.toContain('Excluded properties');
    expect(names).not.toContain('Properties to download from');
  });

  it('should show only the excluded properties for the all-properties mode, and bind them', async () => {
    const { multipleTextComponents, pluginSettingsComponent, tab } = await createTab((settings) => {
      settings.propertyImageDownloadsMode = PropertyImageDownloadsMode.AllProperties;
    });
    expect(isRowVisible(tab, 'Excluded properties')).toBe(true);
    expect(isRowVisible(tab, 'Properties to download from')).toBe(false);
    const component = findMultipleValueComponent(multipleTextComponents, 'Excluded properties');
    component.setValue(['source', 'homepage']);
    await waitForAllAsyncOperations();
    expect(pluginSettingsComponent.settings.propertyImageDownloadsExcludedProperties).toStrictEqual(['source', 'homepage']);
  });

  it('should show only the listed properties for the only-listed mode, and bind them', async () => {
    const { multipleTextComponents, pluginSettingsComponent, tab } = await createTab((settings) => {
      settings.propertyImageDownloadsMode = PropertyImageDownloadsMode.OnlyListedProperties;
    });
    expect(isRowVisible(tab, 'Excluded properties')).toBe(false);
    expect(isRowVisible(tab, 'Properties to download from')).toBe(true);
    const component = findMultipleValueComponent(multipleTextComponents, 'Properties to download from');
    component.setValue(['cover', 'gallery']);
    await waitForAllAsyncOperations();
    expect(pluginSettingsComponent.settings.propertyImageDownloadsIncludedProperties).toStrictEqual(['cover', 'gallery']);
  });

  it('should re-evaluate the predicates when the property image downloads dropdown changes', async () => {
    const { pluginSettingsComponent, tab, textLikeComponents } = await createTab();

    const refreshDomStateSpy = vi.fn();
    tab.refreshDomState = refreshDomStateSpy;
    const captured = textLikeComponents.find((entry) => entry.name === 'Property image downloads');
    expect(captured).toBeDefined();
    captured?.setValue(PropertyImageDownloadsMode.OnlyListedProperties);
    await waitForAllAsyncOperations();
    expect(refreshDomStateSpy).toHaveBeenCalled();
    expect(pluginSettingsComponent.settings.propertyImageDownloadsMode).toBe(PropertyImageDownloadsMode.OnlyListedProperties);
  });

  it('should bind a multiple-text field', async () => {
    const { multipleTextComponents, pluginSettingsComponent } = await createTab();
    const component = findMultipleValueComponent(multipleTextComponents, 'Exclude paths from attachment collecting');
    component.setValue(['foo/bar']);
    await waitForAllAsyncOperations();
    expect(pluginSettingsComponent.settings.excludePathsFromAttachmentCollecting).toStrictEqual(['foo/bar']);
  });

  it('should bind the multiple-notes-check extension list', async () => {
    const { multipleTextComponents, pluginSettingsComponent } = await createTab();
    const component = findMultipleValueComponent(multipleTextComponents, 'Exclude extensions from multiple notes check');
    component.setValue(['af']);
    await waitForAllAsyncOperations();
    expect(pluginSettingsComponent.settings.excludeExtensionsFromMultipleNotesCheck).toStrictEqual(['af']);
  });

  it('should keep an emptied sidecar extension list empty, so clearing it really disables pairing', async () => {
    const { multipleTextComponents, pluginSettingsComponent } = await createTab();
    const component = findMultipleValueComponent(multipleTextComponents, 'Sidecar extensions');
    expect(component.getValue()).toStrictEqual(new PluginSettings().sidecarExtensions);
    component.setValue([]);
    await waitForAllAsyncOperations();
    expect(pluginSettingsComponent.settings.sidecarExtensions).toStrictEqual([]);
  });

  it('should show the default sidecar extensions in the box rather than as a placeholder', async () => {
    const { multipleTextComponents } = await createTab();
    const component = findMultipleValueComponent(multipleTextComponents, 'Sidecar extensions');
    component.setValue([...new PluginSettings().sidecarExtensions]);
    await waitForAllAsyncOperations();
    expect(component.getValue()).toStrictEqual(new PluginSettings().sidecarExtensions);
  });

  it('should restore the default sidecar extensions from the reset button', async () => {
    const { extraButtons, pluginSettingsComponent } = await createTab((settings) => {
      settings.sidecarExtensions = [];
    });
    const captured = extraButtons.find((entry) => entry.name === 'Sidecar extensions');
    expect(captured).toBeDefined();
    captured?.button.simulateClick__();
    await waitForAllAsyncOperations();
    expect(pluginSettingsComponent.settings.sidecarExtensions).toStrictEqual(new PluginSettings().sidecarExtensions);
  });

  it('should re-register custom tokens when the custom tokens code changes', async () => {
    const { pluginSettingsComponent, textLikeComponents } = await createTab();
    const component = findComponent(textLikeComponents, 'Custom tokens');
    component.setValue('registerCustomToken(\'qux\', () => \'quux\');');
    await waitForAllAsyncOperations();
    expect(pluginSettingsComponent.settings.customTokensStr).toBe('registerCustomToken(\'qux\', () => \'quux\');');
  });

  it('should register custom tokens and revalidate after the debounce elapses', async () => {
    vi.useFakeTimers();
    try {
      const { pluginSettingsComponent, textLikeComponents } = await createTab();
      const revalidateSpy = vi.spyOn(pluginSettingsComponent, 'revalidate');
      const component = findComponent(textLikeComponents, 'Custom tokens');
      component.setValue('registerCustomToken(\'corge\', () => \'grault\');');
      await vi.advanceTimersByTimeAsync(2000);
      await waitForAllAsyncOperations();
      expect(revalidateSpy).toHaveBeenCalled();
    } finally {
      vi.useRealTimers();
    }
  }, DEBOUNCE_REVALIDATION_TEST_TIMEOUT_IN_MILLISECONDS);

  it('should default the caret offsets to zero when the input reports no selection', async () => {
    const { textLikeComponents } = await createTab();
    const component = findComponent(textLikeComponents, 'Duplicate name separator');
    const inputEl = component.inputEl;
    expect(inputEl).toBeDefined();
    if (!inputEl) {
      return;
    }
    Object.defineProperties(inputEl, {
      selectionEnd: { configurable: true, value: null },
      selectionStart: { configurable: true, value: null }
    });
    inputEl.value = 'c d';
    inputEl.dispatchEvent(new Event('input'));
    expect(inputEl.value).toBe('c␣d');
  });
});

function findComponent(components: CapturedValueComponent[], name: string): CapturedValueComponent {
  const component = components.find((entry) => entry.name === name);
  if (!component) {
    throw new Error(`Component "${name}" was not captured.`);
  }
  return component;
}

function findMultipleValueComponent(components: CapturedMultipleValueComponent[], name: string): CapturedMultipleValueComponent {
  const component = components.find((entry) => entry.name === name);
  if (!component) {
    throw new Error(`Multiple-text component "${name}" was not captured.`);
  }
  return component;
}

function getResetButton(buttons: ButtonComponentClass[]): ButtonComponentClass {
  const button = buttons.find((candidate) => candidate.buttonEl.textContent === 'Reset to sample custom tokens');
  if (!button) {
    throw new Error('Reset button was not captured.');
  }
  return button;
}

// Obsidian fires a select's `onChange` from the element's `change` event, never from `setValue`, so a
// test that changes a row the way the user does has to raise that event after setting the value.
function pickIn(selectEl: HTMLSelectElement): void {
  selectEl.dispatchEvent(new Event('change'));
}

// Obsidian fires a text-like input's `onChange` from the element's `input` event, never from `setValue`,
// so a test that changes a row the way the user does has to raise that event after setting the value.
function typeInto(inputEl: HTMLInputElement | HTMLTextAreaElement): void {
  inputEl.dispatchEvent(new Event('input'));
}
