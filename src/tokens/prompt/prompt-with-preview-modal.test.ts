import type { StrictProxyPartial } from '@mnaoumov/typescript-test-toolkit/strict-proxy';
import type {
  App,
  ButtonComponent,
  TextComponent,
  TFile
} from 'obsidian';

import { initI18N } from '@mnaoumov/obsidian-lib/i18n/i18n';
import { addPluginCssClasses } from '@mnaoumov/obsidian-lib/plugin/plugin-context';
import { noopAsync } from '@mnaoumov/typescript-lib/function';
import { castTo } from '@mnaoumov/typescript-lib/object-utils';
import { strictProxy } from '@mnaoumov/typescript-test-toolkit/strict-proxy';
import {
  ButtonComponent as ButtonComponentClass,
  TextComponent as TextComponentClass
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

import type { TokenEvaluatorContext } from '../token-evaluator-context.ts';

import { translationsMap } from '../../i18n/locales/translations-map.ts';
import { TemplatePart } from '../token-evaluator-context.ts';
import { promptWithPreview } from './prompt-with-preview-modal.ts';

// Keyed by any extension, so a test can register the generic creator under `png` without the per-extension typing.
type EmbedByExtension = Partial<Record<string, App['embedRegistry']['embedByExtension'][string]>>;

const captured = {
  buttons: [] as ButtonComponent[],
  textComponents: [] as TextComponent[]
};

const hoisted = vi.hoisted(() => ({
  embedComponent: {
    load: vi.fn(),
    loadFile: vi.fn(),
    unload: vi.fn()
  },
  mockTrashSafe: vi.fn((..._arguments: unknown[]): Promise<void> => noopAsync())
}));

vi.mock('@mnaoumov/obsidian-lib/plugin/plugin-context', () => ({
  addPluginCssClasses: vi.fn()
}));

vi.mock('@mnaoumov/obsidian-lib/vault', () => ({
  trashSafe: (...$arguments: unknown[]): Promise<void> => hoisted.mockTrashSafe(...$arguments)
}));

const originalOnClick = ButtonComponentClass.prototype.onClick;
const originalOnChange = TextComponentClass.prototype.onChange;

function clickButton(button: ButtonComponent | undefined): void {
  if (button) {
    ButtonComponentClass.fromOriginalType2__(button).simulateClick__();
  }
}

function createApp(overrides: StrictProxyPartial<App>): App {
  return strictProxy<App>({
    embedRegistry: createEmbedRegistry({}),
    vault: castTo<App['vault']>({
      createBinary: vi.fn((path: string): Promise<TFile> => Promise.resolve(strictProxy<TFile>({ path }))),
      // Read by `applySpellcheckMode`, which re-applies the vault's spellcheck setting to the input.
      getConfig: vi.fn((): boolean => true)
    }),
    ...overrides
  });
}

function createContext(overrides: StrictProxyPartial<TokenEvaluatorContext>): TokenEvaluatorContext {
  return strictProxy<TokenEvaluatorContext>({
    app: createApp({}),
    attachmentFileExtension: 'png',
    attachmentFileName: 'image',
    fillTemplate: vi.fn((template: string): Promise<string> => Promise.resolve(template)),
    fullTemplate: 'before{{token}}after',
    // eslint-disable-next-line typescript-dev-toolkit/no-undefined-return-type -- Mirrors TokenEvaluatorContext.getAttachmentFileContent, part of the custom-token API.
    getAttachmentFileContent: vi.fn((): Promise<ArrayBuffer | undefined> => Promise.resolve(undefined)),
    templatePart: TemplatePart.Other,
    tokenEndOffset: 13,
    tokenStartOffset: 6,
    tokenWithFormat: '{{token}}',
    ...overrides
  });
}

function createEmbedRegistry(embedByExtension: EmbedByExtension): App['embedRegistry'] {
  // A null-prototype dictionary so strictProxy does not wrap it (it only wraps plain objects),
  // letting lookups of missing extensions return `undefined` instead of throwing.
  const dictionary = Object.assign(Object.create(null), embedByExtension);
  return castTo<App['embedRegistry']>({
    embedByExtension: dictionary
  });
}

async function flushOnOpen(): Promise<void> {
  for (let index = 0; index < 10; index++) {
    await noopAsync();
  }
}

function getButtonText(button: ButtonComponent): string {
  return ButtonComponentClass.fromOriginalType2__(button).buttonEl.textContent;
}

function getInputEl(textComponent: TextComponent | undefined): HTMLInputElement | null {
  return textComponent ? TextComponentClass.fromOriginalType4__(textComponent).inputEl : null;
}

function getValidationMessageEl(): HTMLElement | null {
  const calls = vi.mocked(addPluginCssClasses).mock.calls.filter(([, cssClasses]) => cssClasses === 'prompt-validation-message');
  return calls.at(-1)?.[0] ?? null;
}

function isButtonDisabled(button: ButtonComponent | undefined): boolean {
  return !!button && ButtonComponentClass.fromOriginalType2__(button).disabled;
}

beforeAll(async () => {
  await initI18N(translationsMap);
});

describe('promptWithPreview', () => {
  type EmbedCreator = NonNullable<App['embedRegistry']['embedByExtension'][string]>;
  beforeEach(() => {
    captured.buttons.length = 0;
    captured.textComponents.length = 0;
    hoisted.embedComponent.load.mockClear();
    hoisted.embedComponent.loadFile.mockClear();
    hoisted.embedComponent.unload.mockClear();
    hoisted.mockTrashSafe.mockClear();

    // Capture the REAL test-mocks ButtonComponent/TextComponent instances created by the modal
    // (via their onClick/onChange registration) so interactions can be driven through real DOM.
    vi.spyOn(ButtonComponentClass.prototype, 'onClick').mockImplementation(function capturingOnClick(
      this: ButtonComponentClass,
      callback: ($event: MouseEvent) => unknown
    ): ButtonComponentClass {
      captured.buttons.push(castTo<ButtonComponent>(this));
      return originalOnClick.call(this, callback);
    });
    vi.spyOn(TextComponentClass.prototype, 'onChange').mockImplementation(function capturingOnChange(
      this: TextComponentClass,
      callback: (value: string) => unknown
    ): TextComponentClass {
      captured.textComponents.push(castTo<TextComponent>(this));
      return originalOnChange.call(this, callback);
    });

    vi.useFakeTimers();
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  it('should resolve with null when closed without clicking OK', async () => {
    const promise = promptWithPreview({
      context: createContext({}),
      defaultValue: 'default-value',
      valueValidator: vi.fn((): Promise<null | string> => Promise.resolve(null))
    });
    await flushOnOpen();
    await vi.advanceTimersByTimeAsync(0);
    const result = await promise;
    expect(result).toBeNull();
  });

  it('should focus the input and pre-select its value so typing replaces it', async () => {
    // The mock modal never attaches its content to the document, so `activeElement` cannot move;
    // The focus CALL is what is asserted here, and the real focus is covered by the integration test.
    const focusSpy = vi.spyOn(HTMLInputElement.prototype, 'focus');

    const promise = promptWithPreview({
      context: createContext({}),
      defaultValue: 'default-value',
      valueValidator: vi.fn((): Promise<null | string> => Promise.resolve(null))
    });
    await flushOnOpen();

    const inputEl = getInputEl(captured.textComponents[0]);
    expect(focusSpy).toHaveBeenCalled();
    expect(inputEl?.selectionStart).toBe(0);
    expect(inputEl?.selectionEnd).toBe('default-value'.length);

    await vi.advanceTimersByTimeAsync(0);
    await promise;
  });

  it('should apply the vault spellcheck setting to the input', async () => {
    const promise = promptWithPreview({
      context: createContext({}),
      defaultValue: 'default-value',
      valueValidator: vi.fn((): Promise<null | string> => Promise.resolve(null))
    });
    await flushOnOpen();

    // `AbstractTextComponent` hardcodes `spellcheck="false"`; the vault setting has to win.
    expect(getInputEl(captured.textComponents[0])?.getAttribute('spellcheck')).toBe('true');

    await vi.advanceTimersByTimeAsync(0);
    await promise;
  });

  it('should name the file-name template a rename', async () => {
    const promise = promptWithPreview({
      context: createContext({ templatePart: TemplatePart.FileName }),
      defaultValue: 'default-value',
      valueValidator: vi.fn((): Promise<null | string> => Promise.resolve(null))
    });
    await flushOnOpen();

    expect(getInputEl(captured.textComponents[0])?.placeholder).toBe('Rename attachment file');

    await vi.advanceTimersByTimeAsync(0);
    await promise;
  });

  it('should name the folder template a folder choice, not a rename', async () => {
    const promise = promptWithPreview({
      context: createContext({ templatePart: TemplatePart.Folder }),
      defaultValue: 'default-value',
      valueValidator: vi.fn((): Promise<null | string> => Promise.resolve(null))
    });
    await flushOnOpen();

    expect(getInputEl(captured.textComponents[0])?.placeholder).toBe('Choose attachment folder');

    await vi.advanceTimersByTimeAsync(0);
    await promise;
  });

  it('should keep the generic wording for a template that is neither a file name nor a folder', async () => {
    const promise = promptWithPreview({
      context: createContext({ templatePart: TemplatePart.Other }),
      defaultValue: 'default-value',
      valueValidator: vi.fn((): Promise<null | string> => Promise.resolve(null))
    });
    await flushOnOpen();

    expect(getInputEl(captured.textComponents[0])?.placeholder).toBe('Provide a value for the prompt token');

    await vi.advanceTimersByTimeAsync(0);
    await promise;
  });

  it('should render OK, Cancel and Preview buttons', async () => {
    const promise = promptWithPreview({
      context: createContext({}),
      defaultValue: 'default-value',
      valueValidator: vi.fn((): Promise<null | string> => Promise.resolve(null))
    });
    await flushOnOpen();
    expect(captured.buttons.map((button) => getButtonText(button))).toStrictEqual(['OK', 'Cancel', 'Preview attachment file']);
    await vi.advanceTimersByTimeAsync(0);
    await promise;
  });

  it('should resolve with the filled template value when OK is clicked on a valid input', async () => {
    const promise = promptWithPreview({
      context: createContext({ fillTemplate: vi.fn((): Promise<string> => Promise.resolve('filled-value')) }),
      defaultValue: 'default-value',
      valueValidator: vi.fn((): Promise<null | string> => Promise.resolve(null))
    });
    await flushOnOpen();
    clickButton(captured.buttons[0]);
    const result = await promise;
    expect(result).toBe('filled-value');
  });

  it('should not resolve with the value when OK is clicked on an invalid input', async () => {
    const promise = promptWithPreview({
      context: createContext({}),
      defaultValue: 'default-value',
      valueValidator: vi.fn((): Promise<null | string> => Promise.resolve('error'))
    });
    await flushOnOpen();
    getInputEl(captured.textComponents[0])?.setCustomValidity('error');
    clickButton(captured.buttons[0]);
    await vi.advanceTimersByTimeAsync(0);
    const result = await promise;
    expect(result).toBeNull();
  });

  it('should show the validation message persistently under the input, without the browser bubble', async () => {
    const reportValidityCalls = vi.spyOn(HTMLInputElement.prototype, 'reportValidity').mock.calls;
    const valueValidator = vi.fn((value: string): Promise<null | string> => Promise.resolve(value === 'bad' ? 'Bad value' : null));
    const promise = promptWithPreview({
      context: createContext({}),
      defaultValue: 'default-value',
      valueValidator
    });
    await flushOnOpen();

    const messageEl = getValidationMessageEl();
    expect(messageEl?.textContent).toBe('');

    const inputEl = getInputEl(captured.textComponents[0]);
    captured.textComponents[0]?.setValue('bad');
    inputEl?.dispatchEvent(new Event('input'));
    await flushOnOpen();
    expect(messageEl?.textContent).toBe('Bad value');
    expect(inputEl?.checkValidity()).toBe(false);

    // The message stays while the value stays wrong, however much time passes.
    await vi.advanceTimersByTimeAsync(10_000);
    expect(messageEl?.textContent).toBe('Bad value');

    captured.textComponents[0]?.setValue('good');
    inputEl?.dispatchEvent(new Event('input'));
    await flushOnOpen();
    expect(messageEl?.textContent).toBe('');
    expect(reportValidityCalls).toHaveLength(0);

    inputEl?.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }));
    await promise;
  });

  it('should report the validity and show the message when OK is refused', async () => {
    const reportValidityCalls = vi.spyOn(HTMLInputElement.prototype, 'reportValidity').mock.calls;
    const promise = promptWithPreview({
      context: createContext({}),
      defaultValue: 'default-value',
      valueValidator: vi.fn((): Promise<null | string> => Promise.resolve('Bad value'))
    });
    await flushOnOpen();
    expect(getValidationMessageEl()?.textContent).toBe('Bad value');
    expect(reportValidityCalls).toHaveLength(0);

    clickButton(captured.buttons[0]);
    expect(reportValidityCalls).toHaveLength(1);
    expect(getValidationMessageEl()?.textContent).toBe('Bad value');

    getInputEl(captured.textComponents[0])?.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }));
    expect(await promise).toBeNull();
  });

  it('should resolve with the updated value when the input changes and OK is clicked', async () => {
    const promise = promptWithPreview({
      context: createContext({}),
      defaultValue: 'default-value',
      valueValidator: vi.fn((): Promise<null | string> => Promise.resolve(null))
    });
    await flushOnOpen();
    captured.textComponents[0]?.setValue('updated-value');
    // `setValue` alone does not fire `onChange` in Obsidian; the user's typing raises the input event that does.
    getInputEl(captured.textComponents[0])?.dispatchEvent(new Event('input'));
    clickButton(captured.buttons[0]);
    const result = await promise;
    expect(result).toBe('updated-value');
  });

  it('should resolve with the value when Enter is pressed on a valid input', async () => {
    const promise = promptWithPreview({
      context: createContext({ fillTemplate: vi.fn((): Promise<string> => Promise.resolve('filled-value')) }),
      defaultValue: 'default-value',
      valueValidator: vi.fn((): Promise<null | string> => Promise.resolve(null))
    });
    await flushOnOpen();
    getInputEl(captured.textComponents[0])?.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter' }));
    const result = await promise;
    expect(result).toBe('filled-value');
  });

  it('should resolve with null when Escape is pressed', async () => {
    const promise = promptWithPreview({
      context: createContext({}),
      defaultValue: 'default-value',
      valueValidator: vi.fn((): Promise<null | string> => Promise.resolve(null))
    });
    await flushOnOpen();
    getInputEl(captured.textComponents[0])?.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' }));
    const result = await promise;
    expect(result).toBeNull();
  });

  it('should ignore other keydown keys', async () => {
    const promise = promptWithPreview({
      context: createContext({}),
      defaultValue: 'default-value',
      valueValidator: vi.fn((): Promise<null | string> => Promise.resolve(null))
    });
    await flushOnOpen();
    getInputEl(captured.textComponents[0])?.dispatchEvent(new KeyboardEvent('keydown', { key: 'a' }));
    await vi.advanceTimersByTimeAsync(0);
    const result = await promise;
    expect(result).toBeNull();
  });

  it('should disable the Preview button when there is no attachment content', async () => {
    const promise = promptWithPreview({
      context: createContext({ getAttachmentFileContent: (): Promise<ArrayBuffer | undefined> => Promise.resolve(undefined) }),
      defaultValue: 'default-value',
      valueValidator: vi.fn((): Promise<null | string> => Promise.resolve(null))
    });
    await flushOnOpen();
    expect(isButtonDisabled(captured.buttons[2])).toBe(true);
    await vi.advanceTimersByTimeAsync(0);
    await promise;
  });

  it('should enable the Preview button when an embeddable creator and content are available', async () => {
    const embeddableCreator = vi.fn<EmbedCreator>(() => castTo<ReturnType<EmbedCreator>>(hoisted.embedComponent));
    const promise = promptWithPreview({
      context: createContext({
        app: createApp({
          embedRegistry: createEmbedRegistry({ png: embeddableCreator })
        }),
        getAttachmentFileContent: (): Promise<ArrayBuffer | undefined> => Promise.resolve(new ArrayBuffer(8))
      }),
      defaultValue: 'default-value',
      valueValidator: vi.fn((): Promise<null | string> => Promise.resolve(null))
    });
    await flushOnOpen();
    expect(isButtonDisabled(captured.buttons[2])).toBe(false);
    await vi.advanceTimersByTimeAsync(0);
    await promise;
  });

  it('should open the preview modal and load the embed when the Preview button is clicked', async () => {
    const embeddableCreator = vi.fn<EmbedCreator>(() => castTo<ReturnType<EmbedCreator>>(hoisted.embedComponent));
    const createBinary = vi.fn((path: string): Promise<TFile> => Promise.resolve(strictProxy<TFile>({ name: 'temp', path })));
    const vault = castTo<App['vault']>({
      createBinary,
      getConfig: vi.fn((): boolean => true)
    });
    const promise = promptWithPreview({
      context: createContext({
        app: createApp({
          embedRegistry: createEmbedRegistry({ png: embeddableCreator }),
          vault
        }),
        getAttachmentFileContent: (): Promise<ArrayBuffer | undefined> => Promise.resolve(new ArrayBuffer(8))
      }),
      defaultValue: 'default-value',
      valueValidator: vi.fn((): Promise<null | string> => Promise.resolve(null))
    });
    await flushOnOpen();
    clickButton(captured.buttons[2]);
    await flushOnOpen();
    expect(embeddableCreator).toHaveBeenCalled();
    expect(hoisted.embedComponent.load).toHaveBeenCalled();
    expect(hoisted.embedComponent.loadFile).toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(0);
    await promise;
  });

  it('should leave the preview empty when the embeddable creator declines the file', async () => {
    const embeddableCreator = vi.fn<EmbedCreator>(() => null);
    const createBinary = vi.fn((path: string): Promise<TFile> => Promise.resolve(strictProxy<TFile>({ name: 'temp', path })));
    const vault = castTo<App['vault']>({
      createBinary,
      getConfig: vi.fn((): boolean => true)
    });
    const promise = promptWithPreview({
      context: createContext({
        app: createApp({
          embedRegistry: createEmbedRegistry({ png: embeddableCreator }),
          vault
        }),
        getAttachmentFileContent: (): Promise<ArrayBuffer | undefined> => Promise.resolve(new ArrayBuffer(8))
      }),
      defaultValue: 'default-value',
      valueValidator: vi.fn((): Promise<null | string> => Promise.resolve(null))
    });
    await flushOnOpen();
    clickButton(captured.buttons[2]);
    await flushOnOpen();
    expect(embeddableCreator).toHaveBeenCalled();
    expect(hoisted.embedComponent.load).not.toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(0);
    await promise;
  });

  it('should disable the Preview button when there is no embeddable creator', async () => {
    const promise = promptWithPreview({
      context: createContext({
        app: createApp({
          embedRegistry: createEmbedRegistry({})
        }),
        getAttachmentFileContent: (): Promise<ArrayBuffer | undefined> => Promise.resolve(new ArrayBuffer(8))
      }),
      defaultValue: 'default-value',
      valueValidator: vi.fn((): Promise<null | string> => Promise.resolve(null))
    });
    await flushOnOpen();
    expect(isButtonDisabled(captured.buttons[2])).toBe(true);
    clickButton(captured.buttons[2]);
    await flushOnOpen();
    expect(hoisted.embedComponent.load).not.toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(0);
    await promise;
  });

  it('should not load an embed when the embeddable creator is unregistered after the prompt opened', async () => {
    const embeddableCreator = vi.fn<EmbedCreator>(() => castTo<ReturnType<EmbedCreator>>(hoisted.embedComponent));
    const embedRegistry = createEmbedRegistry({ png: embeddableCreator });
    const createBinary = vi.fn((path: string): Promise<TFile> => Promise.resolve(strictProxy<TFile>({ name: 'temp', path })));
    const vault = castTo<App['vault']>({
      createBinary,
      getConfig: vi.fn((): boolean => true)
    });
    const promise = promptWithPreview({
      context: createContext({
        app: createApp({
          embedRegistry,
          vault
        }),
        getAttachmentFileContent: (): Promise<ArrayBuffer | undefined> => Promise.resolve(new ArrayBuffer(8))
      }),
      defaultValue: 'default-value',
      valueValidator: vi.fn((): Promise<null | string> => Promise.resolve(null))
    });
    await flushOnOpen();
    expect(isButtonDisabled(captured.buttons[2])).toBe(false);
    // The plugin that registered the extension unloads while the prompt is still open.
    Reflect.deleteProperty(embedRegistry.embedByExtension, 'png');
    clickButton(captured.buttons[2]);
    await flushOnOpen();
    expect(createBinary).not.toHaveBeenCalled();
    expect(embeddableCreator).not.toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(0);
    await promise;
  });

  it('should unload the embed and trash the temp file when the preview modal closes', async () => {
    const embeddableCreator = vi.fn<EmbedCreator>(() => castTo<ReturnType<EmbedCreator>>(hoisted.embedComponent));
    const promise = promptWithPreview({
      context: createContext({
        app: createApp({
          embedRegistry: createEmbedRegistry({ png: embeddableCreator })
        }),
        getAttachmentFileContent: (): Promise<ArrayBuffer | undefined> => Promise.resolve(new ArrayBuffer(8))
      }),
      defaultValue: 'default-value',
      valueValidator: vi.fn((): Promise<null | string> => Promise.resolve(null))
    });
    await flushOnOpen();
    clickButton(captured.buttons[2]);
    await flushOnOpen();
    await vi.advanceTimersByTimeAsync(0);
    await flushOnOpen();
    expect(hoisted.embedComponent.unload).toHaveBeenCalled();
    expect(hoisted.mockTrashSafe).toHaveBeenCalled();
    await promise;
  });
});
