// @vitest-environment jsdom

import type { PluginNoticeComponent } from '@mnaoumov/obsidian-lib/components/plugin-notice-component';
import type { App as AppOriginal } from 'obsidian';
import type { MockInstance } from 'vitest';

import { initI18N } from '@mnaoumov/obsidian-lib/i18n/i18n';
import { CopyableValueComponent } from '@mnaoumov/obsidian-lib/setting-components/copyable-value-component';
import { noopAsync } from '@mnaoumov/typescript-lib/function';
import { castTo } from '@mnaoumov/typescript-lib/object-utils';
import { strictProxy } from '@mnaoumov/typescript-test-toolkit/strict-proxy';
import {
  ButtonComponent,
  ExtraButtonComponent,
  Modal
} from 'obsidian';
import { App } from 'obsidian-test-mocks/obsidian';
import {
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi
} from 'vitest';

import { translationsMap } from '../i18n/locales/translations-map.ts';
import { showOriginalFileNameModal } from './original-file-name-modal.ts';

let app: AppOriginal;
let buttonHandlers: Map<string, () => unknown>;
let copyHandler: (() => unknown) | null;
let openSpy: MockInstance<Modal['open']>;
let selectValueSpy: MockInstance<CopyableValueComponent['selectValue']>;
let showNotice: MockInstance<PluginNoticeComponent['showNotice']> & PluginNoticeComponent['showNotice'];

async function flush(): Promise<void> {
  for (let index = 0; index < 10; index++) {
    await noopAsync();
  }
}

function getModal(): Modal {
  const modal = castTo<Modal | undefined>(openSpy.mock.contexts.at(-1));
  if (!modal) {
    throw new Error('No modal was opened.');
  }
  return modal;
}

function getValueEl(): HTMLElement {
  const valueEl = getModal().contentEl.querySelector<HTMLElement>(':scope .original-file-name-value .copyable-value-text');
  if (!valueEl) {
    throw new Error('No value element.');
  }
  return valueEl;
}

function open(): Promise<void> {
  return showOriginalFileNameModal({
    app,
    attachmentPath: 'assets/renamed.pdf',
    originalFileName: 'alpha-bravo-charlie.pdf',
    pluginNoticeComponent: strictProxy<PluginNoticeComponent>({ showNotice })
  });
}

beforeAll(async () => {
  await initI18N(translationsMap);
});

beforeEach(() => {
  app = App.createConfigured__().asOriginalType__();
  buttonHandlers = new Map<string, () => unknown>();
  copyHandler = null;
  showNotice = vi.fn<PluginNoticeComponent['showNotice']>();
  vi.spyOn(ButtonComponent.prototype, 'onClick').mockImplementation(function onClickMock(this: ButtonComponent, callback: (mouseEvent: MouseEvent) => unknown): ButtonComponent {
    buttonHandlers.set(this.buttonEl.textContent, () => callback(new MouseEvent('click')));
    return this;
  });
  vi.spyOn(ExtraButtonComponent.prototype, 'onClick').mockImplementation(function onClickMock(this: ExtraButtonComponent, callback: () => unknown): ExtraButtonComponent {
    copyHandler = callback;
    return this;
  });
  openSpy = vi.spyOn(Modal.prototype, 'open');
  selectValueSpy = vi.spyOn(CopyableValueComponent.prototype, 'selectValue');
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe('showOriginalFileNameModal', () => {
  it('should show the whole name as text, not in a box, naming the attachment', async () => {
    const promise = open();
    const modal = getModal();
    expect(modal.titleEl.textContent).toBe('Original file name');
    expect(modal.contentEl.textContent).toContain('assets/renamed.pdf');
    expect(modal.contentEl.querySelector('input')).toBeNull();
    expect(getValueEl().textContent).toBe('alpha-bravo-charlie.pdf');
    buttonHandlers.get('Close')?.();
    await promise;
  });

  it('should copy the name and say so when the copy button is pressed', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    vi.stubGlobal('navigator', { clipboard: { writeText } });
    const promise = open();
    copyHandler?.();
    await flush();
    expect(writeText.mock.calls).toStrictEqual([['alpha-bravo-charlie.pdf']]);
    expect(showNotice.mock.calls).toStrictEqual([['Copied the original file name: alpha-bravo-charlie.pdf']]);
    expect(selectValueSpy).not.toHaveBeenCalled();
    getModal().close();
    await promise;
  });

  it('should select the name and tell the user to copy it by hand when the clipboard refuses', async () => {
    const writeText = vi.fn().mockRejectedValue(new Error('denied'));
    vi.stubGlobal('navigator', { clipboard: { writeText } });
    vi.spyOn(console, 'error').mockImplementation(vi.fn());
    const promise = open();
    copyHandler?.();
    await flush();
    expect(showNotice.mock.calls).toStrictEqual([[
      'Could not copy the original file name to the clipboard. Select it in the box and copy it by hand.'
    ]]);
    expect(selectValueSpy).toHaveBeenCalled();
    getModal().close();
    await promise;
  });

  it('should select the whole name when it is clicked', async () => {
    const promise = open();
    getValueEl().dispatchEvent(new MouseEvent('click'));
    expect(selectValueSpy).toHaveBeenCalled();
    getModal().close();
    await promise;
  });
});
