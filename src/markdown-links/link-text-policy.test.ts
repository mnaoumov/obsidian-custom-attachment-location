import {
  describe,
  expect,
  it
} from 'vitest';

import { shouldLinkTextFollowGeneratedName } from './link-text-policy.ts';

describe('shouldLinkTextFollowGeneratedName', () => {
  it.each([
    ['', false],
    ['{{originalAttachmentFileName}}', false],
    ['{{noteFileName}}', false],
    ['{{attachmentFileName}}', true],
    ['see {{attachmentFileName}}', true]
  ])('should answer for the Inserted link text %j with %s', (insertedLinkText, expected) => {
    expect(shouldLinkTextFollowGeneratedName({ insertedLinkText })).toBe(expected);
  });
});
