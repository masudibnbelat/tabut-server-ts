// Unit tests for src/fcm.ts push payload builders + configuration
// gate (the network path itself needs a real service account).
import { describe, expect, it } from 'vitest';
import type { Env } from '../src/env';
import { callPush, isConfigured, messagePush, missedCallPush } from '../src/fcm';

describe('messagePush', () => {
  it('is a data-only chat payload with the live- chat id', () => {
    expect(messagePush('alice.1')).toEqual({
      type: 'message',
      chat_id: 'live-alice.1',
      from_user: 'alice.1',
      preview: 'New message',
    });
    expect(messagePush('bob', 'Hi')).toMatchObject({ preview: 'Hi' });
    // Never a `from` key — FCM reserves it (sanitize renames anyway).
    expect(Object.keys(messagePush('alice'))).not.toContain('from');
  });
});

describe('callPush / missedCallPush', () => {
  it('carries the call fields the app needs to ring', () => {
    expect(callPush('alice.1', true, 'call-1', 'room-1')).toEqual({
      type: 'call',
      from_user: 'alice.1',
      is_video: 'true',
      call_id: 'call-1',
      room: 'room-1',
      chat_id: 'live-alice.1',
    });
    expect(callPush('alice.1', false, 'c', 'r').is_video).toBe('false');
  });

  it('missed-call payload has no call id / room', () => {
    expect(missedCallPush('alice.1', false)).toEqual({
      type: 'missed_call',
      from_user: 'alice.1',
      is_video: 'false',
      chat_id: 'live-alice.1',
    });
  });
});

describe('isConfigured', () => {
  const base = {
    FCM_PROJECT_ID: 'proj',
    FCM_CLIENT_EMAIL: 'sa@proj.iam.gserviceaccount.com',
    FCM_PRIVATE_KEY: 'key',
  } as Partial<Env>;

  it('needs the service-account JSON with client_email + private_key', () => {
    expect(isConfigured({} as Env)).toBe(false);
    expect(
      isConfigured({ ...base, FCM_SERVICE_ACCOUNT_JSON: 'not-json' } as Env),
    ).toBe(false);
    expect(
      isConfigured({ ...base, FCM_SERVICE_ACCOUNT_JSON: '{}' } as Env),
    ).toBe(false);
    expect(
      isConfigured({
        ...base,
        FCM_SERVICE_ACCOUNT_JSON: JSON.stringify({
          client_email: 'sa@x.iam.gserviceaccount.com',
          private_key: '-----BEGIN KEY-----',
        }),
      } as Env),
    ).toBe(true);
  });
});
