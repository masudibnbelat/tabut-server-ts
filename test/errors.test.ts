// Unit tests for src/errors.ts — the JSON error contract every
// endpoint shares: {"error": "..."} + the documented status.
import { describe, expect, it } from 'vitest';
import { ApiError, dbError, isApiError } from '../src/errors';

describe('ApiError', () => {
  it('carries the status and renders {"error": message}', async () => {
    const e = ApiError.notFound('no such username');
    expect(e.status).toBe(404);
    expect(isApiError(e)).toBe(true);

    const res = e.json();
    expect(res.status).toBe(404);
    expect(res.headers.get('content-type')).toContain('application/json');
    expect(await res.json()).toEqual({ error: 'no such username' });
  });

  it('maps every factory to its documented status', () => {
    expect(ApiError.badRequest('x').status).toBe(400);
    expect(ApiError.unauthorized('x').status).toBe(401);
    expect(ApiError.forbidden('x').status).toBe(403);
    expect(ApiError.notFound('x').status).toBe(404);
    expect(ApiError.conflict('x').status).toBe(409);
    expect(ApiError.gone('x').status).toBe(410);
    expect(ApiError.tooManyRequests('x').status).toBe(429);
    expect(ApiError.internal('x').status).toBe(500);
    expect(ApiError.serviceUnavailable('x').status).toBe(503);
  });

  it('isApiError is false for plain errors', () => {
    expect(isApiError(new Error('boom'))).toBe(false);
    expect(isApiError(null)).toBe(false);
  });
});

describe('dbError', () => {
  it('hides the driver detail behind a generic 500', () => {
    const e = dbError(new Error('D1_ERROR: UNIQUE constraint failed: users.username'));
    expect(e.status).toBe(500);
    expect(e.message).toBe('database error');
  });
});
