// Every handler answers with JSON `{ "error": "..." }` — never a
// stack trace (replaces Rust errors.rs).

export class ApiError extends Error {
  status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
  }

  json(): Response {
    return Response.json({ error: this.message }, { status: this.status });
  }

  static badRequest(message: string) {
    return new ApiError(400, message);
  }
  static unauthorized(message: string) {
    return new ApiError(401, message);
  }
  static forbidden(message: string) {
    return new ApiError(403, message);
  }
  static notFound(message: string) {
    return new ApiError(404, message);
  }
  static conflict(message: string) {
    return new ApiError(409, message);
  }
  static gone(message: string) {
    return new ApiError(410, message);
  }
  static tooManyRequests(message: string) {
    return new ApiError(429, message);
  }
  static internal(message: string) {
    return new ApiError(500, message);
  }
  static serviceUnavailable(message: string) {
    return new ApiError(503, message);
  }
}

export function isApiError(e: unknown): e is ApiError {
  return e instanceof ApiError;
}

/** D1 errors become a generic 500 with the detail only in the log. */
export function dbError(e: unknown): ApiError {
  console.error('database error', e);
  return ApiError.internal('database error');
}
