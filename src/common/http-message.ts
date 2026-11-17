import { HttpException } from '@nestjs/common';

/** Extracts a readable message from an HttpException (string or ValidationPipe array). */
export function messageOf(e: HttpException): string {
  const r = e.getResponse();
  if (typeof r === 'string') return r;
  const m = (r as { message?: unknown }).message;
  return Array.isArray(m) ? m.join(', ') : String(m ?? e.message);
}
