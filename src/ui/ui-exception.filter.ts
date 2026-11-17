import { ArgumentsHost, Catch, ExceptionFilter, HttpException, Logger } from '@nestjs/common';
import type { Request, Response } from 'express';
import { messageOf } from '../common/http-message';

/** Renders admin interface errors as an HTML page; unauthenticated users are sent to the login page. */
@Catch()
export class UiExceptionFilter implements ExceptionFilter {
  private readonly logger = new Logger(UiExceptionFilter.name);

  catch(exception: unknown, host: ArgumentsHost) {
    const ctx = host.switchToHttp();
    const res = ctx.getResponse<Response>();
    const req = ctx.getRequest<Request>();
    let status = 500;
    let message = 'Internal error';
    if (exception instanceof HttpException) {
      status = exception.getStatus();
      message = messageOf(exception);
    } else {
      this.logger.error(exception);
    }
    if (status === 401 && req.method === 'GET') {
      res.redirect(`/admin/login?next=${encodeURIComponent(req.originalUrl)}`);
      return;
    }
    res.status(status).render('error', { title: 'Error', status, message, layout: false });
  }
}
