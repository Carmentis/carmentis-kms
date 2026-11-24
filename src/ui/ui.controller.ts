import { ApiExcludeController } from '@nestjs/swagger';
import { Controller, Get, Res, UseFilters } from '@nestjs/common';
import type { Response } from 'express';
import { UiExceptionFilter } from './ui-exception.filter';

/** Serves the single-page administration dashboard; all data goes through the JSON API. */
@ApiExcludeController() // HTML dashboard
@Controller('admin')
@UseFilters(UiExceptionFilter)
export class UiController {
  @Get()
  dashboard(@Res() res: Response) {
    res.setHeader('Cache-Control', 'no-store');
    res.render('dashboard', { title: 'Dashboard', layout: false });
  }
}
