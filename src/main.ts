import 'reflect-metadata';
import { Logger, ValidationPipe } from '@nestjs/common';
import { NestFactory } from '@nestjs/core';
import type { NestExpressApplication } from '@nestjs/platform-express';
import { DocumentBuilder, SwaggerModule } from '@nestjs/swagger';
import cookieParser from 'cookie-parser';
import { join } from 'node:path';
import { AppModule } from './app.module';
import { AppConfigService } from './config/app-config.service';

async function bootstrap() {
  const app = await NestFactory.create<NestExpressApplication>(AppModule);
  const { server } = app.get(AppConfigService).config;

  app.use(cookieParser());
  app.useGlobalPipes(new ValidationPipe({ whitelist: true, transform: true }));
  if (server.trust_proxy) app.set('trust proxy', 1);

  // views/ and public/ are at the project root (dist/.. in prod as in dev).
  app.setBaseViewsDir(join(__dirname, '..', 'views'));
  app.setViewEngine('hbs');
  app.useStaticAssets(join(__dirname, '..', 'public'));

  const doc = SwaggerModule.createDocument(
    app,
    new DocumentBuilder()
      .setTitle('Carmentis KMS')
      .setDescription('Signing-key management through sandboxed plugins, organised in userspaces.')
      .setVersion(process.env.npm_package_version ?? '0.2.0')
      .addBearerAuth({ type: 'http', scheme: 'bearer', description: 'Administrator JWT, or an API key (jwks_…)' })
      .addApiKey({ type: 'apiKey', in: 'header', name: 'x-api-key' }, 'api-key')
      .addCookieAuth('admin_session')
      .build(),
  );
  SwaggerModule.setup('api/docs', app, doc, { customSiteTitle: 'Carmentis KMS · API', jsonDocumentUrl: 'api/docs-json' });

  app.enableShutdownHooks();
  await app.listen(server.port, server.host);
  Logger.log(`Admin interface: http://${server.host}:${server.port}/admin`, 'Bootstrap');
  Logger.log(`API docs: http://${server.host}:${server.port}/api/docs`, 'Bootstrap');
}
bootstrap();
