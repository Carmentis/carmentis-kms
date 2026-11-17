import { BadGatewayException, Injectable, Logger, NotImplementedException, RequestTimeoutException } from '@nestjs/common';
import { fork } from 'node:child_process';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { AppConfigService } from '../config/app-config.service';
import type { LoadedPlugin } from './plugin-api';

// Copied into dist/ by nest-cli (see "assets" in nest-cli.json).
const RUNNER = join(__dirname, 'runner', 'plugin-runner.mjs');

export type PluginMethod = 'capabilities' | 'handle';

@Injectable()
export class PluginRunnerService {
  private readonly logger = new Logger(PluginRunnerService.name);
  private readonly timeoutMs: number;

  constructor(config: AppConfigService) {
    this.timeoutMs = config.config.plugins.timeout_ms;
  }

  /**
   * Runs one plugin operation in a throwaway process: empty env, read access limited to its own
   * directory, capped memory, timeout. Arguments (which may hold secrets) travel over IPC only
   * and are never logged.
   */
  run(plugin: LoadedPlugin, method: PluginMethod, args: Record<string, unknown>): Promise<unknown> {
    this.logger.log(`Plugin ${plugin.manifest.id}: ${method}${typeof args.method === 'string' ? ` ${args.method}` : ''}`);

    return new Promise((resolve, reject) => {
      const child = fork(RUNNER, [], {
        env: {},
        execArgv: [
          '--permission',
          `--allow-fs-read=${RUNNER}`,
          `--allow-fs-read=${plugin.dir}`,
          '--max-old-space-size=128',
        ],
        stdio: ['ignore', 'ignore', 'ignore', 'ipc'],
      });

      const timer = setTimeout(() => {
        child.kill('SIGKILL');
        reject(new RequestTimeoutException('The plugin exceeded its time limit'));
      }, this.timeoutMs);

      child.once('message', (msg: { ok: boolean; result?: unknown; error?: string; code?: string }) => {
        clearTimeout(timer);
        child.kill('SIGKILL');
        if (msg.ok) resolve(msg.result);
        else if (msg.code === 'UNSUPPORTED') reject(new NotImplementedException(msg.error ?? 'Not supported by this plugin'));
        else reject(new BadGatewayException(msg.error ?? 'Plugin failure'));
      });
      child.once('error', (e) => {
        clearTimeout(timer);
        reject(e);
      });
      // No effect if already settled; otherwise the plugin crashed before replying.
      child.once('exit', (code, signal) => {
        clearTimeout(timer);
        reject(new BadGatewayException(`The plugin stopped without replying (${signal ?? `code ${code}`})`));
      });

      child.send({ entry: pathToFileURL(plugin.entry).href, method, args });
    });
  }
}
