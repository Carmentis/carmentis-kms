// Child process entry point: loads the plugin, runs ONE operation, replies over IPC.
// The process never exits by itself: the server kills it once the reply is read
// (exiting right away could drop the IPC message when the plugin answers very fast).
// Binary data crosses the IPC boundary as base64.
process.once('message', async ({ entry, method, args }) => {
  let reply;
  try {
    const mod = await import(entry);
    const plugin = mod.default ?? mod;
    if (method === 'capabilities') {
      if (typeof plugin.capabilities !== 'function') throw Object.assign(new Error('The plugin does not implement capabilities()'), { code: 'UNSUPPORTED' });
      reply = { ok: true, result: await plugin.capabilities(args.secret) };
    } else if (method === 'handle') {
      if (typeof plugin.handle !== 'function') throw Object.assign(new Error('The plugin does not implement handle()'), { code: 'UNSUPPORTED' });
      const data = typeof args.data === 'string' ? new Uint8Array(Buffer.from(args.data, 'base64')) : undefined;
      const result = await plugin.handle(args.method, { secret: args.secret, params: args.params, data });
      // Uint8Array results (e.g. raw signatures) are tagged so the server can decode them.
      reply = { ok: true, result: result instanceof Uint8Array ? { __bytes: Buffer.from(result).toString('base64') } : result };
    } else {
      throw new Error(`Unknown method ${method}`);
    }
  } catch (e) {
    reply = { ok: false, error: e instanceof Error ? e.message : String(e), code: e && e.code };
  }
  process.send(reply);
});
