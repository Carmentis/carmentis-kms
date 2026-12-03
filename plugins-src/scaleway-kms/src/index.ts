import { createPlugin } from './plugin';

// The sandbox has an empty environment: credentials and region always come from the wallet secret.
export default createPlugin({ fetch: globalThis.fetch.bind(globalThis) });
