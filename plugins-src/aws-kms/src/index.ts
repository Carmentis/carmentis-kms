import { KMSClient } from '@aws-sdk/client-kms';
import { createPlugin } from './plugin';

// Explicit credentials + region only: the sandbox has an empty environment and cannot read ~/.aws.
export default createPlugin({
  clientFactory: ({ accessKeyId, secretAccessKey, sessionToken, region }) =>
    new KMSClient({
      region,
      credentials: { accessKeyId, secretAccessKey, ...(sessionToken ? { sessionToken } : {}) },
      maxAttempts: 2,
      useFipsEndpoint: false,
      useDualstackEndpoint: false,
      requestHandler: { requestTimeout: 8_000, connectionTimeout: 4_000 },
    }),
});
