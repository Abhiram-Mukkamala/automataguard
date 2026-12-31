import worker from '../packages/worker/src/index.ts';

export const config = {
  runtime: 'edge',
};

const env = {
  ENVIRONMENT: 'production',
  DEFAULT_ACTION: 'redact',
};

export default function handler(request: Request): Promise<Response> {
  return worker.fetch(request, env, {});
}
