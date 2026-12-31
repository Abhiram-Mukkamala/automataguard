import worker from '../packages/worker/src/index.ts';

export const config = {
  runtime: 'edge',
};

const env = {
  ENVIRONMENT: 'production',
  DEFAULT_ACTION: 'redact',
};

export default function handler(request: Request): Promise<Response> {
  const url = new URL(request.url);
  const chunkSize = url.searchParams.get('chunkSize');

  if (request.method === 'GET' && chunkSize !== null) {
    url.searchParams.set('chunk', chunkSize);
    url.searchParams.delete('chunkSize');
    return worker.fetch(new Request(url, { headers: request.headers }), env, {});
  }

  return worker.fetch(request, env, {});
}
