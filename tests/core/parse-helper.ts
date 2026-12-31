import type { ASTNode } from '../../packages/core/src/types.ts';
import { parseRegex } from '../../packages/core/src/regex/parser.ts';

export function parseAst(pattern: string): ASTNode {
  const result = parseRegex(pattern);
  if (!result.ok) throw new Error(`Parse failed: ${result.error.message}`);
  return result.ast;
}
