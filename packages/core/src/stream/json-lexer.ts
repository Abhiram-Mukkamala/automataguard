/**
 * @file json-lexer.ts
 * @description Pushdown streaming JSON/MCP delta lexer with split-escape resolution
 * and RFC 8259 compliant token re-escaping.
 * Zero native RegExp usage.
 */

export type JSONLexerState = 'ROOT' | 'IN_STRING' | 'IN_ESCAPE' | 'IN_UNICODE_HEX';

export interface JSONLexerChunkResult {
  emittedText: string;
  insideString: boolean;
}

export class PushdownJSONLexer {
  private state: JSONLexerState = 'ROOT';
  private escapeBuffer = '';
  private quoteChar = '"';

  /**
   * Processes a streaming fragment of JSON/MCP tool call payload.
   */
  public process(chunk: string): JSONLexerChunkResult {
    let emitted = '';

    for (let i = 0; i < chunk.length; i++) {
      const ch = chunk[i];

      switch (this.state) {
        case 'ROOT':
          if (ch === '"') {
            this.state = 'IN_STRING';
            this.quoteChar = '"';
          }
          emitted += ch;
          break;

        case 'IN_STRING':
          if (ch === '\\') {
            this.state = 'IN_ESCAPE';
            this.escapeBuffer = '\\';
          } else if (ch === this.quoteChar) {
            this.state = 'ROOT';
            emitted += ch;
          } else {
            emitted += ch;
          }
          break;

        case 'IN_ESCAPE':
          this.escapeBuffer += ch;
          if (ch === 'u' || ch === 'U') {
            this.state = 'IN_UNICODE_HEX';
          } else {
            // Completed 2-char escape (\", \\, \n, \r, \t, etc.)
            emitted += this.escapeBuffer;
            this.escapeBuffer = '';
            this.state = 'IN_STRING';
          }
          break;

        case 'IN_UNICODE_HEX':
          this.escapeBuffer += ch;
          if (this.escapeBuffer.length === 6) {
            // Completed \uXXXX
            emitted += this.escapeBuffer;
            this.escapeBuffer = '';
            this.state = 'IN_STRING';
          }
          break;
      }
    }

    return {
      emittedText: emitted,
      insideString: this.state === 'IN_STRING' || this.state === 'IN_ESCAPE' || this.state === 'IN_UNICODE_HEX',
    };
  }

  /**
   * Re-escapes a string for safe inclusion inside a JSON string literal (RFC 8259).
   */
  public static escapeForJSONString(raw: string): string {
    let escaped = '';
    for (let i = 0; i < raw.length; i++) {
      const ch = raw[i];
      const cp = raw.charCodeAt(i);

      if (ch === '"') escaped += '\\"';
      else if (ch === '\\') escaped += '\\\\';
      else if (ch === '\b') escaped += '\\b';
      else if (ch === '\f') escaped += '\\f';
      else if (ch === '\n') escaped += '\\n';
      else if (ch === '\r') escaped += '\\r';
      else if (ch === '\t') escaped += '\\t';
      else if (cp < 0x20) {
        escaped += '\\u' + cp.toString(16).padStart(4, '0');
      } else {
        escaped += ch;
      }
    }
    return escaped;
  }
}
