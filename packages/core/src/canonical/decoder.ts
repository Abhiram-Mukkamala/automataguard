/**
 * @file decoder.ts
 * @description Bounded depth-3 recursive decoder for Base64, Hex, Percent-encoding,
 * and split \uXXXX Unicode escapes with strict 4x expansion / 16KB budget guards.
 * Zero native RegExp usage.
 */

export interface DecodedLayer {
  depth: number;
  text: string;
  encoding: 'base64' | 'hex' | 'percent' | 'unicode_escape' | 'none';
}

const MAX_DECODE_DEPTH = 3;
const MAX_EXPANSION_RATIO = 4;
const MAX_DECODED_SIZE = 16384; // 16 KB

export class RecursiveDecoder {
  public decode(input: string): DecodedLayer[] {
    const layers: DecodedLayer[] = [{ depth: 0, text: input, encoding: 'none' }];
    let current = input;

    for (let depth = 1; depth <= MAX_DECODE_DEPTH; depth++) {
      const decodedResult = this.tryDecodeOneStep(current);
      if (!decodedResult || decodedResult.text === current) {
        break;
      }

      // Guard: Expansion ratio and maximum size
      if (
        decodedResult.text.length > input.length * MAX_EXPANSION_RATIO ||
        decodedResult.text.length > MAX_DECODED_SIZE
      ) {
        break;
      }

      layers.push({
        depth,
        text: decodedResult.text,
        encoding: decodedResult.encoding,
      });
      current = decodedResult.text;
    }

    return layers;
  }

  private tryDecodeOneStep(text: string): { text: string; encoding: DecodedLayer['encoding'] } | null {
    // 1. Try URL / Percent decoding if '%' exists
    if (text.includes('%')) {
      const percentDecoded = this.tryPercentDecode(text);
      if (percentDecoded && percentDecoded !== text) {
        return { text: percentDecoded, encoding: 'percent' };
      }
    }

    // 2. Try split \uXXXX escape decoding
    if (text.includes('\\u') || text.includes('\\U')) {
      const unicodeDecoded = this.tryUnicodeEscapeDecode(text);
      if (unicodeDecoded && unicodeDecoded !== text) {
        return { text: unicodeDecoded, encoding: 'unicode_escape' };
      }
    }

    // 3. Try Hex decoding (if even length >= 8, only hex chars)
    if (this.isStrictHex(text)) {
      const hexDecoded = this.tryHexDecode(text);
      if (hexDecoded) {
        return { text: hexDecoded, encoding: 'hex' };
      }
    }

    // 4. Try Base64 decoding
    if (this.isLikelyBase64(text)) {
      const b64Decoded = this.tryBase64Decode(text);
      if (b64Decoded) {
        return { text: b64Decoded, encoding: 'base64' };
      }
    }

    return null;
  }

  private tryPercentDecode(text: string): string | null {
    try {
      return decodeURIComponent(text);
    } catch {
      return null;
    }
  }

  private tryUnicodeEscapeDecode(text: string): string | null {
    let result = '';
    let i = 0;
    let modified = false;

    while (i < text.length) {
      if (text[i] === '\\' && (text[i + 1] === 'u' || text[i + 1] === 'U') && i + 5 < text.length) {
        const hex = text.slice(i + 2, i + 6);
        const code = parseInt(hex, 16);
        if (!isNaN(code) && code >= 0x20 && code <= 0x10ffff) {
          result += String.fromCodePoint(code);
          i += 6;
          modified = true;
          continue;
        }
      }
      result += text[i];
      i++;
    }

    return modified ? result : null;
  }

  private isStrictHex(text: string): boolean {
    if (text.length < 8 || text.length % 2 !== 0) return false;
    for (let i = 0; i < text.length; i++) {
      const c = text.charCodeAt(i);
      const isHex =
        (c >= 0x30 && c <= 0x39) || // 0-9
        (c >= 0x41 && c <= 0x46) || // A-F
        (c >= 0x61 && c <= 0x66); // a-f
      if (!isHex) return false;
    }
    return true;
  }

  private tryHexDecode(text: string): string | null {
    try {
      let result = '';
      for (let i = 0; i < text.length; i += 2) {
        const byte = parseInt(text.slice(i, i + 2), 16);
        // Ensure printable ASCII range
        if (byte < 0x20 && byte !== 0x09 && byte !== 0x0a && byte !== 0x0d) {
          return null;
        }
        result += String.fromCharCode(byte);
      }
      return result;
    } catch {
      return null;
    }
  }

  private isLikelyBase64(text: string): boolean {
    const trimmed = text.trim();
    if (trimmed.length < 12 || trimmed.length % 4 !== 0) return false;
    for (let i = 0; i < trimmed.length; i++) {
      const c = trimmed.charCodeAt(i);
      const isB64 =
        (c >= 0x41 && c <= 0x5a) || // A-Z
        (c >= 0x61 && c <= 0x7a) || // a-z
        (c >= 0x30 && c <= 0x39) || // 0-9
        c === 0x2b || // +
        c === 0x2f || // /
        c === 0x3d; // =
      if (!isB64) return false;
    }
    return true;
  }

  private tryBase64Decode(text: string): string | null {
    try {
      const raw = atob(text.trim());
      // Check if majority is printable ASCII
      let printableCount = 0;
      for (let i = 0; i < raw.length; i++) {
        const c = raw.charCodeAt(i);
        if ((c >= 0x20 && c <= 0x7e) || c === 0x0a || c === 0x0d || c === 0x09) {
          printableCount++;
        }
      }
      if (printableCount / raw.length > 0.8) {
        return raw;
      }
      return null;
    } catch {
      return null;
    }
  }
}

export function decodeRecursive(input: string): DecodedLayer[] {
  return new RecursiveDecoder().decode(input);
}
