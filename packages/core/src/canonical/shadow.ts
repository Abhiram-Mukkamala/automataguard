/**
 * @file shadow.ts
 * @description Adversarial Shadow Canonicalizer with RFC 5892 ContextJ preservation
 * and monotonic shadowToOrig[] offset projection.
 * Zero native RegExp usage.
 */

import type { ShadowMap } from '../types.ts';

// RFC 5892 Indic Virama / Halant Codepoints
const INDIC_VIRAMAS = new Set<number>([
  0x094d, // Devanagari
  0x09cd, // Bengali
  0x0a4d, // Gurmukhi
  0x0acd, // Gujarati
  0x0b4d, // Oriya
  0x0bcd, // Tamil
  0x0c4d, // Telugu
  0x0ccd, // Kannada
  0x0d4d, // Malayalam
]);

// Common UTS #39 Confusables Homoglyph Map
const HOMOGLYPH_MAP = new Map<number, number>([
  // Cyrillic lowercase to Latin
  [0x0430, 0x61], // а -> a
  [0x0435, 0x65], // е -> e
  [0x043e, 0x6f], // о -> o
  [0x0440, 0x70], // р -> p
  [0x0441, 0x63], // с -> c
  [0x0443, 0x79], // у -> y
  [0x0445, 0x78], // х -> x
  [0x0456, 0x69], // і -> i
  [0x0458, 0x6a], // ј -> j

  // Cyrillic uppercase to Latin
  [0x0410, 0x41], // А -> A
  [0x0412, 0x42], // В -> B
  [0x0415, 0x45], // Е -> E
  [0x041a, 0x4b], // К -> K
  [0x041c, 0x4d], // М -> M
  [0x041d, 0x48], // Н -> H
  [0x041e, 0x4f], // О -> O
  [0x0420, 0x50], // Р -> P
  [0x0421, 0x43], // С -> C
  [0x0422, 0x54], // Т -> T
  [0x0425, 0x58], // Х -> X
]);

export class ShadowCanonicalizer {
  /**
   * Canonicalizes source string while constructing an exact shadowToOrig index array.
   */
  public canonicalize(source: string): ShadowMap {
    let shadowText = '';
    const shadowToOrig: number[] = [];

    let i = 0;
    while (i < source.length) {
      const origIndex = i;
      const cp = source.codePointAt(i)!;
      const charWidth = cp > 0xffff ? 2 : 1;

      // 1. Unicode Tag Characters (U+E0000 to U+E007F) -> Invisible, always stripped
      if (cp >= 0xe0000 && cp <= 0xe007f) {
        i += charWidth;
        continue;
      }

      // 2. Variation Selectors (U+FE00..U+FE0F and U+E0100..U+E01EF) -> Stripped
      if ((cp >= 0xfe00 && cp <= 0xfe0f) || (cp >= 0xe0100 && cp <= 0xe01ef)) {
        i += charWidth;
        continue;
      }

      // 3. BOM (U+FEFF), Zero-width space (U+200B), Soft hyphen (U+00AD) -> Stripped
      if (cp === 0xfeff || cp === 0x200b || cp === 0x00ad) {
        i += charWidth;
        continue;
      }

      // 4. RFC 5892 ContextJ: ZWNJ (U+200C) and ZWJ (U+200D)
      if (cp === 0x200c || cp === 0x200d) {
        // Look back to see if immediately preceded by an Indic Virama
        const prevCp = origIndex > 0 ? source.codePointAt(origIndex - 1) : -1;
        const isContextJValid = prevCp !== -1 && prevCp !== undefined && INDIC_VIRAMAS.has(prevCp);

        if (isContextJValid) {
          // Grammatically required Indic conjunct (e.g. क्‌ष) -> PRESERVE
          const ch = String.fromCodePoint(cp);
          shadowText += ch;
          for (let k = 0; k < ch.length; k++) {
            shadowToOrig.push(origIndex + k);
          }
        }
        // If not following Virama, it's an adversarial evasion -> STRIP
        i += charWidth;
        continue;
      }

      // 5. Fullwidth ASCII (U+FF01 to U+FF5E) -> project to standard ASCII (0x21 to 0x7E)
      if (cp >= 0xff01 && cp <= 0xff5e) {
        const asciiCp = cp - 0xfee0;
        const ch = String.fromCodePoint(asciiCp);
        shadowText += ch;
        shadowToOrig.push(origIndex);
        i += charWidth;
        continue;
      }

      // 6. Mathematical Alphanumeric Symbols (U+1D400..U+1D7FF)
      if (cp >= 0x1d400 && cp <= 0x1d7ff) {
        const asciiCp = this.normalizeMathSymbol(cp);
        const ch = String.fromCodePoint(asciiCp);
        shadowText += ch;
        for (let k = 0; k < ch.length; k++) {
          shadowToOrig.push(origIndex);
        }
        i += charWidth;
        continue;
      }

      // 7. UTS #39 Confusables Homoglyph Normalization
      const mappedHomoglyph = HOMOGLYPH_MAP.get(cp);
      if (mappedHomoglyph !== undefined) {
        const ch = String.fromCodePoint(mappedHomoglyph);
        shadowText += ch;
        shadowToOrig.push(origIndex);
        i += charWidth;
        continue;
      }

      // 8. Normal character
      const ch = String.fromCodePoint(cp);
      shadowText += ch;
      for (let k = 0; k < ch.length; k++) {
        shadowToOrig.push(origIndex + k);
      }
      i += charWidth;
    }

    return { shadowText, shadowToOrig };
  }

  /**
   * Projects original span [start, end] from shadow coordinates back to original string coordinates.
   */
  public projectSpan(shadowMap: ShadowMap, shadowStart: number, shadowEnd: number): { start: number; end: number } {
    if (shadowMap.shadowToOrig.length === 0) {
      return { start: 0, end: 0 };
    }
    const origStart = shadowMap.shadowToOrig[Math.min(shadowStart, shadowMap.shadowToOrig.length - 1)];
    const origEndLastChar = shadowMap.shadowToOrig[Math.min(shadowEnd - 1, shadowMap.shadowToOrig.length - 1)];
    return {
      start: origStart,
      end: origEndLastChar + 1,
    };
  }

  private normalizeMathSymbol(cp: number): number {
    // Bold/Italic Latin A-Z (0x1D400..)
    if (cp >= 0x1d400 && cp <= 0x1d419) return 0x41 + (cp - 0x1d400);
    // Bold/Italic Latin a-z (0x1D41A..)
    if (cp >= 0x1d41a && cp <= 0x1d433) return 0x61 + (cp - 0x1d41a);
    // Digits 0-9 (0x1D7CE..)
    if (cp >= 0x1d7ce && cp <= 0x1d7d7) return 0x30 + (cp - 0x1d7ce);
    return cp;
  }
}

export function canonicalizeShadow(source: string): ShadowMap {
  return new ShadowCanonicalizer().canonicalize(source);
}
