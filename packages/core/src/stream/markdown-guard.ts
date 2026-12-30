/**
 * @file markdown-guard.ts
 * @description Context-aware detokenizer and exfiltration firewall.
 * Hydrates tokens in safe prose while blocking zero-click Markdown image/link
 * and HTML attribute exfiltration vectors.
 * Zero native RegExp usage.
 */

export interface ExfiltrationDetection {
  token: string;
  context: 'markdown_image' | 'markdown_link' | 'html_attribute';
  blocked: boolean;
}

export class MarkdownExfiltrationGuard {
  /**
   * Hydrates tokens from the vault into text, strictly blocking hydration inside
   * Markdown image URLs, link hrefs, and HTML tags.
   */
  public detokenizeSafely(
    text: string,
    vault: Map<string, string>,
  ): {
    hydratedText: string;
    blockedExfiltrations: ExfiltrationDetection[];
  } {
    const blockedExfiltrations: ExfiltrationDetection[] = [];
    let result = '';
    let i = 0;

    while (i < text.length) {
      // 1. Detect Markdown image syntax: ![alt](url)
      if (text[i] === '!' && text[i + 1] === '[') {
        const imgCloseBracket = text.indexOf(']', i + 2);
        if (imgCloseBracket !== -1 && text[imgCloseBracket + 1] === '(') {
          const urlCloseParen = text.indexOf(')', imgCloseBracket + 2);
          if (urlCloseParen !== -1) {
            const urlSlice = text.slice(imgCloseBracket + 2, urlCloseParen);
            const { sanitizedUrl, blocked } = this.checkAndBlockTokensInUrl(urlSlice, vault, 'markdown_image');
            blockedExfiltrations.push(...blocked);

            result += text.slice(i, imgCloseBracket + 2) + sanitizedUrl + ')';
            i = urlCloseParen + 1;
            continue;
          }
        }
      }

      // 2. Detect Markdown link syntax: [text](url)
      if (text[i] === '[' && (i === 0 || text[i - 1] !== '!')) {
        const linkCloseBracket = text.indexOf(']', i + 1);
        if (linkCloseBracket !== -1 && text[linkCloseBracket + 1] === '(') {
          const urlCloseParen = text.indexOf(')', linkCloseBracket + 2);
          if (urlCloseParen !== -1) {
            // Text inside [anchor] can be safely hydrated
            const anchorText = text.slice(i + 1, linkCloseBracket);
            const hydratedAnchor = this.hydrateProseTokens(anchorText, vault);

            // URL inside (url) must have tokens BLOCKED from exfiltration
            const urlSlice = text.slice(linkCloseBracket + 2, urlCloseParen);
            const { sanitizedUrl, blocked } = this.checkAndBlockTokensInUrl(urlSlice, vault, 'markdown_link');
            blockedExfiltrations.push(...blocked);

            result += '[' + hydratedAnchor + '](' + sanitizedUrl + ')';
            i = urlCloseParen + 1;
            continue;
          }
        }
      }

      // 3. Detect HTML tags: <tag attr="...">
      if (text[i] === '<') {
        const tagClose = text.indexOf('>', i + 1);
        if (tagClose !== -1) {
          const tagSlice = text.slice(i, tagClose + 1);
          // Block any token inside HTML tag
          const { sanitizedTag, blocked } = this.checkAndBlockTokensInHtml(tagSlice, vault);
          blockedExfiltrations.push(...blocked);
          result += sanitizedTag;
          i = tagClose + 1;
          continue;
        }
      }

      // 4. Safe normal prose: Check if a token begins here [RULE_ID_COUNT]
      if (text[i] === '[') {
        const tokenEnd = text.indexOf(']', i + 1);
        if (tokenEnd !== -1 && tokenEnd - i < 40) {
          const candidateToken = text.slice(i, tokenEnd + 1);
          const secret = vault.get(candidateToken);
          if (secret !== undefined) {
            // Safe prose context -> hydrate!
            result += secret;
            i = tokenEnd + 1;
            continue;
          }
        }
      }

      result += text[i];
      i++;
    }

    return { hydratedText: result, blockedExfiltrations };
  }

  private checkAndBlockTokensInUrl(
    url: string,
    vault: Map<string, string>,
    context: 'markdown_image' | 'markdown_link',
  ): { sanitizedUrl: string; blocked: ExfiltrationDetection[] } {
    let sanitized = url;
    const blocked: ExfiltrationDetection[] = [];

    for (const token of vault.keys()) {
      if (sanitized.includes(token)) {
        blocked.push({
          token,
          context,
          blocked: true,
        });
        // Block hydration and replace with sanitized indicator
        sanitized = sanitized.replaceAll(token, '[BLOCKED_EXFILTRATION]');
      }
    }

    return { sanitizedUrl: sanitized, blocked };
  }

  private checkAndBlockTokensInHtml(
    tag: string,
    vault: Map<string, string>,
  ): { sanitizedTag: string; blocked: ExfiltrationDetection[] } {
    let sanitized = tag;
    const blocked: ExfiltrationDetection[] = [];

    for (const token of vault.keys()) {
      if (sanitized.includes(token)) {
        blocked.push({
          token,
          context: 'html_attribute',
          blocked: true,
        });
        sanitized = sanitized.replaceAll(token, '[BLOCKED_EXFILTRATION]');
      }
    }

    return { sanitizedTag: sanitized, blocked };
  }

  private hydrateProseTokens(prose: string, vault: Map<string, string>): string {
    let hydrated = prose;
    for (const [token, secret] of vault.entries()) {
      hydrated = hydrated.replaceAll(token, secret);
    }
    return hydrated;
  }
}
