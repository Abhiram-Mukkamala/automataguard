# src/ui — Unslop Technical-Mono Workbench Rules

Aesthetic direction: **Utilitarian-Dense Technical-Mono Security Workbench** (Compiler Explorer / Wireshark density).

## STRICT VISUAL BANS (ZERO TOLERANCE)
- Do not use indigo, violet, or purple accents or their palette utility classes.
- Do not use gradient-clipped text or multi-surface gradients.
- NO centered SaaS hero section + 3-card feature grid.
- Avoid repeated oversized rounded cards and pill shapes; use crisp `2px–4px` radii and `1px` borders.
- NO emoji icons; use crisp monochrome 14–16px SVG icons (`lucide-react`).
- NO `whileHover={{ scale: 1.05 }}` animation spam or unprompted neon glows.
- NO marketing buzzwords ("Supercharge", "Revolutionary", "Transform", "Welcome back!").

## APPROVED DESIGN TOKENS
- Canvas: `#F7F8FA` | Active pane: `#FFFFFF` | Hairline divider: `#E2E6EC` | Primary ink: `#111418` | Muted ink: `#525C68`
- Execution accent: `#0F52BA` (Cobalt)
- Danger / ReDoS / Tampered / Exfil Blocked: `#C62828` (Crimson)
- Proven / Verified / Valid: `#157347` (Emerald)
- Typography: `IBM Plex Mono` (code, regexes, byte chunks, DFA states, SARIF/receipts) + `IBM Plex Sans` (dense controls, labels).
