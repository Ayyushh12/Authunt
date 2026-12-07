// Shared sanitizers for untrusted model output.
//
// Every AI call in Authunt is advisory: the model can suggest paths, payloads
// and explanations, but deterministic code decides whether those suggestions
// are safe to use. These helpers are the single place that decision is made.

export interface StringListOptions {
    maxItems?: number;
    maxLength?: number;
    minLength?: number;
}

/** Trim, collapse control characters and cap a single string. */
export function clampText(value: unknown, maxLength: number): string {
    if (typeof value !== 'string') return '';
    return value
        .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '')
        .replace(/\s+/g, ' ')
        .trim()
        .slice(0, maxLength);
}

/** Coerce unknown input into a bounded, de-duplicated list of strings. */
export function asStringList(value: unknown, options: StringListOptions = {}): string[] {
    const maxItems = options.maxItems ?? 8;
    const maxLength = options.maxLength ?? 400;
    const minLength = options.minLength ?? 1;
    if (!Array.isArray(value)) return [];

    const seen = new Set<string>();
    const out: string[] = [];
    for (const item of value) {
        const clean = clampText(item, maxLength);
        if (clean.length < minLength) continue;
        const key = clean.toLowerCase();
        if (seen.has(key)) continue;
        seen.add(key);
        out.push(clean);
        if (out.length >= maxItems) break;
    }
    return out;
}

/**
 * Validate a model-suggested URL path. Rejects absolute URLs, traversal,
 * query strings, whitespace, control characters and HTML-ish payloads so the
 * scan list cannot be poisoned by prompt output.
 */
export function sanitizePathCandidate(input: unknown, maxLength = 200): string | null {
    if (typeof input !== 'string') return null;

    let path = input.trim().replace(/^`+|`+$/g, '').replace(/^["']+|["']+$/g, '');
    if (!path) return null;

    // Markdown bullets / numbered list artifacts.
    path = path.replace(/^[-*•+>\d.)\s]+/, '').trim();
    if (!path) return null;

    // Absolute URLs, schemes and protocol-relative paths are not wordlist entries.
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(path)) return null;
    if (path.startsWith('//')) return null;
    if (path.includes('..')) return null;
    if (path.includes('\\')) return null;
    if (/[\s<>"'`{}|^[\]\u0000-\u001F\u007F]/.test(path)) return null;

    // Drop fragments and query strings.
    path = path.split('#')[0].split('?')[0].trim();
    if (!path) return null;

    if (!path.startsWith('/')) path = `/${path}`;
    path = path.replace(/\/{2,}/g, '/');

    // No `.` or `..` segments, even after normalisation.
    if (path.split('/').some(segment => segment === '.' || segment === '..')) return null;

    // Keep the historical safe character set. `%` and `@` are required by
    // some real endpoints (encoded names, scoped tokens).
    if (!/^\/[A-Za-z0-9._~\-/%+@]*$/.test(path)) return null;
    if (path.length > maxLength) return null;

    return path.replace(/\/+$/, '') || '/';
}

const CREDENTIAL_NOISE = /^(?:here(?:'s| is| are)\b|these are\b|sure[,:]?\b|note:?\b|output:?\b|password(?:s)?:?\s*$|username(?:s)?:?\s*$)/i;

/**
 * Normalise a credential list from model output. Accepts either a newline
 * list or a `{ values: [...] }` JSON object. Drops commentary, numbering,
 * quotes and control characters, then de-duplicates (case-sensitive: passwords
 * are case-sensitive).
 */
export function sanitizeCredentialList(value: unknown, options: { maxItems?: number; maxLength?: number } = {}): string[] {
    const maxItems = options.maxItems ?? 60;
    const maxLength = options.maxLength ?? 128;

    let rawItems: string[] = [];
    if (Array.isArray(value)) {
        rawItems = value.filter((item): item is string => typeof item === 'string');
    } else if (typeof value === 'string') {
        rawItems = value.split(/\r?\n/);
    } else if (value && typeof value === 'object') {
        const values = (value as any).values ?? (value as any).passwords ?? (value as any).usernames ?? (value as any).items;
        if (Array.isArray(values)) {
            rawItems = values.filter((item): item is string => typeof item === 'string');
        }
    }

    const seen = new Set<string>();
    const out: string[] = [];
    for (const raw of rawItems) {
        if (typeof raw !== 'string') continue;
        let item = raw
            .replace(/^\uFEFF/, '')
            .replace(/[\u0000-\u001F\u007F]/g, '')
            .trim();

        // Strip list numbering, bullets and wrapping quotes/backticks.
        item = item.replace(/^(?:\d{1,3}[.)]\s*|[-*•+>]\s*)/, '').trim();
        item = item.replace(/^`+|`+$/g, '').replace(/^["']+|["']+$/g, '').trim();

        if (!item) continue;
        if (item.length > maxLength) continue;
        if (/\s{2,}/.test(item)) continue;
        if (/^[{\[]/.test(item)) continue;
        if (CREDENTIAL_NOISE.test(item)) continue;
        if (/:\/\/|<\/?[a-z]/i.test(item)) continue;

        if (seen.has(item)) continue;
        seen.add(item);
        out.push(item);
        if (out.length >= maxItems) break;
    }
    return out;
}

/**
 * Remove URLs and CVE identifiers that the model invented. Anything not
 * present in the machine-generated evidence is replaced with a neutral marker
 * so the report cannot cite evidence that does not exist.
 */
export function stripUngroundedReferences(text: string, grounding: string): string {
    if (!text) return '';
    const allowedText = (grounding || '').toLowerCase();

    let result = text.replace(/https?:\/\/[^\s)<>"']+/gi, url => {
        try {
            const parsed = new URL(url);
            const host = parsed.host.toLowerCase();
            const path = parsed.pathname.toLowerCase();
            if (allowedText.includes(host)) return url;
            if (path.length > 1 && allowedText.includes(path)) return url;
        } catch { /* fall through */ }
        return '[unverified link removed]';
    });

    result = result.replace(/CVE-\d{4}-\d{4,7}/gi, cve => (
        allowedText.includes(cve.toLowerCase()) ? cve.toUpperCase() : '[unverified CVE reference removed]'
    ));

    return result;
}

/** Normalise a severity string to the contract used by the advanced modules. */
export function normalizeSeverity(value: unknown): 'critical' | 'high' | 'medium' | 'low' | 'success' | 'warn' {
    const severity = String(value || '').toLowerCase();
    if (severity === 'critical' || severity === 'high' || severity === 'medium' || severity === 'low' || severity === 'success' || severity === 'warn') {
        return severity;
    }
    return 'warn';
}
