import {
  CACHE_DECEPTION_SUFFIXES,
  CACHE_PATH_VARIANTS,
  CACHE_UNKEYED_HEADERS,
} from '../lib/payload-corpus.js';
import {
  type LogFn,
  type Target,
  type HttpResponse,
  request,
  calibrate,
  isSoft404,
  similarity,
  appendQuery,
} from './shared.js';

function cacheState(res: HttpResponse | null): string {
  if (!res) return 'none';
  const raw = `${res.headers['x-cache'] || ''} ${res.headers['cf-cache-status'] || ''} ${res.headers['x-vercel-cache'] || ''} ${res.headers['x-cache-status'] || ''} ${res.headers['x-proxy-cache'] || ''}`.toLowerCase();
  // STALE/PRERENDER mean a cached copy was served (possibly revalidated), so
  // they still count as shared-cache evidence for a poisoning replay.
  if (/\b(?:hit|stale|prerender)\b|hit-from|tcp_hit/.test(raw)) return 'hit';
  if (/\b(?:miss|tcp_miss)\b/.test(raw)) return 'miss';
  if (/\b(?:dynamic|bypass|expired|revalidated)\b/.test(raw)) return 'dynamic';
  const age = Number(res.headers['age'] || '0');
  if (age > 0) return 'hit';
  return 'unknown';
}

function isCacheable(res: HttpResponse | null): boolean {
  if (!res) return false;
  const cc = (res.headers['cache-control'] || '').toLowerCase();
  // `s-maxage=0` / `max-age=0` prove the opposite of cacheability.
  return /(?:public|s-maxage=[1-9]|max-age=[1-9])/.test(cc) && !/no-store|private/.test(cc);
}

function staticPath(path: string, suffix: string, nonce: string): string {
  const clean = path.split('?')[0].replace(/\/$/, '');
  return `${clean || ''}/authunt-${nonce}${suffix}`;
}

export async function runTimestampInjector(target: Target, log: LogFn, opt: Record<string, any>): Promise<void> {
  const tactic = String(opt.tactic || 'unkeyed');
  log(`[INFO] Cache Analysis Engine — poisoning, deception and cache-key confusion (${tactic})`);
  const cal = await calibrate(target.origin, target.path, 5000);
  const baseline = cal.target || cal.root;
  if (!baseline) {
    log(`[ERROR] Target unreachable.`);
    return;
  }

  const deadline = Date.now() + 45_000;
  const nonce = `${Date.now().toString(36)}${Math.random().toString(36).slice(2, 7)}`;
  const cacheHeader = baseline.headers['x-cache'] || baseline.headers['cf-cache-status'] || baseline.headers['x-vercel-cache'] || baseline.headers['age'] || 'none';
  log(`[DEBUG] Baseline cache posture: ${cacheHeader} | cache-control: ${baseline.headers['cache-control'] || 'none'}`);
  if (tactic === 'smuggle') {
    log(`[INFO] Cache smuggling needs a desync-capable front end and a second request to prove; this run focuses on cache-key and deception tests instead of simulating a desync.`);
  }
  let confirmed = 0;
  let deceptionCandidateLogged = false;

  // ── Web cache poisoning: reflection is not enough; re-request the same key. ──
  if (tactic !== 'delimiter' && tactic !== 'smuggle') {
    log(`[ACTIVE] Phase 1: ${CACHE_UNKEYED_HEADERS.length} unkeyed-header probes (reflection + same-key replay)`);
    const canaryHost = `authunt-${nonce}.example.com`;
    const canaryPath = `/authunt-${nonce}`;
    let reflectedAny = false;

    for (const probe of CACHE_UNKEYED_HEADERS) {
      if (Date.now() >= deadline) break;
      const value = probe.value
        .replace('{host}', canaryHost)
        .replace('{url}', canaryPath);
      const canary = probe.kind === 'host' ? canaryHost : probe.kind === 'url' ? canaryPath : '';
      const probeUrl = appendQuery(target.url.toString(), 'authunt_cache', `${nonce}-${probe.name.toLowerCase()}`);
      const poison = await request(probeUrl, { timeoutMs: 6000, headers: { [probe.name]: value } });
      if (!poison) continue;

      if (probe.kind === 'scheme') {
        if (target.url.protocol === 'https:' && poison.location.startsWith('http://') && !baseline.location.startsWith('http://')) {
          confirmed++;
          log(`[MEDIUM] ${probe.name} caused an HTTPS→HTTP redirect (${poison.location}).`);
        }
      } else if (canary && (poison.body.includes(canary) || poison.location.includes(canary))) {
        reflectedAny = true;
        const verify = await request(probeUrl, { timeoutMs: 6000 });
        const stored = !!verify && (verify.body.includes(canary) || verify.location.includes(canary));
        // A shared cache must actually show a hit (or an Age header) on the
        // replay. A cacheable directive alone only means the response *could*
        // be cached, so it is not proof.
        const cached = !!verify && cacheState(verify) === 'hit';
        if (stored && cached) {
          confirmed++;
          log(`[CRITICAL] Web cache poisoning confirmed via ${probe.name}: the canary persisted on a second request with the same cache key (${cacheState(verify)}).`);
        } else if (stored) {
          log(`[WARN] ${probe.name} persisted on replay, but the response shows no shared-cache evidence. This may be server-side state rather than cache poisoning; not counted.`);
        } else if (poison.location.includes(canary)) {
          confirmed++;
          log(`[HIGH] Header-based open redirect via ${probe.name}: ${poison.location} (the value was not cached, so this is an open redirect rather than cache poisoning).`);
        } else {
          log(`[WARN] ${probe.name} is reflected but was not stored on replay. Potential cache poisoning if the cache rule changes; not counted as confirmed.`);
        }
      }
    }

    if (!reflectedAny) log(`[INFO] No unkeyed host/URL-header reflection was observed across the corpus.`);
  }

  // ── Cache deception: a dynamic page served under a static extension. ──
  {
    log(`[ACTIVE] Phase 2: static-extension cache deception`);
    const suffixes = CACHE_DECEPTION_SUFFIXES.slice(0, 12);
    for (const suffix of suffixes) {
      if (Date.now() >= deadline) break;
      const decoyPath = staticPath(target.path, suffix, nonce);
      const decoyUrl = appendQuery(`${target.origin}${decoyPath}`, 'authunt_cb', nonce);
      const first = await request(decoyUrl, { timeoutMs: 6000 });
      const second = await request(decoyUrl, { timeoutMs: 6000 });
      if (!first || !second) continue;
      if (isSoft404(first, cal)) continue;

      const looksDynamic = similarity(first, baseline) >= 0.82 ||
        (first.contentType.includes('html') && first.body.length > 500);
      if (!looksDynamic) continue;

      const hit = cacheState(second) === 'hit' || cacheState(first) === 'hit';
      if (hit) {
        confirmed++;
        log(`[HIGH] Cache deception confirmed: dynamic content for ${target.path} was served and cached at ${decoyPath} (${cacheState(second)}).`);
        break;
      }
      if (isCacheable(first)) {
        // A cacheable directive only means the response *could* be cached. It
        // is not proof that a shared cache stored it, so this is review-only.
        // Every suffix usually behaves the same; report the candidate once.
        if (!deceptionCandidateLogged) {
          deceptionCandidateLogged = true;
          log(`[WARN] Cache deception candidate: the origin ignores a static suffix and returns dynamic HTML marked cacheable, but no cache hit was observed. Not counted; manual verification of the cache tier is required.`);
        }
        continue;
      }
      log(`[INFO] ${suffix} decoy returned dynamic content but is not cacheable (${first.headers['cache-control'] || 'no cache-control'}). Not counted.`);
    }
  }

  // ── Cache-key confusion / delimiter discrepancy. ──
  if (tactic === 'delimiter' || tactic === 'unkeyed') {
    log(`[ACTIVE] Phase 3: delimiter and cache-key confusion (${CACHE_PATH_VARIANTS.length} path shapes)`);
    // Build from the pathname only. Keeping the query string would produce
    // malformed shapes like `/page?x=1;authunt-...`, and a literal `?` in a
    // variant starts the query instead of testing the path parser.
    const base = target.path.split('?')[0].replace(/\/+$/, '');
    for (const variant of CACHE_PATH_VARIANTS) {
      if (Date.now() >= deadline) break;
      const replaced = variant.path.replace('{base}', base).replace('{nonce}', nonce);
      const variantPath = replaced.startsWith('/') ? replaced : `/${replaced}`;
      const url = appendQuery(`${target.origin}${variantPath}`, 'authunt_cb', nonce);
      const first = await request(url, { timeoutMs: 6000 });
      const second = await request(url, { timeoutMs: 6000 });
      if (!first || !second) continue;
      // A catch-all/soft-404 origin returns the same shell for every shape and
      // may cache it. That is not cache-key confusion.
      if (isSoft404(first, cal)) continue;
      if (cacheState(second) === 'hit' && similarity(first, baseline) >= 0.82) {
        confirmed++;
        log(`[HIGH] Cache-key confusion confirmed (${variant.name}): ${variantPath} was cached while returning the dynamic page.`);
        break;
      }
    }
  }

  // ── PURGE method: require a control method to be rejected. ──
  log(`[ACTIVE] Phase 4: PURGE method exposure`);
  const purgeUrl = appendQuery(target.url.toString(), 'authunt_purge', nonce);
  const purge = await request(purgeUrl, { method: 'PURGE', timeoutMs: 5000 });
  const control = await request(purgeUrl, { method: 'AUTHUNTINVALIDMETHOD', timeoutMs: 5000 });
  if (purge && [200, 202, 204].includes(purge.status) && (!control || ![200, 202, 204].includes(control.status))) {
    confirmed++;
    log(`[MEDIUM] HTTP PURGE is enabled (HTTP ${purge.status}); an attacker may be able to flush cached content. Control method returned HTTP ${control?.status ?? 'n/a'}.`);
  } else if (purge && [200, 202, 204].includes(purge.status) && control && [200, 202, 204].includes(control.status)) {
    log(`[INFO] PURGE and an invalid control method both returned 2xx; the server treats unknown methods generically, so PURGE is not confirmed.`);
  }

  log(`[DONE] Cache analysis complete: ${confirmed} confirmed issue(s).`);
  if (confirmed === 0) log(`[INFO] No cache poisoning or deception was confirmed. Reflection alone is deliberately not counted.`);
}
