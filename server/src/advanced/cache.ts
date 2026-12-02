import {
  type LogFn,
  type Target,
  type HttpResponse,
  request,
  calibrate,
  isSoft404,
  similarity,
  describeResponse,
  appendQuery,
} from './shared.js';

function cacheState(res: HttpResponse | null): string {
  if (!res) return 'none';
  const raw = `${res.headers['x-cache'] || ''} ${res.headers['cf-cache-status'] || ''} ${res.headers['x-vercel-cache'] || ''} ${res.headers['x-cache-status'] || ''}`.toLowerCase();
  if (/\bhit\b|hit-from|tcp_hit/.test(raw)) return 'hit';
  if (/\bmiss\b|tcp_miss/.test(raw)) return 'miss';
  if (/\b(dynamic|bypass|expired|stale|revalidated)\b/.test(raw)) return 'dynamic';
  const age = Number(res.headers['age'] || '0');
  if (age > 0) return 'hit';
  return 'unknown';
}

function isCacheable(res: HttpResponse | null): boolean {
  if (!res) return false;
  const cc = (res.headers['cache-control'] || '').toLowerCase();
  return /(?:public|s-maxage|max-age=[1-9])/.test(cc) && !/no-store|private/.test(cc);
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

  const nonce = `${Date.now().toString(36)}${Math.random().toString(36).slice(2, 7)}`;
  const cacheHeader = baseline.headers['x-cache'] || baseline.headers['cf-cache-status'] || baseline.headers['x-vercel-cache'] || baseline.headers['age'] || 'none';
  log(`[DEBUG] Baseline cache posture: ${cacheHeader} | cache-control: ${baseline.headers['cache-control'] || 'none'}`);
  if (tactic === 'smuggle') {
    log(`[INFO] Cache smuggling needs a desync-capable front end and a second request to prove; this run focuses on cache-key and deception tests instead of simulating a desync.`);
  }
  let confirmed = 0;

  // ── Web cache poisoning: reflection is not enough; re-request the same key. ──
  if (tactic !== 'delimiter' && tactic !== 'smuggle') {
    log(`[ACTIVE] Phase 1: unkeyed-header cache poisoning (reflection + same-key replay)`);
    const canaryHost = `authunt-${nonce}.example.com`;
    const poisonUrl = appendQuery(target.url.toString(), 'authunt_cache', nonce);
    const poisonHeaders = {
      'X-Forwarded-Host': canaryHost,
      'X-Host': canaryHost,
      'X-Forwarded-Scheme': 'http',
    };
    const poison = await request(poisonUrl, { timeoutMs: 6000, headers: poisonHeaders });
    if (poison) {
      const bodyReflects = poison.body.includes(canaryHost);
      const locationReflects = poison.location.includes(canaryHost);
      if (bodyReflects || locationReflects) {
        const verify = await request(poisonUrl, { timeoutMs: 6000 });
        const stored = !!verify && (verify.body.includes(canaryHost) || verify.location.includes(canaryHost));
        // A shared cache must actually show a hit (or an Age header) on the
        // replay. A cacheable directive alone only means the response *could*
        // be cached, so it is not proof.
        const cached = !!verify && cacheState(verify) === 'hit';
        if (stored && cached) {
          confirmed++;
          log(`[CRITICAL] Web cache poisoning confirmed: the canary host persisted on a second request with the same cache key (${cacheState(verify)}).`);
        } else if (stored) {
          log(`[WARN] The unkeyed header persisted on replay, but the response shows no shared-cache evidence. This may be server-side state rather than cache poisoning; not counted.`);
        } else if (locationReflects) {
          confirmed++;
          log(`[HIGH] Header-based open redirect: ${poison.location} (the value was not cached, so this is an open redirect rather than cache poisoning).`);
        } else {
          log(`[WARN] Unkeyed header is reflected but was not stored on replay. Potential cache poisoning if the cache rule changes; not counted as confirmed.`);
        }
      } else {
        log(`[INFO] No unkeyed host-header reflection observed.`);
      }

      if (target.url.protocol === 'https:' && poison.location.startsWith('http://') && !baseline.location.startsWith('http://')) {
        confirmed++;
        log(`[MEDIUM] X-Forwarded-Scheme caused an HTTPS→HTTP redirect (${poison.location}).`);
      }
    }
  }

  // ── Cache deception: a dynamic page served under a static extension. ──
  {
    log(`[ACTIVE] Phase 2: static-extension cache deception`);
    const suffixes = ['.css', '.js', '.ico'];
    for (const suffix of suffixes) {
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
        confirmed++;
        log(`[MEDIUM] Cache deception candidate: the origin ignores the ${suffix} suffix and returns dynamic HTML; the response is marked cacheable but no cache hit was observed.`);
        break;
      }
      log(`[INFO] ${suffix} decoy returned dynamic content but is not cacheable (${first.headers['cache-control'] || 'no cache-control'}). Not counted.`);
    }
  }

  // ── Cache-key confusion / delimiter discrepancy. ──
  if (tactic === 'delimiter' || tactic === 'unkeyed') {
    log(`[ACTIVE] Phase 3: delimiter and cache-key confusion`);
    const variants = [`${target.path.replace(/\/$/, '')};authunt.css`, `${target.path.replace(/\/$/, '')}%00authunt.css`];
    for (const variant of variants) {
      const url = appendQuery(`${target.origin}${variant}`, 'authunt_cb', nonce);
      const first = await request(url, { timeoutMs: 6000 });
      const second = await request(url, { timeoutMs: 6000 });
      if (!first || !second) continue;
      if (cacheState(second) === 'hit' && similarity(first, baseline) >= 0.82) {
        confirmed++;
        log(`[HIGH] Cache-key confusion confirmed: ${variant} was cached while returning the dynamic page.`);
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

  log(`[DONE] Cache analysis complete: ${confirmed} reported issue(s)/candidate(s).`);
  if (confirmed === 0) log(`[INFO] No cache poisoning or deception was confirmed. Reflection alone is deliberately not counted.`);
}
