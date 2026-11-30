import { serve } from "https://deno.land/std@0.168.0/http/server.ts";

const corsHeaders = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
};

// Technology-specific wordlists for adaptive generation
const techWordlists: Record<string, { high: string[]; medium: string[]; low: string[] }> = {
  wordpress: {
    high: [
      '/wp-admin', '/wp-admin/', '/wp-login.php', '/wp-admin/admin.php',
      '/wp-admin/admin-ajax.php', '/wp-content/', '/wp-includes/', 
      '/wp-config.php', '/wp-config.php.bak', '/wp-config.php.old',
      '/xmlrpc.php', '/wp-json/', '/wp-json/wp/v2/users',
    ],
    medium: [
      '/wp-admin/install.php', '/wp-admin/setup-config.php', '/wp-admin/upgrade.php',
      '/wp-admin/maint/', '/wp-admin/network/', '/wp-admin/plugins.php',
      '/readme.html', '/license.txt', '/wp-admin/options-general.php',
      '/wp-admin/users.php', '/wp-admin/themes.php',
    ],
    low: [
      '/wp-content/debug.log', '/wp-content/uploads/', '/wp-content/backup/',
      '/wp-content/cache/', '/wp-content/backups/', '/wp-snapshots/',
      '/.wp-config.php.swp', '/wp-config.php~', '/wp-config.bak',
    ],
  },
  magento: {
    high: [
      '/admin', '/admin/', '/index.php/admin', '/admin/index.php',
      '/backend', '/backend/', '/magento_admin', '/store_admin',
      '/adminhtml/', '/admin_xxxxx', '/panel',
    ],
    medium: [
      '/index.php/admin/dashboard', '/admin/cms', '/admin/catalog',
      '/downloader/', '/var/log/', '/var/report/', '/app/etc/local.xml',
      '/app/etc/env.php', '/magento/admin', '/index.php/rss/',
    ],
    low: [
      '/app/etc/local.xml.bak', '/var/export/', '/media/import/',
      '/staging/', '/dev/', '/errors/', '/lib/',
    ],
  },
  laravel: {
    high: [
      '/admin', '/admin/', '/admin/login', '/login', '/dashboard',
      '/nova', '/nova/', '/nova/login', '/telescope', '/telescope/',
      '/horizon', '/horizon/', '/log-viewer', '/filament', '/filament/',
    ],
    medium: [
      '/api/admin', '/api/dashboard', '/_debugbar', '/storage/',
      '/logs/', '/vendor/', '/.env', '/.env.backup', '/.env.local',
      '/config/', '/bootstrap/cache/', '/artisan',
    ],
    low: [
      '/storage/logs/laravel.log', '/storage/framework/sessions/',
      '/.env.example', '/composer.json', '/composer.lock',
      '/phpunit.xml', '/webpack.mix.js',
    ],
  },
  drupal: {
    high: [
      '/admin', '/admin/', '/user/login', '/user', '/user/',
      '/admin/content', '/admin/structure', '/admin/config',
    ],
    medium: [
      '/admin/modules', '/admin/people', '/admin/reports',
      '/sites/default/settings.php', '/sites/default/files/',
      '/update.php', '/install.php', '/CHANGELOG.txt',
    ],
    low: [
      '/sites/default/settings.php.bak', '/sites/all/modules/',
      '/misc/', '/profiles/', '/scripts/',
    ],
  },
  joomla: {
    high: [
      '/administrator', '/administrator/', '/administrator/index.php',
      '/admin', '/admin/', '/index.php/administrator',
    ],
    medium: [
      '/administrator/manifests/', '/libraries/', '/modules/',
      '/configuration.php', '/configuration.php.bak', '/htaccess.txt',
      '/web.config.txt', '/README.txt',
    ],
    low: [
      '/administrator/logs/', '/cache/', '/tmp/',
      '/logs/', '/images/', '/media/',
    ],
  },
  django: {
    high: [
      '/admin', '/admin/', '/admin/login', '/admin/login/',
      '/accounts/login/', '/api/admin/', '/dashboard/',
    ],
    medium: [
      '/static/admin/', '/media/', '/__debug__/',
      '/settings.py', '/urls.py', '/manage.py',
    ],
    low: [
      '/static/', '/staticfiles/', '/media/uploads/',
      '/.env', '/requirements.txt', '/Pipfile',
    ],
  },
  express: {
    high: [
      '/admin', '/admin/', '/dashboard', '/api/admin',
      '/auth/login', '/login', '/api/auth/',
    ],
    medium: [
      '/api/', '/api/v1/', '/api/users', '/api/config',
      '/swagger', '/swagger-ui/', '/api-docs/',
    ],
    low: [
      '/debug/', '/logs/', '/status/', '/health/',
      '/package.json', '/node_modules/', '/.env',
    ],
  },
  php: {
    high: [
      '/admin', '/admin/', '/admin.php', '/login.php', '/administrator/',
      '/phpmyadmin/', '/pma/', '/myadmin/', '/mysql/', '/dbadmin/',
    ],
    medium: [
      '/adminer.php', '/adminer/', '/phpinfo.php', '/info.php',
      '/test.php', '/config.php', '/config/', '/includes/',
      '/inc/', '/class/', '/classes/',
    ],
    low: [
      '/config.php.bak', '/config.old', '/backup/', '/bak/',
      '/old/', '/test/', '/dev/', '/debug/',
    ],
  },
  aspnet: {
    high: [
      '/admin', '/admin/', '/administrator', '/login.aspx',
      '/default.aspx', '/admin.aspx', '/admincp/',
    ],
    medium: [
      '/web.config', '/applicationhost.config', '/elmah.axd',
      '/trace.axd', '/App_Data/', '/bin/',
    ],
    low: [
      '/web.config.bak', '/web.config.old', '/backup/',
      '/logs/', '/temp/', '/scripts/',
    ],
  },
  nginx: {
    high: [
      '/nginx_status', '/status', '/server-status',
    ],
    medium: [
      '/.well-known/', '/healthz', '/ready',
    ],
    low: [
      '/stub_status',
    ],
  },
  apache: {
    high: [
      '/server-status', '/server-info', '/.htaccess',
    ],
    medium: [
      '/.htpasswd', '/cgi-bin/', '/icons/',
    ],
    low: [
      '/manual/', '/doc/',
    ],
  },
};

// Comprehensive static wordlist - Tier 1 (High confidence)
const staticTier1 = [
  '/admin', '/admin/', '/administrator', '/administrator/', '/admin/login',
  '/admin/login.php', '/admin/login.html', '/admin/index.php', '/admin/index.html',
  '/login', '/login.php', '/login.html', '/dashboard', '/dashboard/',
  '/wp-admin', '/wp-admin/', '/wp-login.php', '/admin.php', '/admin.html',
  '/adminpanel', '/adminpanel/', '/panel', '/panel/', '/cpanel', '/cpanel/',
  '/controlpanel', '/controlpanel/', '/phpmyadmin', '/phpmyadmin/',
  '/myadmin', '/myadmin/', '/manager', '/manager/', '/user/login',
  '/auth/login', '/signin', '/sign-in', '/siteadmin', '/webadmin',
  '/cms/admin', '/cms/login', '/portal/admin', '/secure/admin',
];

// Static Tier 2 (Medium confidence)
const staticTier2 = [
  '/backend', '/backend/', '/admin-panel', '/admin_panel', '/adminarea',
  '/admin_area', '/admin-area', '/site-admin', '/site_admin', '/web-admin',
  '/moderator', '/moderator/', '/modcp', '/admincp', '/admin_cp', '/admin-cp',
  '/cms', '/cms/', '/cms/login', '/portal', '/portal/', '/staff', '/staff/',
  '/console', '/console/', '/manage', '/manage/', '/secure', '/secure/',
  '/directadmin', '/directadmin/', '/control', '/control/', '/adm', '/adm/',
  '/administer', '/administer/', '/sysadmin', '/sysadmin/', '/system-admin',
  '/administration', '/administration/', '/bb-admin', '/bb-admin/',
  '/member-admin', '/member_admin', '/fileadmin', '/fileadmin/',
  '/typo3', '/nova', '/telescope', '/horizon', '/log-viewer',
  '/api/admin', '/api/dashboard', '/api/auth', '/api/login',
];

// Static Tier 3 (Lower confidence)
const staticTier3 = [
  '/internal', '/internal/', '/private', '/private/', '/auth', '/auth/',
  '/root', '/root/', '/maintenance', '/maintenance/', '/config', '/config/',
  '/configuration', '/setup', '/setup/', '/install', '/install/',
  '/tools', '/tools/', '/system', '/system/', '/master', '/master/',
  '/super-admin', '/super_admin', '/superadmin', '/power-user', '/power_user',
  '/account', '/account/', '/accounts', '/user-admin', '/user_admin',
  '/useradmin', '/users', '/users/', '/members', '/members/',
  '/support', '/support/', '/helpdesk', '/database', '/database/',
  '/db', '/db/', '/sql', '/files', '/uploads', '/upload',
  '/ccms/', '/ccms/login.php', '/webmaster/', '/websvn/',
];

// Sensitive files for backup/config discovery - Tier 3
const sensitiveFilePaths = [
  '/.env', '/.env.local', '/.env.production', '/.env.backup',
  '/.git/config', '/.git/HEAD', '/.gitignore',
  '/config.php', '/config.php.bak', '/config.php.old', '/config.php~',
  '/settings.php', '/settings.php.bak', '/wp-config.php', '/wp-config.php.bak',
  '/configuration.php', '/configuration.php.bak',
  '/web.config', '/web.config.bak', '/applicationhost.config',
  '/database.yml', '/database.yml.bak', '/secrets.yml',
  '/composer.json', '/composer.lock', '/package.json', '/package-lock.json',
  '/.htaccess', '/.htpasswd', '/htpasswd.bak',
  '/backup.sql', '/backup.zip', '/backup.tar.gz', '/backup.sql.gz',
  '/dump.sql', '/database.sql', '/db.sql', '/mysql.sql',
  '/debug.log', '/error.log', '/access.log', '/app.log',
  '/.DS_Store', '/Thumbs.db', '/desktop.ini',
  '/.vscode/settings.json', '/.idea/workspace.xml',
  '/phpinfo.php', '/info.php', '/test.php', '/debug.php',
  '/readme.md', '/README.md', '/CHANGELOG.md', '/INSTALL.md',
  '/robots.txt', '/sitemap.xml', '/crossdomain.xml',
];

// Domain-based path generator
function generateDomainSpecificPaths(domain: string): { high: string[]; medium: string[]; low: string[] } {
  const parts = domain.split('.');
  const name = parts[0].replace(/[^a-z0-9]/gi, '');
  
  const high: string[] = [];
  const medium: string[] = [];
  const low: string[] = [];
  
  // Generate based on domain name
  if (name && name.length > 2) {
    high.push(`/${name}-admin`, `/${name}_admin`, `/${name}/admin`);
    medium.push(`/${name}-panel`, `/${name}_panel`, `/${name}-login`);
    low.push(
      `/${name}-backend`, `/${name}_dashboard`, `/${name}-control`,
      `/${name}admin`, `/${name}panel`, `/${name}cp`,
      `/${name}_old`, `/${name}_bak`, `/${name}_backup`,
    );
    
    // Year-based variations (common pattern)
    const currentYear = new Date().getFullYear();
    for (let year = currentYear; year >= currentYear - 3; year--) {
      low.push(`/${name}${year}`, `/${name}_${year}`, `/admin_${year}`);
    }
  }
  
  return { high, medium, low };
}

// Calculate entropy score for deduplication
function calculateSimilarity(path1: string, path2: string): number {
  const p1 = path1.toLowerCase().replace(/[^a-z0-9]/g, '');
  const p2 = path2.toLowerCase().replace(/[^a-z0-9]/g, '');
  
  if (p1 === p2) return 1;
  
  const longer = p1.length > p2.length ? p1 : p2;
  const shorter = p1.length > p2.length ? p2 : p1;
  
  if (longer.includes(shorter)) return 0.8;
  
  let matches = 0;
  for (let i = 0; i < shorter.length; i++) {
    if (longer.includes(shorter[i])) matches++;
  }
  
  return matches / longer.length;
}

// Remove highly similar paths (entropy filtering)
function deduplicateWithEntropy(paths: string[], threshold: number = 0.9): string[] {
  const result: string[] = [];
  
  for (const path of paths) {
    let isDuplicate = false;
    for (const existing of result) {
      if (calculateSimilarity(path, existing) >= threshold) {
        isDuplicate = true;
        break;
      }
    }
    if (!isDuplicate) {
      result.push(path);
    }
  }
  
  return result;
}

serve(async (req) => {
  if (req.method === 'OPTIONS') {
    return new Response(null, { headers: corsHeaders });
  }

  try {
    const { domain, techFingerprint } = await req.json();

    if (!domain) {
      return new Response(
        JSON.stringify({ error: 'Domain is required' }),
        { status: 400, headers: { ...corsHeaders, 'Content-Type': 'application/json' } }
      );
    }

    const LOVABLE_API_KEY = Deno.env.get('LOVABLE_API_KEY');
    if (!LOVABLE_API_KEY) {
      throw new Error('LOVABLE_API_KEY is not configured');
    }

    console.log(`[AuthHunt] Generating unlimited adaptive wordlist for: ${domain}`);

    // PHASE 1: Static baseline paths (always included)
    let tier1Paths = [...staticTier1];
    let tier2Paths = [...staticTier2];
    let tier3Paths = [...staticTier3];
    let tier4Paths = [...sensitiveFilePaths];

    // PHASE 2: Technology-driven expansion (MANDATORY)
    const detectedTechs: string[] = [];
    
    if (techFingerprint) {
      const techKeys = Object.keys(techWordlists);
      const techSignals = [
        techFingerprint.cms?.toLowerCase(),
        techFingerprint.backend?.toLowerCase(),
        techFingerprint.framework?.toLowerCase(),
        ...(techFingerprint.technologies || []).map((t: string) => t.toLowerCase()),
      ].filter(Boolean);
      
      for (const tech of techKeys) {
        if (techSignals.some((s: string) => s && s.includes(tech))) {
          detectedTechs.push(tech);
          const techPaths = techWordlists[tech];
          tier1Paths.push(...techPaths.high);
          tier2Paths.push(...techPaths.medium);
          tier3Paths.push(...techPaths.low);
        }
      }
      
      console.log(`[AuthHunt] Tech-based expansion: ${detectedTechs.join(', ') || 'none detected'}`);
    }

    // PHASE 3: Domain-specific generation
    const domainPaths = generateDomainSpecificPaths(domain);
    tier1Paths.push(...domainPaths.high);
    tier2Paths.push(...domainPaths.medium);
    tier4Paths.push(...domainPaths.low);

    // PHASE 4: AI-powered contextual synthesis (UNLIMITED)
    const techContext = detectedTechs.length > 0 
      ? `Detected technologies: ${detectedTechs.join(', ')}. Generate technology-specific paths.`
      : 'No specific technology detected. Generate broad reconnaissance paths.';

    const prompt = `You are an elite penetration testing expert. Generate an EXTENSIVE, COMPREHENSIVE list of potential admin panel and authentication paths for "${domain}".

CONTEXT:
${techContext}

CRITICAL REQUIREMENTS:
1. Generate AS MANY PATHS AS POSSIBLE - there is NO LIMIT
2. Be EXHAUSTIVE - include every possible variation
3. Consider the domain name "${domain}" for custom path generation
4. Include year-based variations (2021, 2022, 2023, 2024, 2025)
5. Include environment indicators (dev, staging, test, old, backup, new, beta)
6. Include language variations (en, es, fr, de if applicable)
7. Include numbered variations (admin2, admin3, panel1, panel2)

CATEGORIES TO COVER:
- Standard admin panels (admin, administrator, backend, control)
- CMS-specific paths (if technology detected)
- API endpoints (/api/admin, /api/auth, /api/v1/admin)
- Authentication routes (login, signin, auth, oauth)
- Dashboard variations (dashboard, console, portal, hub)
- Management interfaces (manage, manager, management, control)
- Development paths (dev, staging, test, debug)
- Backup paths (backup, bak, old, archive)
- Hidden paths (_, __, .admin, .hidden)
- Numbered/dated variations

Generate 3 categories of paths:
1. HIGH: Most likely to exist (common patterns, CMS-specific)
2. MEDIUM: Probable variations (custom naming, API routes)  
3. LOW: Experimental/custom (domain-based guesses, rare patterns)

IMPORTANT: Generate at minimum 50 paths per category. More is better.

Respond ONLY with valid JSON:
{
  "highProbability": ["path1", "path2", ...],
  "mediumProbability": ["path1", "path2", ...],
  "lowProbability": ["path1", "path2", ...],
  "reasoning": "Brief explanation of generation strategy"
}`;

    const response = await fetch('https://ai.gateway.lovable.dev/v1/chat/completions', {
      method: 'POST',
      headers: {
        'Authorization': `Bearer ${LOVABLE_API_KEY}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        model: 'google/gemini-3-flash-preview',
        messages: [
          { 
            role: 'system', 
            content: 'You are a cybersecurity expert specializing in web reconnaissance. Generate comprehensive, exhaustive path lists. Always respond with valid JSON only, no markdown formatting. Generate as many paths as possible - there is no limit.' 
          },
          { role: 'user', content: prompt }
        ],
        temperature: 0.8,
        max_tokens: 8000, // Allow large responses
      }),
    });

    if (!response.ok) {
      const errorText = await response.text();
      console.error('[AuthHunt] AI API error:', response.status, errorText);
      throw new Error(`AI API error: ${response.status}`);
    }

    const aiData = await response.json();
    let content = aiData.choices?.[0]?.message?.content || '';
    
    // Clean up the response
    content = content.replace(/```json\n?/g, '').replace(/```\n?/g, '').trim();
    
    console.log('[AuthHunt] AI response received, parsing...');

    let aiWordlist;
    try {
      aiWordlist = JSON.parse(content);
    } catch (parseError) {
      console.error('[AuthHunt] Failed to parse AI response:', parseError);
      aiWordlist = {
        highProbability: [],
        mediumProbability: [],
        lowProbability: [],
        reasoning: 'Using static wordlist due to AI parsing error'
      };
    }

    // Merge AI paths with static paths
    const cleanPath = (p: string) => {
      const cleaned = p.startsWith('/') ? p : `/${p}`;
      return cleaned.replace(/\/+$/, '').replace(/\/+/g, '/');
    };

    tier1Paths.push(...(aiWordlist.highProbability || []).map(cleanPath));
    tier2Paths.push(...(aiWordlist.mediumProbability || []).map(cleanPath));
    tier3Paths.push(...(aiWordlist.lowProbability || []).map(cleanPath));

    // PHASE 5: Entropy-based deduplication (not count-based)
    tier1Paths = deduplicateWithEntropy([...new Set(tier1Paths)], 0.85);
    tier2Paths = deduplicateWithEntropy([...new Set(tier2Paths)], 0.85);
    tier3Paths = deduplicateWithEntropy([...new Set(tier3Paths)], 0.85);
    tier4Paths = deduplicateWithEntropy([...new Set(tier4Paths)], 0.90);

    // Remove tier 2/3/4 duplicates from tier 1
    const tier1Set = new Set(tier1Paths.map(p => p.toLowerCase()));
    tier2Paths = tier2Paths.filter(p => !tier1Set.has(p.toLowerCase()));
    
    const tier2Set = new Set(tier2Paths.map(p => p.toLowerCase()));
    tier3Paths = tier3Paths.filter(p => !tier1Set.has(p.toLowerCase()) && !tier2Set.has(p.toLowerCase()));
    
    const tier3Set = new Set(tier3Paths.map(p => p.toLowerCase()));
    tier4Paths = tier4Paths.filter(p => 
      !tier1Set.has(p.toLowerCase()) && 
      !tier2Set.has(p.toLowerCase()) && 
      !tier3Set.has(p.toLowerCase())
    );

    const totalPaths = tier1Paths.length + tier2Paths.length + tier3Paths.length + tier4Paths.length;

    console.log(`[AuthHunt] Wordlist generated: Tier1=${tier1Paths.length}, Tier2=${tier2Paths.length}, Tier3=${tier3Paths.length}, Tier4=${tier4Paths.length}, Total=${totalPaths}`);

    const result = {
      highProbability: tier1Paths,
      mediumProbability: tier2Paths,
      lowProbability: tier3Paths,
      experimentalProbability: tier4Paths,
      totalPaths,
      tiers: {
        tier1: tier1Paths.length,
        tier2: tier2Paths.length,
        tier3: tier3Paths.length,
        tier4: tier4Paths.length,
      },
      detectedTechnologies: detectedTechs,
      reasoning: aiWordlist.reasoning || `Adaptive wordlist: ${detectedTechs.length} technologies detected, domain-specific paths generated, entropy-filtered for uniqueness.`,
      generationMethod: 'adaptive-unlimited',
      stopCondition: 'entropy-exhaustion',
    };

    return new Response(
      JSON.stringify(result),
      { headers: { ...corsHeaders, 'Content-Type': 'application/json' } }
    );

  } catch (error) {
    console.error('[AuthHunt] Error generating wordlist:', error);
    return new Response(
      JSON.stringify({ error: error instanceof Error ? error.message : 'Failed to generate wordlist' }),
      { status: 500, headers: { ...corsHeaders, 'Content-Type': 'application/json' } }
    );
  }
});
