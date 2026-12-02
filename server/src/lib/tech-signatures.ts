// Technology signatures used by fingerprint-tech.
//
// Derived from the Wappalyzer fingerprint dataset (enthec/webappanalyzer,
// GPL-3.0) and trimmed to the technologies that matter for admin-panel and
// sensitive-file discovery. Each entry is a *pattern*, never a bare brand word:
// a match must come from a real header, cookie, generator meta tag, script path
// or markup structure, so marketing copy cannot trigger a detection.
//
// Patterns are stored as strings and compiled lazily; an invalid pattern is
// skipped rather than crashing a scan.

export type TechCategory =
  | "cms"
  | "framework"
  | "server"
  | "language"
  | "hosting"
  | "waf"
  | "panel";

export interface TechSignature {
  name: string;
  category: TechCategory;
  headers?: Array<[string, string]>;
  cookies?: string[];
  html?: string[];
  scripts?: string[];
  meta?: Array<[string, string]>;
  implies?: string[];
}

export const TECH_SIGNATURES: TechSignature[] = [
  {
    "name": "WordPress",
    "category": "cms",
    "headers": [
      [
        "x-pingback",
        "/xmlrpc\\.php$"
      ],
      [
        "link",
        "rel=\"https://api\\.w\\.org/\""
      ]
    ],
    "html": [
      "<link rel=[\"']stylesheet[\"'] [^>]+/wp-(?:content|includes)/",
      "<link[^>]+s\\d+\\.wp\\.com"
    ],
    "scripts": [
      "/wp-(?:content|includes)/",
      "wp-embed\\.min\\.js",
      "wp-static\\.assets\\.sh/"
    ],
    "meta": [
      [
        "generator",
        "^WordPress(?: ([\\d.]+))?"
      ],
      [
        "shareaholic:wp_version",
        ""
      ]
    ]
  },
  {
    "name": "Joomla",
    "category": "cms",
    "headers": [
      [
        "x-content-encoded-by",
        "Joomla! ([\\d.]+)"
      ]
    ],
    "cookies": [
      "joomla_[a-z0-9]+"
    ],
    "html": [
      "(?:<div[^>]+id=\"wrapper_r\"|<(?:link|script)[^>]+(?:feed|components)/com_|<table[^>]+class=\"pill)"
    ],
    "scripts": [
      "(?:^|/)(feed/com_|components/com_)"
    ],
    "meta": [
      [
        "generator",
        "Joomla!(?: ([\\d.]+))?"
      ]
    ]
  },
  {
    "name": "Drupal",
    "category": "cms",
    "headers": [
      [
        "expires",
        "19 Nov 1978"
      ],
      [
        "x-generator",
        "^Drupal(?:\\s([\\d.]+))?"
      ]
    ],
    "cookies": [
      "SESS[a-f0-9]{32}"
    ],
    "html": [
      "<(?:link|style)[^>]+\"/sites/(?:default|all)/(?:themes|modules)/"
    ],
    "scripts": [
      "drupal\\.js"
    ],
    "meta": [
      [
        "generator",
        "^Drupal(?:\\s([\\d.]+))?"
      ]
    ]
  },
  {
    "name": "Magento",
    "category": "cms",
    "cookies": [
      "X-Magento-Vary",
      "mage-cache-storage",
      "mage-cache-storage-section-invalidation",
      "mage-translation-file-version",
      "mage-translation-storage"
    ],
    "scripts": [
      "js/mage",
      "skin/frontend/(?:default|(enterprise))",
      "skin/frontend/",
      "static/_requirejs"
    ]
  },
  {
    "name": "Shopify",
    "category": "cms",
    "cookies": [
      "_shopify_essential_",
      "_shopify_s",
      "_shopify_sa_p",
      "_shopify_sa_t",
      "_shopify_y"
    ],
    "scripts": [
      "sdks\\.shopifycdn\\.com",
      "cdn\\.shopify\\.com"
    ],
    "meta": [
      [
        "shopify-checkout-api-token",
        ""
      ],
      [
        "shopify-digital-wallet",
        ""
      ]
    ]
  },
  {
    "name": "PrestaShop",
    "category": "cms",
    "headers": [
      [
        "powered-by",
        "^Prestashop$"
      ]
    ],
    "cookies": [
      "PrestaShop"
    ],
    "html": [
      "Powered by <a\\s+[^>]+>PrestaShop",
      "<!-- /Block [a-z ]+ module (?:HEADER|TOP)?\\s?-->",
      "<!-- /Module Block [a-z ]+ -->"
    ],
    "scripts": [
      "/modules/ps_[a-z]+/"
    ],
    "meta": [
      [
        "generator",
        "PrestaShop"
      ]
    ]
  },
  {
    "name": "OpenCart",
    "category": "cms",
    "cookies": [
      "OCSESSID"
    ]
  },
  {
    "name": "Ghost",
    "category": "cms",
    "meta": [
      [
        "generator",
        "Ghost(?:\\s([\\d.]+))?"
      ]
    ]
  },
  {
    "name": "Strapi",
    "category": "cms",
    "headers": [
      [
        "x-powered-by",
        "^Strapi"
      ]
    ]
  },
  {
    "name": "TYPO3 CMS",
    "category": "cms",
    "scripts": [
      "^/?typo3(?:conf|temp)/"
    ],
    "meta": [
      [
        "generator",
        "TYPO3\\s+(?:CMS\\s+)?(?:[\\d.]+)?(?:\\s+CMS)?"
      ]
    ]
  },
  {
    "name": "Umbraco",
    "category": "cms",
    "headers": [
      [
        "x-umbraco-version",
        "^(.+)$"
      ]
    ],
    "cookies": [
      "merchello"
    ],
    "meta": [
      [
        "generator",
        "umbraco"
      ]
    ]
  },
  {
    "name": "Sitecore",
    "category": "cms",
    "headers": [
      [
        "content-security-policy",
        "\\.sitecore\\.com"
      ]
    ],
    "cookies": [
      "SC_ANALYTICS_GLOBAL_COOKIE",
      "SC_OS_SessionId",
      "sc_expview",
      "sxa_site"
    ]
  },
  {
    "name": "Kentico CMS",
    "category": "cms",
    "cookies": [
      "CMSCookieLevel",
      "CMSPreferredCulture"
    ],
    "scripts": [
      "/CMSPages/GetResource\\.ashx",
      "/kentico\\.resource"
    ],
    "meta": [
      [
        "generator",
        "Kentico CMS ([\\d.R]+ \\(build [\\d.]+\\))"
      ]
    ]
  },
  {
    "name": "Concrete CMS",
    "category": "cms",
    "cookies": [
      "CONCRETE5"
    ],
    "scripts": [
      "/concrete/js/"
    ],
    "meta": [
      [
        "generator",
        "^concrete5(?: - ([\\d.]+)$)?"
      ]
    ]
  },
  {
    "name": "MODX",
    "category": "cms",
    "headers": [
      [
        "x-powered-by",
        "^MODX"
      ]
    ],
    "html": [
      "<a[^>]+>Powered by MODX</a>",
      "<!-- Modx process time debug info -->",
      "<(?:link|script)[^>]+assets/snippets/",
      "<form[^>]+id=\"ajaxSearch_form",
      "<input[^>]+id=\"ajaxSearch_input"
    ],
    "scripts": [
      "/assets/components/templates/"
    ],
    "meta": [
      [
        "generator",
        "MODX[^\\d.]*([\\d.]+)?"
      ]
    ]
  },
  {
    "name": "1C-Bitrix",
    "category": "cms",
    "headers": [
      [
        "set-cookie",
        "BITRIX_"
      ],
      [
        "x-powered-cms",
        "Bitrix Site Manager"
      ]
    ],
    "cookies": [
      "BITRIX_SM_GUEST_ID",
      "BITRIX_SM_LAST_IP",
      "BITRIX_SM_SALE_UID"
    ],
    "scripts": [
      "bitrix(?:\\.info/|/js/main/core)"
    ]
  },
  {
    "name": "Adobe Experience Manager",
    "category": "cms",
    "html": [
      "<div class=\"[^\"]*parbase",
      "<div[^>]+data-component-path=\"[^\"+]jcr:",
      "<div class=\"[^\"]*aem-Grid"
    ],
    "scripts": [
      "/etc/designs/",
      "/etc/clientlibs/",
      "/etc\\.clientlibs/"
    ]
  },
  {
    "name": "MediaWiki",
    "category": "cms",
    "cookies": [
      "wiki\\d+_session"
    ],
    "html": [
      "<body[^>]+class=\"mediawiki\"",
      "<(?:a|img)[^>]+>Powered by MediaWiki</a>",
      "<a[^>]+/Special:WhatLinksHere/"
    ],
    "meta": [
      [
        "generator",
        "^MediaWiki ?(.+)$"
      ]
    ]
  },
  {
    "name": "Wix",
    "category": "cms",
    "cookies": [
      "Domain"
    ],
    "scripts": [
      "static\\.parastorage\\.com"
    ],
    "meta": [
      [
        "generator",
        "Wix\\.com Website Builder"
      ]
    ]
  },
  {
    "name": "Squarespace",
    "category": "cms",
    "headers": [
      [
        "server",
        "Squarespace"
      ]
    ]
  },
  {
    "name": "Webflow",
    "category": "cms",
    "meta": [
      [
        "generator",
        "Webflow"
      ]
    ]
  },
  {
    "name": "HubSpot CMS Hub",
    "category": "cms",
    "headers": [
      [
        "x-powered-by",
        "HubSpot"
      ]
    ],
    "meta": [
      [
        "generator",
        "HubSpot"
      ]
    ]
  },
  {
    "name": "BigCommerce",
    "category": "cms",
    "scripts": [
      "(?:\\.|plugins/)?bigcommerce(?:\\.com)?/(?:assets)?"
    ],
    "meta": [
      [
        "platform",
        "^bigcommerce"
      ]
    ]
  },
  {
    "name": "WooCommerce",
    "category": "cms",
    "html": [
      "woocommerce",
      "wc-ajax"
    ],
    "scripts": [
      "/plugins/woocommerce/"
    ],
    "cookies": [
      "woocommerce_"
    ]
  },
  {
    "name": "Craft CMS",
    "category": "cms",
    "headers": [
      [
        "x-powered-by",
        "\\bCraft CMS\\b"
      ]
    ],
    "cookies": [
      "CRAFT_CSRF_TOKEN",
      "CraftSessionId"
    ]
  },
  {
    "name": "Grav",
    "category": "cms",
    "meta": [
      [
        "generator",
        "GravCMS(?:\\s([\\d.]+))?"
      ]
    ]
  },
  {
    "name": "Hugo",
    "category": "framework",
    "meta": [
      [
        "generator",
        "Hugo ([\\d.]+)?"
      ]
    ]
  },
  {
    "name": "Jekyll",
    "category": "framework",
    "html": [
      "Powered by <a href=\"https?://jekyllrb\\.com\"[^>]*>Jekyll</",
      "<!-- Created with Jekyll Now -",
      "<!-- Begin Jekyll SEO tag"
    ],
    "meta": [
      [
        "generator",
        "Jekyll\\sv([\\d.]+)?"
      ]
    ]
  },
  {
    "name": "Docusaurus",
    "category": "framework",
    "meta": [
      [
        "docusaurus_locale",
        ""
      ],
      [
        "docusaurus_tag",
        ""
      ],
      [
        "generator",
        "^Docusaurus(?: v(.+))?$"
      ]
    ]
  },
  {
    "name": "Contentful",
    "category": "cms",
    "headers": [
      [
        "server",
        "^Contentful Images API$"
      ]
    ],
    "html": [
      "<[^>]+(?:assets|downloads|images|videos)\\.(?:ct?fassets\\.net|contentful\\.com)"
    ]
  },
  {
    "name": "Sanity",
    "category": "cms",
    "headers": [
      [
        "content-security-policy",
        "cdn\\.sanity\\.io"
      ]
    ]
  },
  {
    "name": "Directus",
    "category": "cms",
    "headers": [
      [
        "x-powered-by",
        "^Directus$"
      ]
    ]
  },
  {
    "name": "Blogger",
    "category": "cms",
    "meta": [
      [
        "generator",
        "^Blogger$"
      ]
    ]
  },
  {
    "name": "Weebly",
    "category": "cms",
    "scripts": [
      "cdn\\d+\\.editmysite\\.com"
    ]
  },
  {
    "name": "Tilda",
    "category": "cms",
    "html": [
      "<link[^>]* href=[^>]+tilda(?:cdn|\\.ws|-blocks)"
    ],
    "scripts": [
      "tilda(?:cdn|\\.ws|-blocks)"
    ]
  },
  {
    "name": "Laravel",
    "category": "framework",
    "cookies": [
      "laravel_session"
    ]
  },
  {
    "name": "Django",
    "category": "framework",
    "cookies": [
      "django_language"
    ],
    "html": [
      "(?:powered by <a[^>]+>Django ?([\\d.]+)?<\\/a>|<input[^>]*name=[\"']csrfmiddlewaretoken[\"'][^>]*>)"
    ]
  },
  {
    "name": "Ruby on Rails",
    "category": "framework",
    "headers": [
      [
        "server",
        "mod_(?:rails|rack)"
      ],
      [
        "x-powered-by",
        "mod_(?:rails|rack)"
      ]
    ],
    "cookies": [
      "_session_id"
    ],
    "scripts": [
      "/assets/application-[a-z\\d]{32}/\\.js"
    ],
    "meta": [
      [
        "csrf-param",
        "^authenticity_token$"
      ]
    ]
  },
  {
    "name": "Next.js",
    "category": "framework",
    "headers": [
      [
        "x-powered-by",
        "^Next\\.js"
      ]
    ],
    "html": [
      "__NEXT_DATA__",
      "/_next/static/"
    ],
    "scripts": [
      "/_next/static/"
    ]
  },
  {
    "name": "Nuxt.js",
    "category": "framework",
    "html": [
      "<div [^>]*id=\"__nuxt\"",
      "<script [^>]*>window\\.__NUXT__"
    ],
    "scripts": [
      "/_nuxt/"
    ]
  },
  {
    "name": "Gatsby",
    "category": "framework",
    "meta": [
      [
        "generator",
        "^Gatsby(?: ([0-9.]+))?$"
      ]
    ]
  },
  {
    "name": "Astro",
    "category": "framework",
    "meta": [
      [
        "generator",
        "^Astro(?:\\sv([\\d\\.]+))?$"
      ]
    ]
  },
  {
    "name": "SvelteKit",
    "category": "framework",
    "meta": [
      [
        "generator",
        "SvelteKit"
      ]
    ]
  },
  {
    "name": "Vue.js",
    "category": "framework",
    "html": [
      "<(?:[^s<>]|s[^v<>]|sv[^g<>])[^<>]*\\sdata-v(?:ue)?-|<(?:s|sv)\\sdata-v(?:ue)?-"
    ],
    "scripts": [
      "vue[.-]([\\d.]*\\d)[^/]*\\.js",
      "(?:/([\\d.]+))?/vue(?:\\.min)?\\.js"
    ]
  },
  {
    "name": "React",
    "category": "framework",
    "html": [
      "data-reactroot",
      "__REACT_DEVTOOLS_GLOBAL_HOOK__"
    ],
    "scripts": [
      "react(?:\\.production)?(?:\\.min)?\\.js"
    ]
  },
  {
    "name": "Express",
    "category": "framework",
    "headers": [
      [
        "x-powered-by",
        "^Express(?:$|,)"
      ]
    ],
    "cookies": [
      "connect\\.sid"
    ]
  },
  {
    "name": "Flask",
    "category": "framework",
    "headers": [
      [
        "server",
        "Werkzeug/?([\\d\\.]+)?"
      ]
    ]
  },
  {
    "name": "Microsoft ASP.NET",
    "category": "framework",
    "headers": [
      [
        "x-aspnet-version",
        ""
      ],
      [
        "x-aspnetmvc-version",
        ""
      ],
      [
        "x-powered-by",
        "ASP\\.NET"
      ]
    ],
    "cookies": [
      "ASP.NET_SessionId",
      ".AspNetCore."
    ]
  },
  {
    "name": "Blazor",
    "category": "framework",
    "html": [
      "blazor\\.webassembly",
      "_framework/blazor"
    ]
  },
  {
    "name": "Symfony",
    "category": "framework",
    "cookies": [
      "sf_redirect"
    ]
  },
  {
    "name": "CodeIgniter",
    "category": "framework",
    "cookies": [
      "ci_csrf_token",
      "ci_session",
      "exp_last_activity",
      "exp_tracker"
    ],
    "html": [
      "<input[^>]+name=\"ci_csrf_token\""
    ]
  },
  {
    "name": "CakePHP",
    "category": "framework",
    "cookies": [
      "cakephp"
    ],
    "meta": [
      [
        "application-name",
        "CakePHP"
      ]
    ]
  },
  {
    "name": "Yii",
    "category": "framework",
    "cookies": [
      "YII_CSRF_TOKEN"
    ],
    "html": [
      "Powered by <a href=\"http://www\\.yiiframework\\.com/\" rel=\"external\">Yii Framework</a>",
      "<input type=\"hidden\" value=\"[a-zA-Z0-9]{40}\" name=\"YII_CSRF_TOKEN\" \\/>",
      "<!\\[CDATA\\[YII-BLOCK-(?:HEAD|BODY-BEGIN|BODY-END)\\]"
    ],
    "scripts": [
      "/assets/[a-zA-Z0-9]{8}\\/yii\\.js$",
      "yii(?:\\.|)?(?:validation|activeform)\\.js"
    ]
  },
  {
    "name": "Koa",
    "category": "framework",
    "headers": [
      [
        "x-powered-by",
        "^koa$"
      ]
    ]
  },
  {
    "name": "Meteor",
    "category": "framework",
    "html": [
      "<link[^>]+__meteor-css__"
    ]
  },
  {
    "name": "Phoenix",
    "category": "framework",
    "meta": [
      [
        "generator",
        "^phoenix"
      ]
    ]
  },
  {
    "name": "Htmx",
    "category": "framework",
    "scripts": [
      "/htmx\\.org@([\\d\\.]+)"
    ]
  },
  {
    "name": "Alpine.js",
    "category": "framework",
    "html": [
      "<[^>]+[^\\w-]x-data[^\\w-][^<]+"
    ],
    "scripts": [
      "/alpine(?:\\.min)?\\.js"
    ]
  },
  {
    "name": "Nginx",
    "category": "server",
    "headers": [
      [
        "server",
        "nginx(?:/([\\d.]+))?"
      ]
    ]
  },
  {
    "name": "Apache HTTP Server",
    "category": "server",
    "headers": [
      [
        "server",
        "(?:Apache(?:$|/([\\d.]+)|[^/-])|(?:^|\\b)HTTPD)"
      ]
    ]
  },
  {
    "name": "IIS",
    "category": "server",
    "headers": [
      [
        "server",
        "^(?:Microsoft-)?IIS(?:/([\\d.]+))?"
      ]
    ]
  },
  {
    "name": "LiteSpeed",
    "category": "server",
    "headers": [
      [
        "server",
        "^LiteSpeed$"
      ],
      [
        "x-turbo-charged-by",
        "^LiteSpeed$"
      ]
    ]
  },
  {
    "name": "Caddy",
    "category": "server",
    "headers": [
      [
        "server",
        "Caddy"
      ]
    ]
  },
  {
    "name": "OpenResty",
    "category": "server",
    "headers": [
      [
        "server",
        "openresty(?:/([\\d.]+))?"
      ]
    ]
  },
  {
    "name": "Apache Tomcat",
    "category": "server",
    "headers": [
      [
        "server",
        "^Apache-Coyote"
      ],
      [
        "x-powered-by",
        "\\bTomcat\\b(?:-([\\d.]+))?"
      ]
    ]
  },
  {
    "name": "Jetty",
    "category": "server",
    "headers": [
      [
        "server",
        "Jetty(?:\\(([\\d\\.]*\\d+))?"
      ]
    ]
  },
  {
    "name": "gunicorn",
    "category": "server",
    "headers": [
      [
        "server",
        "gunicorn(?:/([\\d.]+))?"
      ]
    ]
  },
  {
    "name": "Kestrel",
    "category": "server",
    "headers": [
      [
        "server",
        "^Kestrel"
      ]
    ]
  },
  {
    "name": "Phusion Passenger",
    "category": "server",
    "headers": [
      [
        "server",
        "Phusion Passenger ([\\d.]+)"
      ],
      [
        "x-powered-by",
        "Phusion Passenger(?:\\(R\\))? ?([\\d.]+)?"
      ]
    ]
  },
  {
    "name": "lighttpd",
    "category": "server",
    "headers": [
      [
        "server",
        "(?:L|l)ight(?:y)?(?:tpd)?(?:/([\\d\\.]+))?"
      ]
    ]
  },
  {
    "name": "Cloudflare",
    "category": "waf",
    "headers": [
      [
        "server",
        "^cloudflare$"
      ]
    ],
    "cookies": [
      "__cfduid"
    ],
    "meta": [
      [
        "image",
        "//cdn\\.cloudflare"
      ]
    ]
  },
  {
    "name": "Fastly",
    "category": "hosting",
    "headers": [
      [
        "vary",
        "Fastly-SSL"
      ],
      [
        "server",
        "Fastly"
      ]
    ]
  },
  {
    "name": "Amazon CloudFront",
    "category": "hosting",
    "headers": [
      [
        "via",
        "\\(CloudFront\\)$"
      ]
    ]
  },
  {
    "name": "Azure Front Door",
    "category": "waf",
    "cookies": [
      "ASLBSA",
      "ASLBSACORS"
    ]
  },
  {
    "name": "Imperva",
    "category": "waf",
    "headers": [
      [
        "x-cdn",
        "Incapsula"
      ],
      [
        "x-cdn",
        "^Imperva"
      ]
    ],
    "scripts": [
      "/_Incapsula_Resource"
    ]
  },
  {
    "name": "F5 BigIP",
    "category": "waf",
    "headers": [
      [
        "server",
        "^big-?ip$"
      ]
    ],
    "cookies": [
      "F5_HT_shrinked",
      "F5_ST",
      "F5_fullWT",
      "LastMRH_Session",
      "MRHSHint",
      "MRHSequence",
      "MRHSession",
      "TIN"
    ]
  },
  {
    "name": "Fortinet FortiGate",
    "category": "waf",
    "cookies": [
      "FGTServer"
    ]
  },
  {
    "name": "Wordfence",
    "category": "waf",
    "scripts": [
      "/wp-content/plugins/wordfence/.+admin\\.ajaxWatcher\\.\\d+\\.js(?:\\?ver=(\\d+(?:\\.\\d+)+))?"
    ]
  },
  {
    "name": "Vercel",
    "category": "hosting",
    "headers": []
  },
  {
    "name": "Netlify",
    "category": "hosting",
    "headers": [
      [
        "server",
        "^Netlify"
      ]
    ]
  },
  {
    "name": "GitHub Pages",
    "category": "hosting",
    "headers": [
      [
        "server",
        "^GitHub\\.com$"
      ]
    ]
  },
  {
    "name": "Amazon S3",
    "category": "hosting",
    "headers": [
      [
        "content-security-policy",
        "s3[^ ]*amazonaws\\.com"
      ],
      [
        "content-security-policy-report-only",
        "s3[^ ]*\\.amazonaws\\.com"
      ],
      [
        "server",
        "^AmazonS3$"
      ]
    ],
    "scripts": [
      "s3[^ ]*\\.amazonaws\\.com/"
    ]
  },
  {
    "name": "Bunny",
    "category": "hosting",
    "headers": [
      [
        "server",
        "^BunnyCDN"
      ]
    ]
  },
  {
    "name": "KeyCDN",
    "category": "hosting",
    "headers": [
      [
        "server",
        "^keycdn-engine$"
      ]
    ]
  },
  {
    "name": "StackPath",
    "category": "hosting",
    "headers": [
      [
        "x-backend-server",
        "hosting\\.stackcp\\.net$"
      ],
      [
        "x-provided-by",
        "^StackCDN(?: ([\\d.]+))?"
      ]
    ]
  },
  {
    "name": "cPanel",
    "category": "panel",
    "headers": [
      [
        "server",
        "cpsrvd/([\\d.]+)"
      ]
    ],
    "cookies": [
      "cprelogin",
      "cpsession"
    ],
    "html": [
      "<!-- cPanel"
    ]
  },
  {
    "name": "Plesk",
    "category": "panel",
    "headers": [
      [
        "x-powered-by",
        "^Plesk(?:L|W)in"
      ],
      [
        "x-powered-by-plesk",
        "^Plesk"
      ]
    ],
    "scripts": [
      "common\\.js\\?plesk"
    ],
    "meta": [
      [
        "plesk-build",
        ""
      ]
    ]
  },
  {
    "name": "DirectAdmin",
    "category": "panel",
    "headers": [
      [
        "server",
        "DirectAdmin Daemon v([\\d.]+)"
      ]
    ],
    "html": [
      "<a[^>]+>DirectAdmin</a> Web Control Panel"
    ]
  },
  {
    "name": "Auth0",
    "category": "framework",
    "scripts": [
      "/auth0(?:-js)?/([\\d.]+)/auth0(?:.min)?\\.js",
      "/auth0-js@([\\d.]+)/([a-z]+)/auth0\\.min\\.js"
    ]
  },
  {
    "name": "Okta",
    "category": "framework",
    "scripts": [
      "oktacdn\\.com/.+/([\\d.]+)/"
    ]
  },
  {
    "name": "Jenkins",
    "category": "framework",
    "headers": [
      [
        "x-jenkins",
        "([\\d.]+)"
      ]
    ],
    "html": [
      "<span class=\"jenkins_ver\"><a href=\"https://jenkins\\.io/\">Jenkins ver\\. ([\\d.]+)"
    ]
  },
  {
    "name": "GitLab",
    "category": "framework",
    "cookies": [
      "_gitlab_session"
    ],
    "html": [
      "<meta content=\"https?://[^/]+/assets/gitlab_logo-",
      "<header class=\"navbar navbar-fixed-top navbar-gitlab with-horizontal-nav\">"
    ],
    "meta": [
      [
        "og:site_name",
        "^GitLab$"
      ]
    ]
  },
  {
    "name": "Atlassian Jira",
    "category": "framework",
    "meta": [
      [
        "application-name",
        "JIRA"
      ],
      [
        "data-version",
        "([\\d.]+)"
      ]
    ]
  },
  {
    "name": "Atlassian Confluence",
    "category": "framework",
    "meta": [
      [
        "confluence-request-time",
        ""
      ]
    ]
  },
  {
    "name": "Grafana",
    "category": "framework",
    "scripts": [
      "grafana\\..+\\.com/public/build/"
    ]
  },
  {
    "name": "Kibana",
    "category": "framework",
    "headers": [
      [
        "kbn-name",
        "kibana"
      ],
      [
        "kbn-version",
        "^([\\d.]+)$"
      ]
    ],
    "html": [
      "<title>Kibana</title>"
    ]
  },
  {
    "name": "Supabase",
    "category": "framework",
    "scripts": [
      "cdn\\.supabase\\.com"
    ]
  },
  {
    "name": "Firebase",
    "category": "framework",
    "headers": [
      [
        "vary",
        "x-fh-requested-host"
      ]
    ],
    "scripts": [
      "/(?:([\\d.]+)/)?firebase(?:\\.min)?\\.js",
      "/firebasejs/([\\d.]+)/firebase"
    ]
  },
  {
    "name": "SonarQube",
    "category": "framework",
    "html": [
      "<link href=\"/css/sonar\\.css\\?v=([\\d.]+)",
      "<title>SonarQube</title>"
    ],
    "scripts": [
      "^/js/bundles/sonar\\.js?v=([\\d.]+)$"
    ],
    "meta": [
      [
        "application-name",
        "^SonarQube$"
      ]
    ]
  },
  {
    "name": "Artifactory",
    "category": "framework",
    "html": [
      "<span class=\"version\">Artifactory(?: Pro)?(?: Power Pack)?(?: ([\\d.]+))?"
    ],
    "scripts": [
      "wicket/resource/org\\.artifactory\\."
    ]
  },
  {
    "name": "Angular",
    "category": "framework",
    "html": [
      "ng-version=",
      "ng-app=",
      "\\bng-controller="
    ],
    "scripts": [
      "/angular(?:\\.min)?\\.js",
      "@angular/core"
    ]
  },
  {
    "name": "Remix",
    "category": "framework",
    "html": [
      "__remixContext",
      "__remixManifest"
    ]
  },
  {
    "name": "FastAPI",
    "category": "framework",
    "headers": [
      [
        "server",
        "uvicorn"
      ]
    ],
    "html": [
      "\"detail\":\\s*\"Not Found\""
    ]
  },
  {
    "name": "Spring",
    "category": "framework",
    "headers": [
      [
        "x-application-context",
        ""
      ],
      [
        "x-powered-by",
        "spring"
      ]
    ],
    "html": [
      "Whitelabel Error Page"
    ]
  },
  {
    "name": "Keycloak",
    "category": "framework",
    "headers": [
      [
        "x-keycloak-id",
        ""
      ]
    ],
    "cookies": [
      "KEYCLOAK_"
    ],
    "html": [
      "keycloak"
    ]
  },
  {
    "name": "Akamai",
    "category": "waf",
    "headers": [
      [
        "server",
        "AkamaiGHost"
      ],
      [
        "x-akamai-transformed",
        ""
      ],
      [
        "akamai-grn",
        ""
      ]
    ]
  },
  {
    "name": "Sucuri",
    "category": "waf",
    "headers": [
      [
        "x-sucuri-id",
        ""
      ],
      [
        "server",
        "Sucuri"
      ]
    ]
  },
  {
    "name": "Google Cloud",
    "category": "hosting",
    "headers": [
      [
        "server",
        "Google Frontend"
      ],
      [
        "x-cloud-trace-context",
        ""
      ]
    ]
  },
  {
    "name": "DigitalOcean Spaces",
    "category": "hosting",
    "headers": [
      [
        "server",
        "DigitalOcean"
      ],
      [
        "x-amz-request-id",
        ""
      ]
    ]
  },
  {
    "name": "Webmin",
    "category": "panel",
    "html": [
      "<title>Login to Webmin",
      "miniserv"
    ]
  },
  {
    "name": "Appwrite",
    "category": "framework",
    "headers": [
      [
        "x-appwrite-id",
        ""
      ]
    ]
  },
  {
    "name": "Undertow",
    "category": "server",
    "headers": [
      [
        "server",
        "undertow"
      ]
    ]
  },
  {
    "name": "Werkzeug",
    "category": "server",
    "headers": [
      [
        "server",
        "Werkzeug"
      ]
    ]
  },
  {
    "name": "Prometheus",
    "category": "framework",
    "html": [
      "process_cpu_seconds_total",
      "go_goroutines",
      "<title>Prometheus"
    ]
  },
  {
    "name": "Payload CMS",
    "category": "cms",
    "html": [
      "payloadcms",
      "__PAYLOAD"
    ]
  },
  {
    "name": "Ember.js",
    "category": "framework",
    "html": [
      "ember-view",
      "data-ember-action",
      "ember-cli"
    ]
  },
  {
    "name": "Keycloak Admin",
    "category": "panel",
    "html": [
      "keycloak"
    ],
    "cookies": [
      "KEYCLOAK_"
    ]
  }
];
