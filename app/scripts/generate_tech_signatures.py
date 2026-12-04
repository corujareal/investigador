#!/usr/bin/env python3
"""
Gera a base de assinaturas de Technology Fingerprinting do Investigador.

A meta declarada é "Wappalyzer, só que melhor": em vez de umas poucas
dezenas de assinaturas manuais, este gerador mantém uma lista estruturada
e fácil de estender, cobrindo muito mais categorias (ecommerce, pagamento,
chat ao vivo, automação de marketing, hospedagem/PaaS, geradores de site
estático, fóruns, mapas, vídeo, fontes...) além do já existente
(servidor web, CDN, CMS, frameworks, JS, analytics, segurança).

Uso:
    python3 generate_tech_signatures.py
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

OUTPUT_PATH = Path(__file__).resolve().parent.parent / "data" / "tech_signatures.json"


def sig(name: str, category: str, weight: int = 50, header: Dict[str, str] | None = None,
        html: List[str] | None = None, meta_generator: str | None = None,
        cookie: List[str] | None = None) -> Dict[str, Any]:
    entry: Dict[str, Any] = {"name": name, "category": category, "weight": weight}
    if header:
        entry["header"] = header
    if html:
        entry["html"] = html
    if meta_generator:
        entry["meta_generator"] = meta_generator
    if cookie:
        entry["cookie"] = cookie
    return entry


SIGNATURES: List[Dict[str, Any]] = [
    # ---------------- Web servers ----------------
    sig("nginx", "web_server", 70, header={"server": "nginx"}),
    sig("Apache", "web_server", 70, header={"server": "apache"}),
    sig("Microsoft IIS", "web_server", 70, header={"server": "microsoft-iis"}),
    sig("LiteSpeed", "web_server", 65, header={"server": "litespeed"}),
    sig("Caddy", "web_server", 65, header={"server": "caddy"}),
    sig("OpenResty", "web_server", 65, header={"server": "openresty"}),
    sig("Apache Tomcat", "web_server", 60, header={"server": "tomcat", "set-cookie": "jsessionid"}),
    sig("Gunicorn", "web_server", 55, header={"server": "gunicorn"}),
    sig("uWSGI", "web_server", 50, header={"server": "uwsgi"}),
    sig("Jetty", "web_server", 55, header={"server": "jetty"}),
    sig("Puma", "web_server", 55, header={"server": "puma"}),
    sig("Kestrel", "web_server", 50, header={"server": "kestrel"}),

    # ---------------- CDN / Proxy ----------------
    sig("Cloudflare", "cdn_proxy", 60, header={"server": "cloudflare", "cf-ray": "*", "cf-cache-status": "*"}),
    sig("Fastly", "cdn_proxy", 55, header={"x-served-by": "fastly", "via": "fastly"}),
    sig("Akamai", "cdn_proxy", 55, header={"x-akamai-transformed": "*", "server": "akamaighost"}),
    sig("Amazon CloudFront", "cdn_proxy", 55, header={"via": "cloudfront", "x-amz-cf-id": "*"}),
    sig("Vercel", "cdn_proxy", 60, header={"x-vercel-id": "*", "server": "vercel"}),
    sig("Netlify", "cdn_proxy", 60, header={"server": "netlify", "x-nf-request-id": "*"}),
    sig("KeyCDN", "cdn_proxy", 50, header={"server": "keycdn"}),
    sig("StackPath", "cdn_proxy", 50, header={"server": "stackpath"}),
    sig("BunnyCDN", "cdn_proxy", 50, header={"server": "bunnycdn"}),
    sig("Sucuri Firewall", "cdn_proxy", 55, header={"server": "sucuri/cloudproxy", "x-sucuri-id": "*"}),
    sig("Imperva Incapsula", "cdn_proxy", 55, header={"x-iinfo": "*", "x-cdn": "incapsula"}),
    sig("Azure Front Door / CDN", "cdn_proxy", 50, header={"x-azure-ref": "*", "server": "azure"}),
    sig("Google Cloud CDN", "cdn_proxy", 45, header={"server": "gws", "via": "google"}),
    sig("CacheFly", "cdn_proxy", 45, header={"server": "cachefly"}),

    # ---------------- CMS ----------------
    sig("WordPress", "cms", 75, html=["wp-content", "wp-includes"], meta_generator="wordpress"),
    sig("Drupal", "cms", 70, html=["/sites/default/files", "drupal.settings"], meta_generator="drupal"),
    sig("Joomla", "cms", 70, html=["/components/com_", "joomla"], meta_generator="joomla"),
    sig("Ghost", "cms", 65, meta_generator="ghost", header={"x-ghost-cache-status": "*"}),
    sig("TYPO3", "cms", 65, html=["typo3conf", "typo3temp"]),
    sig("Squarespace", "cms", 70, html=["squarespace.com", "static1.squarespace.com"]),
    sig("Wix", "cms", 70, html=["wix.com", "wixstatic.com", "_wixCIDX"]),
    sig("Webflow", "cms", 70, html=["webflow.com", "assets.website-files.com"]),
    sig("Contentful (headless)", "cms", 45, html=["cdn.contentful.com", "images.ctfassets.net"]),
    sig("Sanity.io (headless)", "cms", 45, html=["cdn.sanity.io"]),
    sig("Strapi (headless)", "cms", 45, html=["/uploads/", "strapi"]),
    sig("Concrete CMS", "cms", 55, html=["ccm-", "concrete5"], meta_generator="concretecms"),
    sig("Umbraco", "cms", 55, header={"x-umbraco-version": "*"}),
    sig("Sitecore", "cms", 55, header={"set-cookie": "sc_analytics"}),
    sig("Craft CMS", "cms", 55, header={"set-cookie": "craftsessionid"}),
    sig("OctoberCMS", "cms", 50, html=["/modules/system/assets"]),
    sig("SilverStripe", "cms", 50, header={"x-generator": "silverstripe"}),
    sig("HubSpot CMS", "cms", 55, html=["hs-scripts.com", "hsforms.net"]),

    # ---------------- E-commerce ----------------
    sig("Shopify", "ecommerce", 75, html=["cdn.shopify.com", "shopify"], header={"x-shopid": "*"}),
    sig("WooCommerce", "ecommerce", 65, html=["woocommerce", "wc-ajax"]),
    sig("Magento", "ecommerce", 65, html=["mage/cookies", "magento"]),
    sig("BigCommerce", "ecommerce", 60, html=["bigcommerce.com", "cdn11.bigcommerce.com"]),
    sig("PrestaShop", "ecommerce", 60, html=["prestashop"], meta_generator="prestashop"),
    sig("OpenCart", "ecommerce", 55, html=["route=product", "catalog/view/theme"]),
    sig("Salesforce Commerce Cloud", "ecommerce", 50, html=["demandware", "dwstatic"]),
    sig("Wix Stores", "ecommerce", 45, html=["wixapps.net/storefront"]),

    # ---------------- Frameworks ----------------
    sig("Next.js", "framework", 70, html=["__next", "_next/static"]),
    sig("Nuxt.js", "framework", 70, html=["__nuxt", "_nuxt/"]),
    sig("SvelteKit", "framework", 60, html=["__sveltekit", "/_app/immutable/"]),
    sig("Remix", "framework", 60, html=["__remixContext", "/build/_shared"]),
    sig("Gatsby", "framework", 65, html=["___gatsby", "/page-data/"]),
    sig("Astro", "framework", 55, html=["astro-island", "/_astro/"]),
    sig("Laravel", "framework", 65, header={"set-cookie": "laravel_session"}, html=["csrf-token"]),
    sig("Django", "framework", 50, header={"set-cookie": "csrftoken", "x-frame-options": "*"}),
    sig("Ruby on Rails", "framework", 55, header={"x-powered-by": "phusion passenger", "set-cookie": "_session_id"}),
    sig("Express", "framework", 60, header={"x-powered-by": "express"}),
    sig("ASP.NET", "framework", 60, header={"x-powered-by": "asp.net", "x-aspnet-version": "*"}),
    sig("ASP.NET Core", "framework", 55, header={"x-powered-by": "asp.net core"}),
    sig("Spring Boot", "framework", 50, header={"x-application-context": "*"}),
    sig("Flask", "framework", 45, header={"server": "werkzeug"}),
    sig("FastAPI / Starlette", "framework", 45, header={"server": "uvicorn"}),
    sig("Symfony", "framework", 55, header={"set-cookie": "symfony"}),
    sig("CodeIgniter", "framework", 50, header={"set-cookie": "ci_session"}),
    sig("CakePHP", "framework", 50, header={"set-cookie": "cakephp"}),
    sig("Phoenix (Elixir)", "framework", 45, header={"set-cookie": "_phoenix"}),
    sig("Meteor", "framework", 50, html=["__meteor_runtime_config__"]),

    # ---------------- JavaScript ----------------
    sig("React", "javascript", 45, html=["data-reactroot", "react-dom"]),
    sig("Vue.js", "javascript", 45, html=["data-v-app", "__vue__", "vue.js", "vue.min.js"]),
    sig("Angular", "javascript", 55, html=["ng-version", "ng-app"]),
    sig("Svelte", "javascript", 40, html=["svelte-"]),
    sig("jQuery", "javascript", 35, html=["jquery.js", "jquery.min.js"]),
    sig("Alpine.js", "javascript", 40, html=["x-data=", "alpinejs"]),
    sig("htmx", "javascript", 40, html=["htmx.org", "hx-get=", "hx-post="]),
    sig("Backbone.js", "javascript", 35, html=["backbone.js", "backbone.min.js"]),
    sig("Ember.js", "javascript", 45, html=["ember.js", "data-ember-action"]),
    sig("Lit", "javascript", 35, html=["lit-element", "lit-html"]),
    sig("Preact", "javascript", 35, html=["preact.min.js"]),
    sig("Stimulus", "javascript", 35, html=["data-controller=", "stimulus.js"]),
    sig("Knockout.js", "javascript", 35, html=["knockout.js", "data-bind="]),

    # ---------------- Analytics / Tag managers ----------------
    sig("Google Analytics", "analytics", 60, html=["www.google-analytics.com", "gtag(", "ga('create'"]),
    sig("Google Tag Manager", "analytics", 60, html=["googletagmanager.com/gtm.js"]),
    sig("Meta Pixel", "analytics", 55, html=["connect.facebook.net/en_US/fbevents.js"]),
    sig("Hotjar", "analytics", 55, html=["static.hotjar.com"]),
    sig("Segment", "analytics", 55, html=["cdn.segment.com/analytics.js"]),
    sig("Mixpanel", "analytics", 50, html=["cdn.mxpnl.com"]),
    sig("Amplitude", "analytics", 50, html=["cdn.amplitude.com"]),
    sig("Plausible Analytics", "analytics", 55, html=["plausible.io/js"]),
    sig("Matomo", "analytics", 55, html=["matomo.js", "piwik.js"]),
    sig("Microsoft Clarity", "analytics", 50, html=["clarity.ms/tag"]),
    sig("Crazy Egg", "analytics", 45, html=["script.crazyegg.com"]),
    sig("FullStory", "analytics", 45, html=["fullstory.com/s/fs.js"]),
    sig("Heap Analytics", "analytics", 45, html=["cdn.heapanalytics.com"]),
    sig("Tealium", "analytics", 45, html=["tags.tiqcdn.com"]),
    sig("Adobe Experience Platform Launch", "analytics", 45, html=["assets.adobedtm.com"]),

    # ---------------- Segurança / Bot management ----------------
    sig("Cloudflare Bot Management", "security", 60, header={"cf-mitigated": "*"}),
    sig("Cloudflare Turnstile", "security", 55, html=["challenges.cloudflare.com/turnstile"]),
    sig("reCAPTCHA", "security", 50, html=["www.google.com/recaptcha", "grecaptcha"]),
    sig("hCaptcha", "security", 50, html=["hcaptcha.com"]),
    sig("Akamai Bot Manager", "security", 50, html=["akam/", "_abck"], cookie=["_abck", "bm_sz"]),
    sig("DataDome", "security", 50, header={"x-datadome": "*"}, cookie=["datadome"]),
    sig("PerimeterX / HUMAN Security", "security", 50, cookie=["_px", "_px2", "_px3"]),
    sig("Distil Networks / Imperva", "security", 45, header={"x-distil-cs": "*"}),

    # ---------------- Cache ----------------
    sig("Varnish", "cache", 55, header={"via": "varnish", "x-varnish": "*"}),
    sig("LiteSpeed Cache", "cache", 45, header={"x-litespeed-cache": "*"}),
    sig("WP Super Cache / W3TC", "cache", 40, html=["wp-super-cache", "w3tc"]),

    # ---------------- Linguagem ----------------
    sig("PHP", "language", 55, header={"x-powered-by": "php", "set-cookie": "phpsessid"}),

    # ---------------- Pagamento ----------------
    sig("Stripe", "payment", 55, html=["js.stripe.com"]),
    sig("PayPal Checkout", "payment", 55, html=["www.paypal.com/sdk/js", "paypalobjects.com"]),
    sig("Square", "payment", 50, html=["squareup.com/js", "square.js"]),
    sig("Braintree", "payment", 50, html=["js.braintreegateway.com"]),
    sig("Klarna", "payment", 45, html=["x.klarnacdn.net"]),
    sig("Adyen", "payment", 45, html=["checkoutshopper-live.adyen.com"]),
    sig("Razorpay", "payment", 45, html=["checkout.razorpay.com"]),
    sig("Mercado Pago", "payment", 45, html=["secure.mlstatic.com/sdk"]),

    # ---------------- Chat ao vivo ----------------
    sig("Intercom", "live_chat", 50, html=["widget.intercom.io"]),
    sig("Drift", "live_chat", 50, html=["js.driftt.com"]),
    sig("Zendesk Chat", "live_chat", 50, html=["static.zdassets.com"]),
    sig("Tawk.to", "live_chat", 45, html=["embed.tawk.to"]),
    sig("Crisp", "live_chat", 45, html=["client.crisp.chat"]),
    sig("LiveChat", "live_chat", 45, html=["cdn.livechatinc.com"]),
    sig("Freshchat", "live_chat", 45, html=["wchat.freshchat.com"]),
    sig("Help Scout Beacon", "live_chat", 40, html=["beacon-v2.helpscout.net"]),

    # ---------------- Fontes ----------------
    sig("Google Fonts", "fonts", 30, html=["fonts.googleapis.com", "fonts.gstatic.com"]),
    sig("Adobe Fonts (Typekit)", "fonts", 30, html=["use.typekit.net"]),
    sig("Font Awesome", "fonts", 25, html=["fontawesome", "kit.fontawesome.com"]),

    # ---------------- Mapas ----------------
    sig("Google Maps", "maps", 35, html=["maps.googleapis.com/maps/api"]),
    sig("Mapbox", "maps", 35, html=["api.mapbox.com"]),
    sig("Leaflet", "maps", 30, html=["leaflet.js", "leaflet.css"]),
    sig("HERE Maps", "maps", 30, html=["js.api.here.com"]),

    # ---------------- Vídeo ----------------
    sig("YouTube Embed", "video", 30, html=["youtube.com/embed", "youtube-nocookie.com"]),
    sig("Vimeo", "video", 30, html=["player.vimeo.com"]),
    sig("Wistia", "video", 35, html=["fast.wistia.com"]),
    sig("JW Player", "video", 35, html=["jwpcdn.com", "jwplayer.js"]),
    sig("Brightcove", "video", 30, html=["players.brightcove.net"]),

    # ---------------- Automação de marketing ----------------
    sig("HubSpot", "marketing_automation", 50, html=["js.hs-scripts.com", "js.hsforms.net"]),
    sig("Marketo", "marketing_automation", 45, html=["munchkin.marketo.net"]),
    sig("Mailchimp", "marketing_automation", 40, html=["chimpstatic.com", "list-manage.com"]),
    sig("Klaviyo", "marketing_automation", 40, html=["static.klaviyo.com"]),
    sig("ActiveCampaign", "marketing_automation", 40, html=["trackcmp.net"]),
    sig("Salesforce Pardot", "marketing_automation", 40, html=["pi.pardot.com"]),

    # ---------------- Fóruns / comunidades ----------------
    sig("phpBB", "forum", 55, html=["phpbb", "viewtopic.php"]),
    sig("vBulletin", "forum", 55, html=["vbulletin", "showthread.php"]),
    sig("Discourse", "forum", 55, html=["discourse-", "/assets/discourse"]),
    sig("XenForo", "forum", 55, html=["xenforo", "xf_session"]),
    sig("Discord Widget", "forum", 35, html=["discord.com/widget", "discordapp.com/widget"]),

    # ---------------- Geradores de site estático ----------------
    sig("Jekyll", "ssg", 40, header={"x-generator": "jekyll"}),
    sig("Hugo", "ssg", 40, meta_generator="hugo"),
    sig("Eleventy (11ty)", "ssg", 35, meta_generator="eleventy"),
    sig("Docusaurus", "ssg", 40, html=["docusaurus"]),

    # ---------------- Hospedagem / PaaS ----------------
    sig("Heroku", "hosting_paas", 40, header={"via": "vegur"}),
    sig("Render", "hosting_paas", 40, header={"x-render-origin-server": "*"}),
    sig("Railway", "hosting_paas", 35, header={"server": "railway"}),
    sig("Fly.io", "hosting_paas", 40, header={"server": "fly/", "fly-request-id": "*"}),
    sig("DigitalOcean App Platform", "hosting_paas", 35, header={"server": "digitalocean-app-platform"}),
    sig("AWS Amplify", "hosting_paas", 35, html=["amplifyapp.com"]),
    sig("Firebase Hosting", "hosting_paas", 45, header={"server": "firebase hosting"}),
    sig("GitHub Pages", "hosting_paas", 45, header={"server": "github.com", "x-github-request-id": "*"}),
    sig("GitLab Pages", "hosting_paas", 40, header={"server": "gitlab pages"}),
    sig("Surge.sh", "hosting_paas", 35, header={"server": "surge"}),
]


def main() -> None:
    seen_names = set()
    unique = []
    for s in SIGNATURES:
        if s["name"] in seen_names:
            continue
        seen_names.add(s["name"])
        unique.append(s)

    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    with open(OUTPUT_PATH, "w", encoding="utf-8") as fh:
        json.dump(unique, fh, indent=2, ensure_ascii=False)

    by_category: Dict[str, int] = {}
    for s in unique:
        by_category[s["category"]] = by_category.get(s["category"], 0) + 1

    print(f"Base de assinaturas gerada: {len(unique)} tecnologias em {len(by_category)} categorias.")
    for cat, n in sorted(by_category.items()):
        print(f"  - {cat}: {n}")


if __name__ == "__main__":
    main()
