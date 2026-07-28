import { mergeTechnologies, technologyFromEvidence } from "@/lib/recon/catalog";
import { detectProviderTechnologies } from "@/lib/recon/provider-registry";
import type {
  Confidence,
  DetectedTechnology,
  TechnologyCategory,
  TechnologyEvidence,
} from "@/lib/recon/types";

export type WebsiteSignal = Extract<
  TechnologyEvidence["signal"],
  | "embedded-resource"
  | "header"
  | "inline-script"
  | "markup"
  | "metadata"
  | "script-src"
>;

type MatchPattern = string | readonly string[];

type RulePatterns = {
  external?: MatchPattern[];
  header?: MatchPattern[];
  inline?: MatchPattern[];
  markup?: MatchPattern[];
  metadata?: MatchPattern[];
};

type WebsiteRule = {
  category: TechnologyCategory;
  hasLogin?: boolean;
  homepage?: string;
  id: string;
  name: string;
  patterns: RulePatterns;
};

export type WebsiteCandidate = {
  query: string;
  signal: WebsiteSignal;
  value: string;
};

const MAX_EVIDENCE_PER_TECHNOLOGY = 15;
const MAX_EVIDENCE_PER_SIGNAL = 3;

const w = (
  id: string,
  name: string,
  category: TechnologyCategory,
  patterns: RulePatterns,
  options: Pick<WebsiteRule, "hasLogin" | "homepage"> = {},
): WebsiteRule => ({ id, name, category, patterns, ...options });

// Curated from the supplied scanner specification. Specific host/path markers
// are preferred over product-name prose so normal page copy does not become a
// technology detection.
export const WEBSITE_RULES: WebsiteRule[] = [
  w("klaviyo", "Klaviyo", "CRM & marketing", {
    external: ["static.klaviyo.com", "klaviyo.js"],
    inline: ["window.klaviyo", "klaviyo.push", "klaviyo.init"],
  }, { hasLogin: true }),
  w("meta-pixel", "Meta Pixel", "Advertising", {
    external: ["connect.facebook.net", "fbevents.js"],
    inline: ["fbq(", ["facebook", "pixel"]],
  }),
  w("google-tag-manager", "Google Tag Manager", "Analytics", {
    external: ["googletagmanager.com/gtm.js", "gtm-"],
    inline: ["datalayer.push", "google_tag_manager", ["datalayer", "gtm-"]],
    markup: ["googletagmanager.com/ns.html?id=gtm-"],
  }),
  w("google-analytics-universal", "Google Analytics (Universal)", "Analytics", {
    external: ["google-analytics.com/analytics.js", "id=ua-"],
    inline: ["ga('create'", 'ga("create"', "googleanalyticsobject", "ua-"],
  }),
  w("google-analytics-4", "Google Analytics 4", "Analytics", {
    external: ["googletagmanager.com/gtag/js?id=g-", "google-analytics.com/g/collect"],
    inline: [["gtag(", "config", "g-"], ["gtag(", "event", "g-"]],
  }),
  w("x-pixel", "X / Twitter Pixel", "Advertising", {
    external: ["static.ads-twitter.com/uwt.js"],
    inline: ["twq("],
  }),
  w("tiktok-pixel", "TikTok Pixel", "Advertising", {
    external: ["analytics.tiktok.com", "tiktok.com/i18n/pixel"],
    inline: ["ttq.", "ttq("],
  }),
  w("pinterest-tag", "Pinterest Tag", "Advertising", {
    external: ["s.pinimg.com/ct/core.js"],
    inline: ["pintrk("],
  }),
  w("snapchat-pixel", "Snapchat Pixel", "Advertising", {
    external: ["sc-static.net/scevent.min.js"],
    inline: ["snaptr("],
  }),
  w("linkedin-insight", "LinkedIn Insight Tag", "Advertising", {
    external: ["snap.licdn.com/li.lms-analytics"],
    inline: ["_linkedin_data_partner", ["linkedin", "insight"]],
  }),
  w("reddit-pixel", "Reddit Pixel", "Advertising", {
    external: ["redditstatic.com/ads/pixel", "alb.reddit.com/snoo.gif"],
    inline: [["reddit", "pixel"], "rdt("],
  }),
  w("hotjar", "Hotjar", "Analytics", {
    external: ["static.hotjar.com", "script.hotjar.com"],
    inline: ["hj(", "_hjsettings"],
  }),
  w("fullstory", "FullStory", "Analytics", {
    external: ["fullstory.com/s/fs.js", "edge.fullstory.com"],
    inline: ["window._fs_", "fullstory("],
  }),
  w("microsoft-clarity", "Microsoft Clarity", "Analytics", {
    external: ["clarity.ms/tag/"],
    inline: ["clarity("],
  }),
  w("heap", "Heap Analytics", "Analytics", {
    external: ["cdn.heapanalytics.com", "heap.io"],
    inline: ["window.heap", "heap.load"],
  }),
  w("mixpanel", "Mixpanel", "Analytics", {
    external: ["cdn.mxpnl.com", "cdn4.mxpnl.com"],
    inline: ["mixpanel.init", "mixpanel.track"],
  }),
  w("amplitude", "Amplitude", "Analytics", {
    external: ["cdn.amplitude.com", "amplitude.com/libs/"],
    inline: ["amplitude.init", "amplitude.getinstance"],
  }),
  w("segment", "Segment", "Analytics", {
    external: ["cdn.segment.com/analytics.js", "cdn.segment.com/next-integrations"],
    inline: ["analytics.track(", "analytics.load("],
  }),
  w("hubspot", "HubSpot", "CRM & marketing", {
    external: ["js.hs-scripts.com", "js.hs-analytics.net", "js.hsadspixel.net"],
    inline: ["window._hsq", "_hsq.push"],
  }, { hasLogin: true }),
  w("callrail", "CallRail", "Analytics", {
    external: ["cdn.callrail.com", "cdn.calltracing.com"],
    inline: ["window.__ctm", "__ctm.config"],
  }),
  w("gorgias", "Gorgias", "Helpdesk", {
    external: ["gorgias.chat", "config.gorgias.chat"],
    inline: ["gorgiaschat", "gorgias.init"],
  }, { hasLogin: true }),
  w("intercom", "Intercom", "Helpdesk", {
    external: ["widget.intercom.io", "js.intercomcdn.com"],
    inline: ["window.intercom", "intercom("],
  }, { hasLogin: true }),
  w("drift", "Drift", "Helpdesk", {
    external: ["js.driftt.com", "drift.com/include/"],
    inline: ["window.drift", "drift.load"],
  }),
  w("olark", "Olark", "Helpdesk", {
    external: ["static.olark.com"],
    inline: ["olark.identify", "olark.configure"],
  }),
  w("tawk", "Tawk.to", "Helpdesk", {
    external: ["embed.tawk.to"],
    inline: ["tawk_api"],
  }),
  w("livechat", "LiveChat", "Helpdesk", {
    external: ["cdn.livechatinc.com", "secure.livechatinc.com"],
    inline: ["window.__lc", "livechatwidget"],
  }),
  w("crisp", "Crisp", "Helpdesk", {
    external: ["client.crisp.chat"],
    inline: ["window.$crisp", "crisp_website_id"],
  }),
  w("userlike", "Userlike", "Helpdesk", {
    external: ["userlike-cdn-widgets.s3-eu-west-1.amazonaws.com", "userlike.com/widget"],
    inline: ["userlike"],
  }),
  w("tidio", "Tidio", "Helpdesk", {
    external: ["code.tidio.co"],
    inline: ["tidiochatapi"],
  }),
  w("optimizely", "Optimizely", "A/B testing", {
    external: ["cdn.optimizely.com", "optimizely.com/js/"],
    inline: ["window.optimizely", "optimizely.push"],
  }),
  w("vwo", "VWO", "A/B testing", {
    external: ["dev.visualwebsiteoptimizer.com", "visualwebsiteoptimizer.com"],
    inline: ["_vwo_code", "window._vwo_"],
  }),
  w("ab-tasty", "AB Tasty", "A/B testing", {
    external: ["try.abtasty.com", "cdn.abtasty.com"],
    inline: ["abtasty"],
  }),
  w("convert-com", "Convert", "A/B testing", {
    external: ["cdn-4.convertexperiments.com", "convert.com/convert.js"],
    inline: ["convert.com", "_conv_q"],
  }),
  w("kameleoon", "Kameleoon", "A/B testing", {
    external: ["kameleoon.eu", "kameleoon.com"],
    inline: ["kameleoon"],
  }),
  w("dynamic-yield", "Dynamic Yield", "Personalization", {
    external: ["cdn.dynamicyield.com", "dy-api.com"],
    inline: ["dynamicyield", "dy.recommendationcontext"],
  }),
  w("nosto", "Nosto", "Personalization", {
    external: ["connect.nosto.com", "nosto.com"],
    markup: ["nosto_element", "class=\"nosto"],
  }),
  w("bloomreach", "Bloomreach", "Personalization", {
    external: ["cdn.bloomreach.com", "bloomreach.co"],
    inline: ["bloomreach", "br_data"],
  }),
  w("sentry", "Sentry", "Error tracking", {
    external: ["browser.sentry-cdn.com", "sentry.io"],
    inline: ["sentry.init(", "window.sentry"],
  }),
  w("stripe", "Stripe", "Payments", {
    external: ["js.stripe.com"],
    inline: ["stripe(", "stripe.elements("],
  }, { hasLogin: true }),
  w("paypal", "PayPal SDK", "Payments", {
    external: ["paypal.com/sdk/js", "paypalobjects.com/api/checkout.js"],
    inline: ["paypal.buttons(", "paypal.checkout"],
  }),
  w("apple-pay", "Apple Pay", "Payments", {
    external: ["apple-pay-sdk"],
    inline: ["applepaysession"],
  }),
  w("google-pay", "Google Pay", "Payments", {
    external: ["pay.google.com/gp/p/js/pay.js", "payments.google.com"],
    inline: ["paymentsclient", "google.payments.api"],
  }),
  w("square", "Square", "Payments", {
    external: ["js.squareup.com", "web.squarecdn.com"],
    inline: ["square.payments("],
  }),
  w("adyen", "Adyen", "Payments", {
    external: ["checkoutshopper-live.adyen.com", "checkoutshopper-test.adyen.com"],
    inline: ["adyencheckout"],
  }),
  w("braintree", "Braintree", "Payments", {
    external: ["js.braintreegateway.com", "js.braintreepayments.com"],
    inline: ["braintree.client.create"],
  }),
  w("razorpay", "Razorpay", "Payments", {
    external: ["checkout.razorpay.com"],
    inline: ["new razorpay("],
  }),
  w("mollie", "Mollie", "Payments", {
    external: ["js.mollie.com"],
    inline: ["mollie("],
  }),
  w("paddle", "Paddle", "Payments", {
    external: ["cdn.paddle.com", "cdn.paddle.dev"],
    inline: ["paddle.setup", "paddle.checkout"],
  }),
  w("bolt", "Bolt", "Payments", {
    external: ["connect.bolt.com", "bolt-checkout"],
    inline: ["boltcheckout", "bolt.connect"],
  }),
  w("recharge", "Recharge", "Subscriptions", {
    external: ["rechargeapps.com", "rechargecdn.com"],
    inline: ["recharge.init", "rechargewidget"],
  }),
  w("loyaltylion", "LoyaltyLion", "CRM & marketing", {
    external: ["sdk.loyaltylion.net"],
    inline: ["loyaltylion"],
  }),
  w("smile-io", "Smile.io", "CRM & marketing", {
    external: ["cdn.sweettooth.io", "smile.io"],
    inline: ["smile-ui", "sweettooth"],
  }),
  w("yotpo", "Yotpo", "Reviews", {
    external: ["staticw2.yotpo.com", "cdn-widgetsrepository.yotpo.com"],
    inline: ["yotpo.init", "yotpo-main-widget"],
  }),
  w("stamped", "Stamped", "Reviews", {
    external: ["cdn-stamped", "stamped.io"],
    inline: ["stamped.init", "stamped-main-widget"],
  }),
  w("okendo", "Okendo", "Reviews", {
    external: ["cdn.okendo.io", "d3hw6dc1ow8pp2.cloudfront.net"],
    markup: ["oke-reviews", "data-oke-"],
  }),
  w("junip", "Junip", "Reviews", {
    external: ["cdn.junip.me", "junip.co"],
    markup: ["junip-product-review"],
  }),
  w("bazaarvoice", "Bazaarvoice", "Reviews", {
    external: ["apps.bazaarvoice.com", "display.ugc.bazaarvoice.com"],
    inline: ["bazaarvoice", "$bv."],
  }),
  w("powerreviews", "PowerReviews", "Reviews", {
    external: ["ui.powerreviews.com", "powerreviews.com"],
    inline: ["powerreviews"],
  }),
  w("turnto", "TurnTo", "Reviews", {
    external: ["static.www.turnto.com", "turnto.com"],
    inline: ["turnto"],
  }),
  w("reviews-io", "REVIEWS.io", "Reviews", {
    external: ["cdn.reviews.io", "widget.reviews.io"],
    markup: ["reviewsio"],
  }),
  w("trustpilot", "Trustpilot", "Reviews", {
    external: ["widget.trustpilot.com", "invitejs.trustpilot.com"],
    markup: ["trustpilot-widget"],
  }),
  w("ekomi", "eKomi", "Reviews", {
    external: ["ekomi.de", "ekomi-us.com"],
    markup: ["ekomi"],
  }),
  w("sitejabber", "Sitejabber", "Reviews", {
    external: ["sitejabber.com/js/v2/"],
    markup: ["sitejabber"],
  }),
  w("resellerratings", "ResellerRatings", "Reviews", {
    external: ["resellerratings.com/widget"],
    markup: ["resellerratings"],
  }),
  w("mailchimp", "Mailchimp", "CRM & marketing", {
    external: ["chimpstatic.com", "list-manage.com", "mc.us"],
    inline: ["mailchimp"],
  }, { hasLogin: true }),
  w("brevo", "Brevo", "CRM & marketing", {
    external: ["sibautomation.com", "sendinblue.com"],
    inline: ["sendinblue", "brevo"],
  }),
  w("mailerlite", "MailerLite", "CRM & marketing", {
    external: ["static.mailerlite.com", "assets.mailerlite.com"],
    inline: ["mailerlite"],
  }),
  w("omnisend", "Omnisend", "CRM & marketing", {
    external: ["omnisnippet1.com", "omnisend.com"],
    inline: ["omnisend"],
  }),
  w("drip", "Drip", "CRM & marketing", {
    external: ["tag.getdrip.com", "getdrip.com"],
    inline: ["_dcq.push", "drip("],
  }),
  w("convertkit", "ConvertKit", "CRM & marketing", {
    external: ["f.convertkit.com", "convertkit.com"],
    markup: ["data-sv-form", "convertkit"],
  }),
  w("convertflow", "ConvertFlow", "CRM & marketing", {
    external: ["js.convertflow.co", "convertflow.com"],
    inline: ["convertflow"],
  }),
  w("justuno", "Justuno", "CRM & marketing", {
    external: ["cdn.jst.ai", "cdn.justuno.com"],
    inline: ["justuno"],
  }),
  w("optinmonster", "OptinMonster", "CRM & marketing", {
    external: ["a.optmnstr.com", "optinmonster.com"],
    inline: ["optinmonster"],
  }),
  w("sleeknote", "Sleeknote", "CRM & marketing", {
    external: ["sleeknotecustomerscripts.sleeknote.com"],
    inline: ["sleeknote"],
  }),
  w("wisepops", "Wisepops", "CRM & marketing", {
    external: ["wisepops.com", "wisepops.net"],
    inline: ["wisepops"],
  }),
  w("poptin", "Poptin", "CRM & marketing", {
    external: ["cdn.popt.in", "poptin.com"],
    inline: ["poptin"],
  }),
  w("hello-bar", "Hello Bar", "CRM & marketing", {
    external: ["my.hellobar.com", "hellobar.com"],
    inline: ["hellobar"],
  }),
  w("sumo", "Sumo", "CRM & marketing", {
    external: ["load.sumo.com"],
    inline: ["sumome", "sumo.init"],
  }),
  w("privy", "Privy", "CRM & marketing", {
    external: ["cdn.privy.com", "widget.privy.com"],
    inline: ["privy"],
  }),
  w("fomo", "Fomo", "CRM & marketing", {
    external: ["load.fomo.com", "fomo.com/api/v1/"],
    inline: ["fomo"],
  }),
  w("attentive", "Attentive", "CRM & marketing", {
    external: ["cdn.attn.tv", "attentivemobile.com"],
    inline: ["attentive"],
  }),
  w("postscript", "Postscript", "CRM & marketing", {
    external: ["sdk.postscript.io", "postscript.io"],
    inline: ["postscript"],
  }),
  w("algolia", "Algolia", "Search", {
    external: ["algoliasearch", "cdn.jsdelivr.net/npm/algoliasearch"],
    inline: ["algoliasearch("],
  }),
  w("doofinder", "Doofinder", "Search", {
    external: ["cdn.doofinder.com", "doofinder.com"],
    inline: ["doofinder"],
  }),
  w("klevu", "Klevu", "Search", {
    external: ["js.klevu.com", "klevu.com"],
    inline: ["klevu"],
  }),
  w("nextopia", "Nextopia", "Search", {
    external: ["nextopia.net", "nextopia.com"],
    inline: ["nextopia"],
  }),
  w("unbxd", "Unbxd", "Search", {
    external: ["search.unbxd.io", "unbxd.com"],
    inline: ["unbxd"],
  }),
  w("constructor-io", "Constructor.io", "Search", {
    external: ["cnstrc.com", "constructor.io"],
    inline: ["constructorio"],
  }),
  w("clerk-io", "Clerk.io", "Search", {
    external: ["cdn.clerk.io", "clerk.io"],
    inline: ["clerkio"],
  }),
  w("reflektion", "Reflektion", "Personalization", {
    external: ["reflektion.com"],
    inline: ["reflektion"],
  }),
  w("richrelevance", "RichRelevance", "Personalization", {
    external: ["media.richrelevance.com", "richrelevance.com"],
    inline: ["richrelevance", "rrserver"],
  }),
  w("calendly", "Calendly", "Scheduling", {
    external: ["assets.calendly.com"],
    markup: ["calendly-inline-widget"],
  }, { hasLogin: true }),
  w("typeform", "Typeform", "Forms", {
    external: ["embed.typeform.com"],
    markup: ["data-tf-widget", "typeform.com/to/"],
  }, { hasLogin: true }),
  w("jotform", "Jotform", "Forms", {
    external: ["cdn.jotfor.ms", "form.jotform.com"],
    markup: ["jotform"],
  }),
  w("formstack", "Formstack", "Forms", {
    external: ["formstack.com/forms/js.php", "formstack.io"],
    markup: ["formstack"],
  }),
  w("paperform", "Paperform", "Forms", {
    external: ["paperform.co", "paperform.com"],
    markup: ["paperform"],
  }),
  w("fillout", "Fillout", "Forms", {
    external: ["server.fillout.com", "fillout.com/embed"],
    markup: ["data-fillout-id"],
  }),
  w("tally", "Tally", "Forms", {
    external: ["tally.so/widgets/embed.js"],
    markup: ["tally.so/embed/"],
  }),
  w("wufoo", "Wufoo", "Forms", {
    external: ["wufoo.com/scripts/embed/form.js"],
    markup: ["wufoo.com/embed/"],
  }),
  w("google-forms", "Google Forms", "Forms", {
    external: ["docs.google.com/forms/"],
    markup: ["docs.google.com/forms/"],
  }),
  w("disqus", "Disqus", "Community", {
    external: ["disqus.com/embed.js", "disquscdn.com"],
    inline: ["disqus_shortname"],
  }),
  w("addthis", "AddThis", "Social media", {
    external: ["s7.addthis.com"],
    markup: ["addthis_inline_share_toolbox"],
  }),
  w("sharethis", "ShareThis", "Social media", {
    external: ["platform-api.sharethis.com", "platform.sharethis.com"],
    markup: ["sharethis-inline-share-buttons"],
  }),
  w("addtoany", "AddToAny", "Social media", {
    external: ["static.addtoany.com"],
    markup: ["a2a_kit"],
  }),
  w("auth0", "Auth0", "Authentication", {
    external: ["cdn.auth0.com", "auth0-spa-js"],
    inline: ["createauth0client", "auth0.webAuth"],
  }, { hasLogin: true }),
  w("clerk", "Clerk", "Authentication", {
    external: ["clerk.com", "clerk.accounts.dev"],
    markup: ["data-clerk-publishable-key"],
  }, { hasLogin: true }),
  w("stytch", "Stytch", "Authentication", {
    external: ["js.stytch.com", "stytch.com"],
    inline: ["stytch"],
  }),
  w("workos", "WorkOS", "Authentication", {
    external: ["workos.com", "authkit.app"],
    inline: ["workos"],
  }),
  w("firebase", "Firebase", "Cloud & infrastructure", {
    external: ["gstatic.com/firebasejs", "firebase.google.com"],
    inline: ["firebase.initializeapp"],
  }),
  w("supabase", "Supabase", "Cloud & infrastructure", {
    external: ["cdn.jsdelivr.net/npm/@supabase", "supabase.co"],
    inline: ["createsupabaseclient", "supabase.createclient"],
  }),
  w("okta", "Okta", "Authentication", {
    external: ["okta.com", "okta-cdn"],
    inline: ["oktaauth", "oktasignin"],
  }, { hasLogin: true }),
  w("onelogin", "OneLogin", "Authentication", {
    external: ["onelogin.com"],
    inline: ["onelogin"],
  }),
  w("jumpcloud", "JumpCloud", "Authentication", {
    external: ["jumpcloud.com"],
    inline: ["jumpcloud"],
  }),
  w("memberstack", "Memberstack", "Authentication", {
    external: ["api.memberstack.io", "memberstack.com"],
    markup: ["data-ms-member", "data-ms-content"],
  }),
  w("memberful", "Memberful", "Subscriptions", {
    external: ["memberful.com"],
    markup: ["data-memberful"],
  }),
  w("outseta", "Outseta", "Subscriptions", {
    external: ["cdn.outseta.com", "outseta.com"],
    markup: ["data-o-auth", "data-o-profile"],
  }),
  w("piano", "Piano", "Subscriptions", {
    external: ["experience.tinypass.com", "cdn.tinypass.com"],
    inline: ["tp.push", "tinypass"],
  }),
  w("shopify", "Shopify", "Ecommerce", {
    external: ["cdn.shopify.com", "shopifycloud.com"],
    inline: ["shopify.theme", "window.shopify"],
    markup: ["shopify-section", "shopify-payment-button"],
    header: ["x-shopify-stage", "x-shopid"],
  }, { hasLogin: true }),
  w("bigcommerce", "BigCommerce", "Ecommerce", {
    external: ["cdn11.bigcommerce.com", "bigcommerce.com"],
    markup: ["data-content-region", "stencil-utils"],
  }),
  w("woocommerce", "WooCommerce", "Ecommerce", {
    external: ["woocommerce", "wc-add-to-cart"],
    markup: ["woocommerce", "wp-content/plugins/woocommerce"],
  }),
  w("magento", "Magento", "Ecommerce", {
    external: ["mage/", "magento/"],
    markup: ["magento", "data-mage-init"],
  }),
  w("wix", "Wix", "Hosting", {
    external: ["static.parastorage.com", "wixstatic.com"],
    markup: ["wix-code-sdk", "wix-thunderbolt"],
  }),
  w("squarespace", "Squarespace", "Hosting", {
    external: ["static1.squarespace.com", "squarespace.com/universal"],
    markup: ["squarespace-config", "squarespace-block"],
  }),
  w("webflow", "Webflow", "Hosting", {
    external: ["website-files.com", "website-assets.com"],
    markup: ["data-wf-page", "data-wf-site"],
  }),
  w("wordpress", "WordPress", "CMS", {
    external: ["wp-includes/", "wp-content/"],
    markup: ["wp-includes/", "wp-content/"],
    metadata: ["generator: wordpress"],
  }),
  w("prestashop", "PrestaShop", "Ecommerce", {
    external: ["prestashop"],
    markup: ["prestashop"],
  }),
  w("opencart", "OpenCart", "Ecommerce", {
    external: ["catalog/view/javascript", "opencart"],
    markup: ["route=common/home", "opencart"],
  }),
  w("volusion", "Volusion", "Ecommerce", {
    external: ["volusion.com", "volusion.js"],
    markup: ["volusion"],
  }),
  w("shift4shop", "Shift4Shop / 3dcart", "Ecommerce", {
    external: ["3dcartstores.com", "3dcart.com"],
    markup: ["3dcart", "shift4shop"],
  }),
  w("ecwid", "Ecwid", "Ecommerce", {
    external: ["app.ecwid.com", "ecwid.com/script.js"],
    markup: ["xproductbrowser", "ecwid-productbrowser"],
  }),
  w("big-cartel", "Big Cartel", "Ecommerce", {
    external: ["bigcartel.com"],
    markup: ["bigcartel"],
  }),
  w("storenvy", "Storenvy", "Ecommerce", {
    external: ["storenvy.com"],
    markup: ["storenvy"],
  }),
  w("salesforce-commerce-cloud", "Salesforce Commerce Cloud", "Ecommerce", {
    external: ["demandware.net", "demandware.static"],
    markup: ["demandware", "dwac_"],
  }),
  w("gumroad", "Gumroad", "Ecommerce", {
    external: ["gumroad.com/js/gumroad.js"],
    markup: ["gumroad-button"],
  }),
  w("sellfy", "Sellfy", "Ecommerce", {
    external: ["sellfy.com/js/api_buttons.js", "sellfy.com/embed"],
    markup: ["sellfy-buy-button"],
  }),
  w("lemon-squeezy", "Lemon Squeezy", "Ecommerce", {
    external: ["app.lemonsqueezy.com/js/lemon.js"],
    markup: ["lemonsqueezy-button"],
  }),
  w("cargo", "Cargo", "Hosting", {
    external: ["cargocollective.com", "cargo.site"],
    markup: ["cargo.site"],
  }),
  w("medium", "Medium", "Blog", {
    external: ["cdn.medium.com", "medium.com"],
    markup: ["medium.com/@"],
  }),
  w("substack", "Substack", "Blog", {
    external: ["substackcdn.com", "substack.com"],
    markup: ["substack.com"],
  }),
  w("ghost", "Ghost", "CMS", {
    external: ["ghost.io", "ghost.org"],
    markup: ["ghost-content-api"],
    metadata: ["generator: ghost"],
  }),
  w("tumblr", "Tumblr", "Blog", {
    external: ["assets.tumblr.com", "tumblr.com"],
    markup: ["tumblr"],
  }),
  w("blogger", "Blogger", "Blog", {
    external: ["blogger.com", "blogspot.com"],
    markup: ["blogger"],
  }),
  w("zoom", "Zoom", "Video", {
    external: ["zoom.us/wc/", "source.zoom.us"],
    markup: ["zoom.us/j/"],
  }),
  w("loom", "Loom", "Video", {
    external: ["cdn.loom.com", "loom.com/embed/"],
    markup: ["loom.com/embed/"],
  }),
  w("vimeo", "Vimeo", "Video", {
    external: ["player.vimeo.com"],
    markup: ["player.vimeo.com/video/"],
  }),
  w("youtube", "YouTube", "Video", {
    external: ["youtube.com/embed/", "youtube-nocookie.com/embed/"],
    markup: ["youtube.com/embed/", "youtube-nocookie.com/embed/"],
  }),
  w("wistia", "Wistia", "Video", {
    external: ["fast.wistia.com", "fast.wistia.net"],
    markup: ["wistia_embed"],
  }),
  w("vidyard", "Vidyard", "Video", {
    external: ["play.vidyard.com", "cdn.vidyard.com"],
    markup: ["vidyard"],
  }),
  w("jw-player", "JW Player", "Video", {
    external: ["cdn.jwplayer.com", "jwpsrv.com"],
    inline: ["jwplayer("],
  }),
  w("video-js", "Video.js", "Video", {
    external: ["video-js", "videojs"],
    markup: ["class=\"video-js", "data-setup="],
  }),
  w("plyr", "Plyr", "Video", {
    external: ["cdn.plyr.io", "plyr.min.js"],
    markup: ["data-plyr-"],
  }),
  w("cloudflare", "Cloudflare", "Cloud & infrastructure", {
    external: ["cdnjs.cloudflare.com", "cdn.cloudflare.net"],
    header: ["server: cloudflare", "cf-ray:"],
  }),
  w("fastly", "Fastly", "CDN", {
    external: ["fastly.net"],
    header: ["x-served-by: cache-", "via: 1.1 varnish"],
  }),
  w("aws-cloudfront", "Amazon CloudFront", "CDN", {
    external: ["cloudfront.net"],
    header: ["x-amz-cf-id:", ["via: 1.1", "cloudfront"]],
  }),
  w("akamai", "Akamai", "CDN", {
    external: ["akamaiedge.net", "akamai.net", "edgesuite.net", "edgekey.net"],
    header: ["x-akamai-", "akamai-ghost"],
  }),
  w("vercel", "Vercel", "Hosting", {
    external: ["vercel.live", "vercel-insights.com"],
    header: ["x-vercel-id:", "server: vercel"],
  }),
  w("nextjs", "Next.js", "Web framework", {
    external: ["/_next/static/"],
    markup: ["id=\"__next\"", "__next_data__", "/_next/static/"],
    header: ["x-powered-by: next.js"],
  }),
  w("nuxt", "Nuxt", "Web framework", {
    external: ["/_nuxt/"],
    markup: ["id=\"__nuxt\"", "__nuxt__", "/_nuxt/"],
  }),
  w("react", "React", "Web framework", {
    external: ["react.production.min.js", "react-dom"],
    markup: ["data-reactroot", "data-reactid"],
  }),
  w("vue", "Vue.js", "Web framework", {
    external: ["vue.global", "vue.min.js"],
    markup: ["data-v-app", "__vue__"],
  }),
];

export function detectWebsiteTechnologies(
  candidates: WebsiteCandidate[],
): DetectedTechnology[] {
  const detections: DetectedTechnology[] = [];

  for (const candidate of candidates) {
    for (const rule of WEBSITE_RULES) {
      const patterns = patternsForSignal(rule.patterns, candidate.signal);
      const matched = patterns.find((pattern) =>
        matches(candidate.value, pattern, candidate.signal),
      );
      if (!matched) continue;

      detections.push(
        technologyFromEvidence(
          {
            category: rule.category,
            description: `${rule.name} was identified in the website's initial HTML response or response metadata.`,
            hasLogin: rule.hasLogin ?? null,
            homepage: rule.homepage ?? null,
            id: rule.id,
            name: rule.name,
          },
          {
            confidence: confidenceFor(candidate.signal),
            match: matchLabel(matched),
            meaning: meaningFor(candidate.signal),
            query: candidate.query,
            recordType: candidate.signal === "header" ? "HTTP" : "HTML",
            signal: candidate.signal,
            value: evidenceValue(candidate.value, matched),
          },
        ),
      );
    }
  }

  const providerDetections = detectProviderTechnologies(
    candidates
      .filter(
        (
          candidate,
        ): candidate is WebsiteCandidate & {
          signal:
            | "embedded-resource"
            | "inline-script"
            | "metadata"
            | "script-src";
        } => candidate.signal !== "header" && candidate.signal !== "markup",
      )
      .map((candidate) => ({
        query: candidate.query,
        recordType: "HTML" as const,
        signal: candidate.signal,
        value: candidate.value,
      })),
  );

  return mergeTechnologies(detections, providerDetections).map((technology) => ({
    ...technology,
    evidence: boundedEvidence(technology.evidence),
  }));
}

function boundedEvidence(
  evidence: TechnologyEvidence[],
): TechnologyEvidence[] {
  const signalCounts = new Map<TechnologyEvidence["signal"], number>();
  const selected: TechnologyEvidence[] = [];

  for (const item of evidence) {
    const count = signalCounts.get(item.signal) ?? 0;
    if (count >= MAX_EVIDENCE_PER_SIGNAL) continue;
    selected.push(item);
    signalCounts.set(item.signal, count + 1);
    if (selected.length >= MAX_EVIDENCE_PER_TECHNOLOGY) break;
  }
  return selected;
}

function patternsForSignal(
  patterns: RulePatterns,
  signal: WebsiteSignal,
): MatchPattern[] {
  if (signal === "script-src" || signal === "embedded-resource") {
    return patterns.external ?? [];
  }
  if (signal === "inline-script") return patterns.inline ?? [];
  if (signal === "markup") return patterns.markup ?? [];
  if (signal === "metadata") return patterns.metadata ?? [];
  return patterns.header ?? [];
}

function matches(
  value: string,
  pattern: MatchPattern,
  signal: WebsiteSignal,
): boolean {
  if (
    (signal === "script-src" || signal === "embedded-resource") &&
    typeof pattern === "string" &&
    matchesExternalUrl(value, pattern)
  ) {
    return true;
  }
  const normalized = value.toLowerCase();
  const compact = normalized.replace(/\s+/g, "");
  const terms = typeof pattern === "string" ? [pattern] : pattern;
  if (
    signal === "script-src" ||
    signal === "embedded-resource"
  ) {
    return false;
  }
  return terms.every((term) => {
    const wanted = term.toLowerCase();
    return normalized.includes(wanted) || compact.includes(wanted.replace(/\s+/g, ""));
  });
}

function matchesExternalUrl(value: string, pattern: string): boolean {
  const normalizedPattern = pattern.toLowerCase();
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return false;
  }

  const slashIndex = normalizedPattern.indexOf("/");
  const possibleHostname =
    slashIndex >= 0
      ? normalizedPattern.slice(0, slashIndex)
      : normalizedPattern;
  const finalSegment = possibleHostname.split(".").at(-1) ?? "";
  const looksLikeHostname =
    possibleHostname.includes(".") &&
    !["css", "cjs", "js", "json", "map", "mjs"].includes(finalSegment);

  if (looksLikeHostname) {
    const hostname = url.hostname.toLowerCase().replace(/\.$/, "");
    if (
      hostname !== possibleHostname &&
      !hostname.endsWith(`.${possibleHostname}`)
    ) {
      return false;
    }
    if (slashIndex < 0) return true;
    return `${url.pathname}${url.search}${url.hash}`
      .toLowerCase()
      .includes(normalizedPattern.slice(slashIndex));
  }

  return `${url.pathname}${url.search}${url.hash}`
    .toLowerCase()
    .includes(normalizedPattern);
}

function matchLabel(pattern: MatchPattern): string {
  return typeof pattern === "string" ? pattern : pattern.join(" + ");
}

function confidenceFor(signal: WebsiteSignal): Confidence {
  if (signal === "script-src" || signal === "embedded-resource") {
    return "confirmed";
  }
  if (signal === "metadata") return "confirmed";
  if (signal === "markup" || signal === "header") return "strong";
  return "strong";
}

function meaningFor(signal: WebsiteSignal): string {
  const meanings: Record<WebsiteSignal, string> = {
    "embedded-resource":
      "An embedded page resource points directly to infrastructure operated by this service.",
    header:
      "A non-sensitive HTTP response header contains a fingerprint associated with this technology.",
    "inline-script":
      "An inline script contains this service's initialization or tracking signature.",
    markup:
      "The initial HTML contains a product-specific element, attribute, or generator signature.",
    metadata:
      "A structured metadata field explicitly names this website technology.",
    "script-src":
      "An external script source points directly to this service or its published loader.",
  };
  return meanings[signal];
}

function evidenceValue(value: string, pattern: MatchPattern): string {
  if (value.length <= 240) return value;
  const terms = typeof pattern === "string" ? [pattern] : pattern;
  const normalized = value.toLowerCase();
  const index = Math.max(
    0,
    terms
      .map((term) => normalized.indexOf(term.toLowerCase()))
      .find((position) => position >= 0) ?? 0,
  );
  const start = Math.max(0, index - 70);
  const end = Math.min(value.length, start + 220);
  return `${start > 0 ? "…" : ""}${value.slice(start, end)}${
    end < value.length ? "…" : ""
  }`;
}
