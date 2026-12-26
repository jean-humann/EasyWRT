'use strict';
'require baseclass';

// Left to right in services.png. Never send browsing history to an icon service.
// Entries use domain:service_name when the catalog name differs from the first label.
const entries = `adobe.com airtel.in akamai.com alibaba.com amazon.com anthropic.com apple.com cloudflare.com digitalocean.com discord.com
 dropbox.com facebook.com fastly.com github.com google.com hetzner.com instagram.com jio.com linkedin.com meta.com
 microsoft.com mozilla.org muse.ai netactuate.com netflix.com openai.com oracle.com proton.me reddit.com samsung.com
 spotify.com t3.codes telegram.org tiktok.com vultr.com whatsapp.com x.com yahoo.com youtube.com zoom.us
 android.com apps.apple.com:app_store docs.google.com:google_docs drive.google.com:google_drive gmail.com
 play.google.com:google_play photos.google.com:google_photos maps.google.com:google_maps meet.google.com:google_meet
 calendar.google.com:google_calendar gemini.google.com:google_gemini cloud.google.com:google_cloud
 music.youtube.com:youtube_music tv.youtube.com:youtube_tv music.apple.com:apple_music tv.apple.com:apple_tv
 icloud.com:apple_icloud music.amazon.com:amazon_music primevideo.com:prime_video claude.ai grok.com perplexity.ai
 deepseek.com copilot.microsoft.com:microsoft_copilot huggingface.co:hugging_face cursor.com slack.com notion.so
 figma.com canva.com trello.com atlassian.com microsoft365.com:microsoft_365 teams.microsoft.com:microsoft_teams
 outlook.com onedrive.live.com bing.com duckduckgo.com brave.com signal.org snapchat.com pinterest.com twitch.tv
 threads.net tumblr.com vimeo.com dailymotion.com soundcloud.com deezer.com tidal.com hotstar.com:jiohotstar
 sonyliv.com:sony_liv zee5.com jiosaavn.com crunchyroll.com hulu.com disneyplus.com:disney+ steamcommunity.com:steam
 epicgames.com:epic_games roblox.com minecraft.net playstation.com xbox.com chess.com:chess.com lichess.org
 riotgames.com:riot_games supercell.com paypal.com stripe.com paytm.com phonepe.com razorpay.com flipkart.com
 myntra.com swiggy.com zomato.com meesho.com blinkit.com uber.com booking.com:booking.com airbnb.com etsy.com
 walmart.com shopify.com fiverr.com upwork.com truecaller.com vivo.com mediatek.com xiaomi.com huawei.com oppo.com
 lenovo.com dell.com hp.com intel.com nvidia.com openwrt.org npmjs.com:npm gitlab.com bitbucket.org
 stackoverflow.com:stack_overflow python.org vercel.com netlify.com sentry.io wordpress.com:wordpress.com
 wikipedia.org wikimedia.org medium.com quora.com coursera.org udemy.com duolingo.com khanacademy.org:khan_academy
 nytimes.com:the_new_york_times bbc.com cnn.com espn.com cricbuzz.com speedtest.net fast.com:fast.com mega.nz`.split(/\s+/);
const sites = new Map(entries.map(entry => {
	const [host, name] = entry.split(':');
	return [host, name ? name.replaceAll('_', ' ') : host.split('.')[0]];
}));
const brands = Array.from(sites.values());
const aliases = new Map(Object.entries({
	'googleapis.com': 'google', 'gstatic.com': 'google', 'googlevideo.com': 'youtube',
	'argotunnel.com': 'cloudflare', 'amazonaws.com': 'amazon', 'mail.google.com': 'gmail',
	'chatgpt.com': 'openai', 'whatsapp.net': 'whatsapp', 'fbcdn.net': 'facebook'
}));

function logo(brand, label) {
	const i = brands.indexOf(brand);
	return i < 0 ? '' : E('span', { class: 'u-service', role: 'img', title: label, 'aria-label': label,
		style: `background-position-x:${100 * i / (brands.length - 1)}%` });
}

function domain(name, app) {
	const host = name.toLowerCase().replace(/\.$/, '');
	const site = host.split('.').slice(-2).join('.');
	const service = app && appBrand(app);
	const brand = (brands.includes(service) && service) || sites.get(host) || aliases.get(host) || sites.get(site) || aliases.get(site);
	return logo(brand, app || site) || E('span', { class: 'u-site-letter', 'aria-hidden': 'true', 'data-letter': site.charAt(0).toUpperCase() });
}

function brandFor(name) {
	return name.toLowerCase().split(/[ .,(]/)[0];
}

function provider(name) {
	return logo(brandFor(name), name);
}

function appBrand(name) {
	const key = name.toLowerCase();
	return aliases.get(key + '.com') || (key === 'proton mail' ? 'proton' : key);
}

function app(name) {
	return logo(appBrand(name), name);
}

function group(totals) {
	const icons = [], seen = new Set();
	for (const [name, value] of Object.entries(totals || {}).sort((a, b) => b[1] - a[1])) {
		const brand = appBrand(name);
		if (!brands.includes(brand) || !(value > 0) || seen.has(brand)) continue;
		seen.add(brand);
		icons.push(logo(brand, name));
		if (icons.length === 3) break;
	}
	return icons.length ? E('span', { class: 'u-services' }, icons) : '';
}

function flag(code) {
	if (!code || code === 'ZZ' || !/^[A-Z]{2}$/.test(code)) return '';
	return E('span', { class: 'u-country-flag', 'aria-hidden': 'true' }, [
		String.fromCodePoint(...Array.from(code, c => c.charCodeAt(0) + 127397))
	]);
}

return baseclass.extend({ domain, provider, app, group, flag });
