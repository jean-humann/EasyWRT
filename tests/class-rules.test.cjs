// NODE_PATH=.work/tests/node_modules node --test tests/class-rules.test.cjs
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const overlay = path.join(__dirname, '../overlay');
const resources = path.join(overlay, 'www/luci-static/resources');
const NAME = /^(?:u|ew)-[A-Za-z0-9_]+(?:-[A-Za-z0-9_]+)*$/;

/* Names JS or a test looks up but no stylesheet styles. Each entry needs the hook that reads it. */
const HOOKS = {
	'ew-addon': 'set/addons.js queries ".ew-addon [data-action], .ew-addon a[href], .ew-addon button:not([disabled])" to find its controls',
	'ew-days': 'tests/parental.test.cjs ticks a day through ".ew-days input[type=checkbox]"',
	'ew-editor': 'profiles.js queries ".u-ap-head button, .ew-editor button, .ew-editor input, .ew-editor select" to disable the editor',
	'ew-parental-profile': 'tests/parental.test.cjs reads the name input through ".ew-parental-profile input"',
	'ew-parental-review': 'set/parental.js queries ".ew-parental-review" to repaint the review box',
	'u-cp-restore': 'tests/chanai-ui-polish.test.cjs checks the restore row through closest(".u-cp-restore")',
	'u-editor': 'tests/management.test.cjs swaps the editor out through ".u-editor"',
	'u-feat-body': 'tests/management.test.cjs finds the feature status and alert lines through ".u-feat-body [role]"',
	'u-forder-dn': 'set.js hides the last row\'s down button through ".u-forder-dn"',
	'u-forder-up': 'set.js hides the first row\'s up button through ".u-forder-up"',
	'u-hw-live-c': 'tests/hardware-r25.test.cjs counts trendlines through ".u-hw-live-c .u-hw-trendline"',
	'u-hw-overview': 'tests/hardware-r25.test.cjs checks document.body carries it in overview mode',
	'u-hw-temp': 'tests/hardware-r25.test.cjs counts trendlines through ".u-hw-temp .u-hw-trendline"',
	'u-icon-btn': 'demo/demo.js lists it in the selector it matches to add button press feedback',
	'u-lat-modal': 'latency.js tests classList.contains("u-lat-modal") to tell its dialog from other overlays',
	'u-net-providers': 'tests/regions-r25.test.cjs reads the provider table through ".u-net-providers"',
	'u-pnl-open': 'demo/demo.js reads it on document.body to set the panel inert and restore focus',
	'u-wddns-cgnat': 'tests/wan-ddns.test.cjs finds the CGNAT warning through ".u-wddns-cgnat"'
};

function files(dir, ext, out = []) {
	for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
		const full = path.join(dir, entry.name);
		if (entry.isDirectory()) files(full, ext, out);
		else if (full.endsWith(ext)) out.push(full);
	}
	return out;
}

/* Blanks comments so an apostrophe in prose can't swallow the code after it. */
function blank(src) {
	let out = '';
	let quote = '';
	for (let i = 0; i < src.length; i++) {
		const c = src[i], next = src[i + 1];
		if (quote) {
			out += c;
			if (c === '\\') { out += next ?? ''; i++; }
			else if (c === quote) quote = '';
			continue;
		}
		if (c === '"' || c === "'" || c === '`') { quote = c; out += c; continue; }
		if (c === '/' && next === '/') {
			while (i < src.length && src[i] !== '\n') { out += ' '; i++; }
			out += '\n';
			continue;
		}
		if (c === '/' && next === '*') {
			while (i < src.length && !(src[i] === '*' && src[i + 1] === '/')) { out += src[i] === '\n' ? '\n' : ' '; i++; }
			out += '  ';
			i++;
			continue;
		}
		out += c;
	}
	return out;
}

/* Every string literal in a chunk of code, looking inside ${...} of templates too. */
function literals(src) {
	const out = [];
	for (let i = 0; i < src.length; i++) {
		const quote = src[i];
		if (quote !== '"' && quote !== "'" && quote !== '`') continue;
		let text = '', j = i + 1;
		for (; j < src.length; j++) {
			if (src[j] === '\\') { text += src[j + 1] ?? ''; j++; continue; }
			if (src[j] === quote) break;
			if (quote === '`' && src[j] === '$' && src[j + 1] === '{') {
				const from = j + 2;
				let depth = 0;
				for (; j < src.length; j++) {
					if (src[j] === '{') depth++;
					else if (src[j] === '}' && --depth === 0) break;
				}
				out.push(...literals(src.slice(from, j)));
				text += ' ';
				continue;
			}
			text += src[j];
		}
		out.push(text);
		i = j;
	}
	return out;
}

/* The expression that follows a class assignment, stopping at its own separator. */
function value(src, start) {
	let depth = 0, quote = '';
	for (let i = start; i < src.length; i++) {
		const c = src[i];
		if (quote) {
			if (c === '\\') i++;
			else if (c === quote) quote = '';
			continue;
		}
		if (c === '"' || c === "'" || c === '`') { quote = c; continue; }
		if (c === '(' || c === '[' || c === '{') depth++;
		else if (c === ')' || c === ']' || c === '}') { if (!depth) return src.slice(start, i); depth--; }
		else if ((c === ',' || c === ';') && !depth) return src.slice(start, i);
	}
	return src.slice(start);
}

/* Shapes a class arrives in: 'class': and class: keys, cls:, className, classList, setAttribute.
   A class passed as a plain argument (cui.card(children, 'u-x')) is not seen. */
const CONTEXT = /['"]?\b(?:class|cls)\b['"]?\s*:(?!:)|\bclassName\s*=(?!=)|\bclassList\.(?:add|remove|toggle|contains)\(|\bsetAttribute\(\s*['"]class['"]\s*,/g;

function names(code, at) {
	const out = [];
	for (const text of literals(value(code, at)))
		for (const word of text.split(/\s+/))
			if (NAME.test(word)) out.push(word);
	return out;
}

const views = [ ...files(path.join(resources, 'view'), '.js'), ...fs.readdirSync(path.join(resources, 'cortex'))
	.filter((f) => f.endsWith('.js')).map((f) => path.join(resources, 'cortex', f)) ];

const used = new Map();
for (const file of views) {
	const code = blank(fs.readFileSync(file, 'utf8'));
	for (const match of code.matchAll(CONTEXT))
		for (const name of names(code, match.index + match[0].length))
			if (!used.has(name)) used.set(name, path.relative(__dirname, file));
}

const styled = new Set();
const selectors = (text) => text.replace(/\.((?:u|ew)-[A-Za-z0-9_-]+)/g, (_, name) => { styled.add(name); return ''; });
for (const file of files(overlay, '.css')) selectors(fs.readFileSync(file, 'utf8').replace(/\/\*[\s\S]*?\*\//g, ''));
for (const file of views)
	for (const text of literals(blank(fs.readFileSync(file, 'utf8'))))
		if (text.includes('{')) selectors(text);

const unstyled = [ ...used.keys() ].filter((name) => !styled.has(name)).sort();

test('the scan reads both sides', () => {
	assert.ok(used.size > 800, `only found ${used.size} classes in the views`);
	assert.ok(styled.size > 500, `only found ${styled.size} selectors in the stylesheets`);
});

test('every class a view sets has a CSS rule, or is a listed hook', () => {
	const stray = unstyled.filter((name) => !(name in HOOKS));
	assert.deepEqual(stray.map((name) => `${name} (${used.get(name)})`), [],
		'add a rule to a shipped .css file, delete the class, or list it in HOOKS with the hook that reads it');
});

test('every listed hook is still used by a view', () => {
	const idle = Object.keys(HOOKS).filter((name) => !used.has(name));
	assert.deepEqual(idle, [], 'delete these from HOOKS, no view sets them any more');
});

test('no listed hook has gained a CSS rule', () => {
	const covered = Object.keys(HOOKS).filter((name) => styled.has(name));
	assert.deepEqual(covered, [], 'delete these from HOOKS and keep the rule');
});
