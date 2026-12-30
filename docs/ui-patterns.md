# UI patterns for EasyWRT settings pages

Read [ui-smells.md](ui-smells.md) first: it covers decoration and copy. This page covers layout, forms and reuse. Settings pages are built from `cortex/set.js` and `cortex/ui.js`; start from an existing page instead of writing new markup.

## Reuse these helpers

| Need | Use | Source |
| --- | --- | --- |
| Page styles | `set.useStyles()` in `load()`; root `E('div', { class: 'u-set' })` | [set.js](../overlay/www/luci-static/resources/cortex/set.js), [set.css](../overlay/www/luci-static/resources/cortex/set.css) |
| Saved-item list | `set.box(title, icon, body, links, id)` + `set.table(cols, rows, onclick, empty)`; a row click opens that item | [set.js](../overlay/www/luci-static/resources/cortex/set.js) |
| Info, status, links | `set.info(text)`, `set.status(on, txt)`, `set.chip(text, cls)`, `set.links(items)` | [set.js](../overlay/www/luci-static/resources/cortex/set.js) |
| Edit one item | `cui.drawer(title, (close) => set.editor({ form, creating, back, saved, save, remove, removeLabel, removeText, applyLabel, note }))` | [ui.js](../overlay/www/luci-static/resources/cortex/ui.js), [set.js](../overlay/www/luci-static/resources/cortex/set.js); examples [objects.js](../overlay/www/luci-static/resources/view/cortex/set/objects.js), [networks.js](../overlay/www/luci-static/resources/view/cortex/set/networks.js), [wifi.js](../overlay/www/luci-static/resources/view/cortex/set/wifi.js) |
| Form fields | `new set.Form(onchange)` then `.input`, `.select`, `.check`, `.multi`, `.radios`, `.cards`, `.chips`, `.order`, `.text`, `.head`, `.fold` | [set.js](../overlay/www/luci-static/resources/cortex/set.js) |
| Staged save | `set.put(conf, sid, opt, val)` | [set.js](../overlay/www/luci-static/resources/cortex/set.js) |
| Filters | `cui.side(nodes, opts)`, `cui.group(id, title, body)`, `cui.search(placeholder, oninput)`, `cui.check(label, count, checked, onchange)` | [ui.js](../overlay/www/luci-static/resources/cortex/ui.js) |
| Detail view | `cui.drawer(title, () => [ ...cui.kv(rows), set.info(text) ])` | [ui.js](../overlay/www/luci-static/resources/cortex/ui.js) |

An `ew-*` or `u-*` class does nothing unless a shipped `.css` file has a rule for it. Add the rule in the same change, or use an existing class.

## Forms

- Build forms with `new set.Form()`. Its rows are a 256 px label column plus a 345 px control column (`.u-frow`), and collapse to one column at 768 px. Inside `cui.drawer`, labels sit above their controls. Never hand-build `E('label', {}, [text, input])` rows.
- Signatures differ: `input(key, label, value, options)`, `check(key, label, value, text, options)`, and `select`, `multi`, `radios`, `cards`, `chips` and `order` take `(key, label, value, choices, options)`. Useful options: `help`/`helpPopover`, `validate(value, values)`, `show(values)`, `adv`, `type` for inputs, `toggle: true` for a switch, `cls` on the row. `f.validate()` marks bad rows with `.u-ferr` before saving.
- Match the control to the value: `type: 'time'` for times (with `data.vHHMM`), `type: 'number'` for numbers, `f.select` for fixed choices, `f.multi` for days or devices, `f.check(..., { toggle: true })` for one on/off setting. Pick known devices from `set.leases()` with `f.multi` instead of asking for raw MAC addresses, and keep saved devices that are offline in the choices ([objects.js](../overlay/www/luci-static/resources/view/cortex/set/objects.js)); keep free text only as a fallback.
- Size short fields for their content instead of filling the column. Pass `cls` and add a `max-width` rule for that class's `.u-fctl`, scoped to where the form appears: `.u-set` for a page or `.u-psec-form` for a drawer. Do not put labels beside inputs in a flex row; the Form grid aligns them.

## Page anatomy

- `load()` loads styles and data: `Promise.all([ set.useStyles(), uci.load([ ... ]), ... ])`. Check write access once with `ui.menu.load()` (`satisfied !== false && readonly !== true`) and `L.hasViewPermission()`, then pass it to `render()` ([networks.js](../overlay/www/luci-static/resources/view/cortex/set/networks.js), [wifi.js](../overlay/www/luci-static/resources/view/cortex/set/wifi.js)).
- Start with the list of saved items in a `set.box` + `set.table`: one row per item, showing its state and main settings. Put `Create New` and related links in the box links row ([objects.js](../overlay/www/luci-static/resources/view/cortex/set/objects.js), [networks.js](../overlay/www/luci-static/resources/view/cortex/set/networks.js), [wifi.js](../overlay/www/luci-static/resources/view/cortex/set/wifi.js)).
- Never render every saved item as an open edit form. Open the editor for one item in `cui.drawer` + `set.editor`, with `creating: true` for a new item. Support `#new` or an item hash if links point there ([networks.js](../overlay/www/luci-static/resources/view/cortex/set/networks.js)).
- A page-wide on/off control and its state belong at the top with the page title or status, not at the bottom ([protection.js](../overlay/www/luci-static/resources/view/cortex/set/protection.js)).
- Use at most one page heading and no long description under it. Use `set.info` for one short normal note ([activity.js](../overlay/www/luci-static/resources/view/cortex/set/activity.js)) or `help`/`helpPopover` for field help.

## Status, actions, fields and removal

Keep these four apart:

- **State:** `set.status` or `set.chip` in the list row or summary, not an input.
- **Immediate actions:** a row button (Pause, Resume). In a clickable `set.table` row, stop its `click` and `keydown` events from also opening the editor. Confirm with `ui.showModal` and report the result in `role="status"` ([protection.js](../overlay/www/luci-static/resources/view/cortex/set/protection.js)).
- **Saved fields:** only in that item's editor, saved through `set.editor`'s Save/Apply bar. By default it stages UCI changes and then applies them. If `save` writes through its own RPC, throw an `Error` on failure and return `false` on success so the editor skips the UCI steps.
- **Destructive actions:** in the editor footer via `set.editor({ remove, removeLabel, removeText })` ([set.js](../overlay/www/luci-static/resources/cortex/set.js)), which confirms in a modal; or `cui.danger` at the foot of a settings tab ([ui.js](../overlay/www/luci-static/resources/cortex/ui.js)). Never place Remove beside saved fields at equal weight.
- For review or confirmation, use `ui.showModal` with a short list or key/value summary, not sentences appended under a button ([addons.js](../overlay/www/luci-static/resources/view/cortex/set/addons.js)).

## Copy, plurals and warnings

- Use real singular and plural forms, not `(s)`: `n === 1 ? _('profile') : _('profiles')` ([accesspoints.js](../overlay/www/luci-static/resources/view/cortex/set/accesspoints.js)).
- Warnings are for abnormal states or blockers only: `.u-sinfo.warn`, `.u-warn`, `role="alert"` ([set.css](../overlay/www/luci-static/resources/cortex/set.css), [addons.js](../overlay/www/luci-static/resources/view/cortex/set/addons.js)). A normal scope caveat belongs in field help, not a permanent orange paragraph.
- Keep implementation caveats out of the page flow; use `helpPopover` or a link to the relevant settings page.

## Required states

- **Empty:** pass a message to `set.table(..., _('No profiles yet.'))`, which renders `.u-sempty`, or use `cui.empty`.
- **Loading:** `load()` covers initial render; for later requests show `role="status"` text ([addons.js](../overlay/www/luci-static/resources/view/cortex/set/addons.js), [management.js](../overlay/www/luci-static/resources/view/cortex/set/management.js)).
- **Error:** catch failures and show `role="alert"` or `set.info` with a retry link ([accesspoints.js](../overlay/www/luci-static/resources/view/cortex/set/accesspoints.js), [activity.js](../overlay/www/luci-static/resources/view/cortex/set/activity.js)).
- **Read-only:** hide or disable edit actions and say why in one line; still show saved details as text ([protection.js](../overlay/www/luci-static/resources/view/cortex/set/protection.js), [wifi.js](../overlay/www/luci-static/resources/view/cortex/set/wifi.js)).
- **Narrow screen:** `.u-frow` collapses at 768 px, tables scroll in `.u-stbl-wrap`, and most controls inside `.u-set` get a 44 px minimum height ([set.css](../overlay/www/luci-static/resources/cortex/set.css)). `cui.drawer` sits outside `.u-set`, so size drawer controls yourself. Check that icon buttons are 44 px wide as well as tall. Put the name, status and row action in the first columns so they stay visible on a phone. Test at 390 px; do not add fixed widths.
- **Dark mode:** use tokens from `easywrt/cascade.css` (`--u-t1`, `--u-t2`, `--u-t3`, `--u-div`, `--u-blue`, `--u-n02`, `--u-card`, `--u-red`, `--u-orange`, `--u-green`); `:root[data-darkmode="true"]` overrides them ([cascade.css](../overlay/www/luci-static/easywrt/cascade.css), [cascade.css](../overlay/www/luci-static/easywrt/cascade.css)). `body.u-fallback` supplies light tokens under another theme ([app.css](../overlay/www/luci-static/resources/cortex/app.css)). No hard-coded colours.

## Bad and good: Parental Controls

Bad: hand-built labels and inputs in a flex row, every saved item open as a form, text time fields, raw MAC input, state/actions/fields/removal in one row, the page enable at the bottom, and `ew-*` classes with no CSS:

```js
E('div', { class: 'ew-actions ew-parental-fields' }, [
  E('label', {}, [ _('Name'), nameInput ]),
  E('label', {}, [ _('Network'), netSelect ]),
  E('label', {}, [ _('From'), E('input', { type: 'text', value: w.start }) ])
]);
E('button', { class: 'btn' }, [ _('Remove profile') ]);
```

Good: list first, editor for one item, Form grid, native time inputs, device picker, removal in the editor footer:

```js
list() {
  const pause = (p) => E('button', { type: 'button', class: 'btn', keydown: (ev) => ev.stopPropagation(),
    click: (ev) => { ev.stopPropagation(); this.pause(p); } }, [ _('Pause') ]);
  const table = set.table([
    [ _('Name'), (p) => E('strong', {}, [ p.name ]) ],
    [ _('Status'), (p) => p.paused ? _('Paused') : _('Not paused') ],
    [ '', (p) => p.paused ? '' : pause(p) ],
    [ _('Network'), (p) => p.network ],
    [ _('Schedule'), (p) => `${p.start}–${p.end}` ]
  ], this.profiles, (p) => this.edit(p), _('No profiles yet.'));

  dom.content(this.root, [ set.box(null, null, table, [ [ _('Create New'), () => this.edit(null) ] ]) ]);
},

edit(p) {
  const f = new set.Form();
  const title = p ? p.name : _('Create Profile');
  const devices = this.leases.map((l) => [ l.macaddr.toLowerCase(), l.hostname || l.macaddr ]);
  const saved = (p?.macs || []).map((m) => m.toLowerCase());
  /* keep saved devices that have no lease now */
  saved.filter((m) => !devices.some(([ v ]) => v == m)).forEach((m) => devices.push([ m, m ]));
  const chosen = (v) => v.scope == 'devices' ? [ ...new Set(v.macs.concat(data.splitList(v.more.toLowerCase()))) ] : [];

  f.input('name', _('Name'), p?.name, { validate: (v) => v ? null : _('Enter a name.') });
  f.select('network', _('Network'), p?.network, this.networks.map((n) => [ n, n ]));
  f.radios('scope', _('Applies to'), p?.scope || 'network', [ [ 'network', _('Whole network') ], [ 'devices', _('Selected devices') ] ]);
  f.multi('macs', _('Devices'), saved, devices, { show: (v) => v.scope == 'devices',
    validate: (v, all) => chosen(all).length ? null : _('Select at least one device.') });
  f.input('more', _('Other MAC addresses'), '', { show: (v) => v.scope == 'devices',
    validate: (v) => data.splitList(v).every((m) => data.MAC.test(m)) ? null : _('Separate MAC addresses with spaces.') });
  f.head(_('Schedule'));
  f.multi('days', _('Days'), p?.days || [], DAYS);
  f.input('start', _('Pause at'), p?.start || '22:00', { type: 'time', validate: data.vHHMM });
  f.input('end', _('Resume at'), p?.end || '07:00', { type: 'time', validate: data.vHHMM });

  cui.drawer(title, (close) => {
    const done = () => { close(); this.list(); };

    return set.editor({ title, form: f, creating: !p, applyLabel: p ? null : _('Add'), back: done, saved: done,
      save: (v) => this.save(p, { ...v, macs: chosen(v) }), remove: p ? () => this.remove(p) : null, removeLabel: _('Remove Profile') });
  });
}
```

## Look at the page before finishing

The demo renders the real views and CSS with sample data and no router. From the repo root:

```sh
python3 demo/build.py
node demo/check.cjs
python3 -m http.server 8080 --bind 127.0.0.1 --directory dist/demo
```

Open `http://127.0.0.1:8080/?settings/networks` or another route: the menu path without `admin/`, such as `?settings/policy/objects`. A wrong route opens the dashboard without an error, so check that you are on the right page. Use the moon button for dark mode, and resize the browser to 390 px for phone width. New pages need sample data in `demo/demo.js` (RPC stub) and `demo/sample.js`; otherwise the demo shows the empty or unavailable state. The demo is read-only: it disables inputs and action buttons, so use it for layout, spacing, dark mode and narrow width, not interactions. For interactions, write a jsdom fixture test like `tests/browser-qa.test.cjs` or run on a router/VM ([testing.md](testing.md)).
