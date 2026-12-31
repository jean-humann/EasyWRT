# Check a page as its users

After you render a page, use it as each person below would. This finds confusing labels, dead ends and missing recovery that a layout check misses. It doesn't replace testing with real people.

## Who to check

| | Mira, beginner | Sam, household helper | Jo, troubleshooter |
| --- | --- | --- | --- |
| Why they're here | Something broke, or first setup | Someone at home asked for help | One specific symptom to diagnose |
| Uses | Desktop, mouse only | Phone at 390 px, one thumb | Desktop, tabs, search, reload, Escape |
| Reads | Every word, literally | Headings and familiar words | Values, times and totals across pages |
| Knows | Wi-Fi, internet, password, update | Kids, pause, block, guest Wi-Fi, speed test | IP, MAC, bands, dBm, DHCP, firewall rules |
| Doesn't know | DNS, DHCP, WAN, packages, services | Zones, VLANs, OpenWrt, LuCI | EasyWRT internals, OpenWrt package names |
| When stuck | Stops, afraid of breaking things | Decides the feature doesn't exist and leaves | Retries, reloads and compares other pages |

## What must pass

**Mira:** can she finish by reading the screen and using only a mouse, without wondering whether it will break the Wi-Fi?

- The next step is visible and named in plain words. If a message mentions another page, it links there.
- Status messages don't contradict each other. Each warning says what is wrong and whether she needs to act.
- Before a change disconnects anyone, the page says so.

**Sam:** can he find and finish the task with one thumb in under 30 seconds?

- The words he would look for are in headings, buttons and search results.
- Main actions are visible at 390 px, at least 44 px tall, and away from destructive ones.
- Each link opens the feature it names.

**Jo:** can Jo tell what was measured from what is missing, and recover from a failure?

- Zero, unknown, unsupported and loading look different. A bare `-` isn't enough when the reason matters.
- Counts match other pages, or the page explains why they differ.
- Loading ends in a result or an error with a working retry. Reload keeps the selected item, and Escape closes a panel.

## How to run it

1. Write one real task per person, such as "Pause the kids' tablet until morning". Check everyone who would use the page. For an advanced page, such as firewall zones, Jo must finish the task; Mira and Sam only need to recognise that it isn't for them and get back safely.
2. Start from the dashboard, not the page's URL. Use only what that person can see and knows. Don't use the source code to find the way.
3. Note each step and the exact label where they would stop, guess or choose wrongly.
4. Fix problems your change caused, then repeat the task. Report older problems separately instead of widening the change.
5. Put the result in the pull request: person, task, pass or fail, and where they got stuck. Mark steps you couldn't try, such as saving in the read-only demo, as not checked.

If you can, ask someone who didn't build the page, or a separate agent without the code, to do the check. The builder already knows where everything is.

A small fix to spacing or wording doesn't need all three checks. A new page or a changed flow does.
