# Using Cogwheel

[Setup](QUICKSTART.md) · [The five screens](#the-five-screens) · [Fix a broken site](#when-a-site-breaks) · [Privacy](#what-is-recorded-and-for-how-long)

Cogwheel answers DNS requests from devices on your network. It checks the
requested domain against your policy before forwarding it to an upstream
resolver. It can block a domain across a TV, a tablet and a laptop without
installing a browser extension on any of them.

## Opening it

Open the web address the installer printed. A typical address is
`http://192.168.1.10:8080`. Substitute the host and port used on your network.
For standard DNS on port 53, use the host's IP address alone. A development
instance that listens on `127.0.0.1:30053` can only be tested from its own host.

> [!WARNING]
> There is no login. Anyone who can reach the dashboard can see query history
> and change household settings. The operator needs to restrict access to
> trusted devices. See the [security guide](../SECURITY.md).

## The five screens

| Screen | What to do there |
| --- | --- |
| **Overview** | Check whether protection is active, paused or unverified. Open **DNS server** for setup instructions and addresses. On first use, **Connect your devices** is already open. |
| **Activity** | Filter the live log by name, device or verdict. On a phone use **Filters** to show device and verdict. Bookmark a filtered view to reopen it later. |
| **Devices** | Give an IP address a name. Select its lists, change filtering or set a rule just for that device. A DHCP reservation keeps the address stable. |
| **Lists** | Manage subscribed lists, check a domain, add household rules and configure optional AI review. |
| **Settings** | Inspect upstream servers, listener addresses, storage and log retention. Use **Clear log** to remove history. To change server settings, edit the [deployment environment](DEPLOYMENT.md#9-configuration-reference). |

### Read Overview

The blocked count and chart cover the last 24 hours, including any time
protection was paused. The status below the count describes filtering now.
The chart distinguishes blocked queries at the base from answered queries
above. Hover, drag or focus the chart and use the arrow keys to read one hour.
Home and End go to the first and last hours. The buttons at the top right of
the panels open Activity with the appropriate filter.

The domain rankings come from the query log and can take about a minute to
refresh. Clearing the log leaves the hourly counts intact. A warning above
the page means some data could be missing or out of date. Select **Retry** to
ask for new data. A browser that has lost contact cannot confirm whether DNS
filtering is running.

### Read Activity

![Activity log with a domain search, device and verdict filters, and the reason for each blocked lookup](assets/screenshot-activity.png)

New queries wait while you read earlier rows. Select **Show … new** to catch up,
or turn **Live** off to hold incoming rows. Open a row's menu for **Why?**
or to allow or block that name. The device-specific actions appear once the
address has a name. A connection through a shared router forwarder can hide
individual clients.

### Navigation and appearance

The sidebar holds the five screens and the **Light**, **Dark** and **System**
appearance choices. On a phone, open **Menu**. On a tablet, expand the narrow
sidebar to see the labels and appearance controls.

Use **Pause for** to suspend filtering for everyone for 5, 15 or 60 minutes.
Confirm the duration in the dialog. A countdown shows the remaining time and
**Resume** ends the pause early. Restarting the appliance preserves the timer.

Press `/` to focus a screen's search box. On a Mac, `⌘1` through `⌘5` open
the screens in sidebar order and `⌘B` toggles the sidebar. When a row menu
button has focus, use the arrow keys to move between rows and Enter to open
the menu. Escape closes it.

## Which rule wins

Cogwheel checks the following tiers in order. The first match decides the
answer. Within one tier, an allow wins over a block.

| Priority | Decision |
| --- | --- |
| 1 | A household pause or disabled device filtering bypasses filtering. |
| 2 | A rule for this device allows or blocks a domain and its subdomains. |
| 3 | A household rule applies to everyone still being filtered. |
| 4 | The protected set keeps essential services reachable. |
| 5 | An active AI verdict applies to the exact name. |
| 6 | An exception in a subscribed list allows the request. |
| 7 | A block in a subscribed list stops the request. |
| 8 | With no match, the request is allowed. |

For example, a household rule can block `example.org` while a device rule
allows it for the living room TV. A list update cannot overrule either choice.
Use **Lists → Check a domain** to inspect the current decision.

## Is it actually filtering my device?

Open **Activity**, visit a new site on the device and look for the domain and
client. If raw history is disabled, check the device's query counts. A cached
page might make no DNS requests.

Browsers and devices with their own resolver can bypass Cogwheel. Check
encrypted DNS settings and the DNS addresses supplied by DHCP and IPv6.
Only advertise addresses that answer on your network. The default container
listens on IPv4. See [router setup](DEPLOYMENT.md#6-pointing-your-router-at-cogwheel).

## Setting it up for the first time

1. Check **Lists** for a successful starter list download. A fresh install subscribes to oisd small.
2. [Connect one device](QUICKSTART.md#connect-your-first-device) and check Activity.
3. Name that device under **Devices**. Assign a custom list or device rule if it needs different filtering.

## When a site breaks

### 1. Pause and test

A pause affects the entire household. Choose five minutes, confirm and reload
the page. **Resume protection** after the test. If the site still fails, check
connectivity and the upstream DNS service. If it works during the pause,
look for the blocked request after resuming.

### 2. Find what was blocked

Open **Activity**, choose **Blocked** and filter by the affected device.
Reload the site with filtering active. Look for a login provider, payment
service or other domain needed by the site. Open **Why?** on a matching row.

Choose **Allow on** the named device to keep the exception narrow. Use
**Allow for everyone** only if the household needs it. The confirmation
offers **Undo**. To change a rule later, use **Lists** for a household
rule or edit the relevant device on **Devices**.

### If a name still will not resolve after you allow it

Try the lookup again after the device's DNS cache expires. Check for an
overriding device rule and make sure the browser is using Cogwheel. If the
blocked name is an alias, read **Why?** to see where the query was redirected.

---

## AI review, if your household turns it on

It is off unless someone turns it on, on Lists, with their own OpenRouter key.
While it is on:

- **What it does.** When a device opens a website, Cogwheel groups the names
  that website looked up in the next few seconds and, once the page has loaded,
  asks a decision model about each one it has not judged recently: is this part
  of the site, or advertising and tracking? Each answer is block, allow, or
  leave it to your lists. An answer that agrees with your lists, or is unsure,
  changes nothing.
- **When the model answers.** Your existing policy handles the first lookup
  of a new name. AI review runs after the page loads, usually within a minute.
  Later visits reuse the answer. A domain can be sent again if a verdict
  expires, is cleared, or needs rechecking after a list change or a visit from
  another site. See the [review schedule](adr/0002-ai-review-tier.md).
- **What leaves the house.** OpenRouter and the model provider receive the domain,
  the inferred site and up to 24 other names from the same load. Cogwheel
  omits device addresses and names. Turning AI review off stops that at once, and the AI list stops
  applying; it is kept, and applies again if review is turned back on.
- **How you can tell.** A name the AI list decided says *AI list* in Activity,
  and **Why?** says what the model thought and how sure it was. That is the
  model's confidence, not Cogwheel's.
- **Exact names only.** A verdict on `cdn.site.com` says nothing about
  `img.cdn.site.com`. And **an AI allow lifts a list's block on the name
  itself, not on a name it redirects to**: if that name redirects to one a list
  blocks, the lookup is still blocked, and Why? says so.
- **Keeping a name of your own out of it.** Give it a household rule — allow is
  the usual one. A name a household rule covers, and everything under it, is
  never sent. Local names (`.lan`, `.home`, `fritz.box`, `speedport.ip` and the
  like), names under address, tailnet and dynamic-DNS services (`nip.io`,
  `ts.net`, `duckdns.org` and the like), the appliance's own names, and names
  that look like they carry an identifier are never sent either. Nor is a name
  that didn't resolve (a typo, a guess with your search domain on the end) or
  that only ever resolved to addresses inside your network (`192.168.x.x`,
  `10.x.x.x`, `fd…` and the like), so your router's own local domain stays
  home whatever it is called. What is sent like a website's is a name of your
  own that resolves to a public address: a domain you point at your home
  connection, a dynamic-DNS name from another provider, a device's public IPv6
  address. Give that domain a household rule.
- **"No lists" on a device means your rules and the AI list.** The AI list is
  household-wide and reaches every filtered device, including one set to No
  lists; the device editor says so. A device that should get nothing automated
  can have filtering off.
- **It is judged against the household's lists, not each device's.** A device
  on fewer lists gets the AI list's blocks only for names no household list
  blocks. For a name only a list it does not use blocks, the AI list changes
  nothing: the name resolves for it as it always did. If the AI list allows
  that name, Activity still shows the lookup as *AI list*.
- **Undoing it.** A rule of yours beats it. On Lists, a verdict's menu can
  forget it — it is judged again the next time a website loads it — and *Clear
  AI list* forgets them all.

---

## Names that can never be blocked

Twenty-one suffixes are protected: the lookups a device needs in order to stay
reachable at all — resolver bootstrap and captive-portal checks, time servers,
and the certificate-status endpoints that TLS depends on. Blocking those leaves
a device with no route back to working, with errors that point nowhere near DNS.
A clock that has drifted, in particular, fails TLS everywhere.

So: **a list that contains one of these is still installed and still used.** The
names it hit are recorded against it and shown under its name on Lists, and
those names keep resolving. You do not lose the rest of a list because it
contained one line you would not have chosen.

Your own block rule is the exception, and deliberately so. If *you* block one of
these knowingly, it stays blocked.

The set is short — 21 entries — on purpose. It does not reach broad domains like
operating-system vendors or banks: a blocklist entry covering those is a choice
someone made, and silently overruling it would be its own surprise.

---

## What is recorded, and for how long

The default query log retains up to **seven days or 250,000 rows**, whichever
limit is reached first. Anyone with dashboard access can see that history.
Hourly totals remain available after raw rows expire.

On a shared computer, remember that the dashboard keeps a local copy of its
last readings, including top domains, rules and device details. Filters can also
appear in the address bar and browser history. [Clear site data and browsing
history](../SECURITY.md) on each client when you need to remove those copies.

Set `COGWHEEL_RETENTION__HISTORY_DAYS=0` and [apply the configuration](DEPLOYMENT.md#9-configuration-reference)
to turn off raw logging. This also disables AI review and empties the AI list.
To remove existing history manually, use **Clear log** on Activity or Settings
and review the confirmation before proceeding.

If AI review has been used, the AI list is a record too. It keeps its blocks and
allows, and any name two websites disagreed about, for up to 90 days; the other
names it left to your lists for at most 30 days — or for the log's number of
days, if that is fewer. Which website a verdict was judged for is forgotten
after the log's number of days. **Clear log** forgets the websites and those
other names; blocks, allows and disagreements stay. Like the log, anyone who
can open the web UI can read the AI list.

Nothing leaves the house except the lookups themselves, which go to the upstream
resolver, and the blocklist downloads — and, only while AI review is on, the
names your household's websites load, sent to OpenRouter with the website that
loaded them. Device names and addresses never are. Turning AI review off stops
this at once. Cogwheel makes no other outbound connection — no telemetry, and
not even an update check.
